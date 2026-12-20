// SPDX-License-Identifier: GPL-2.0

//! Stripe heads - the stripe being made for a disk label, algorithm,
//! redundancy and watermark - and the devices stripes are made on.
//!
//! A stripe's devices are its disk label's (label 0: every device), in two
//! views. disk_label_ec_devs() is what a stripe can be made on now - rw for
//! user data, durable, with the most common bucket size: what heads allocate
//! from and repair works with. disk_label_ec_rw_member_devs() is the
//! configured view, online or not, that can_widen is measured against, so a
//! device going offline and back doesn't have reconcile rewrite every stripe.

use crate::fs::{Dev, FsFlag, Fs};
use crate::alloc::{disk_groups::Target, disk_groups_format::TargetEncoded};
use crate::alloc::foreground::{AllocWait, Blocked, OpenBucket, AllocRequest, Watermark};
use crate::btree::{bkey::BkeyV, iter::TransAttempt};
use crate::alloc::buckets::DevUsage;
use crate::alloc::dev_select::DevStripeState;
use crate::data::write::WriteFlags;
use crate::data_structures::array_vec::ArrayVec;
use crate::init::dev::DevsMask;
use crate::sb::members_format::MEMBERS_MAX;
use crate::data::ec::buf::MemWait;
use crate::data::ec::stripe_new::{self, Internal, Slot, StripeBlock, StripeNew, StripeNewBox};
use crate::data::ec::stripe_new_blocks::stripe_alloc_or_reuse;
use crate::errcode::{Errcode, BchError};
use crate::format::{DataType, MemberState, MetadataVersion, BKEY_PTRS_MAX};
use crate::locking::{ByteLock, ExclusiveGuard, Locked, Lockdep};
use crate::debug::trace::events;
use crate::util::{rcu::{read_lock, ReadGuard}, Printbuf};
use crate::{keyed_by, message, new_lock, prt};
use cstruct_macros::{stable_enum, MaybeZeroable};
use pin_init::{pin_data, pin_init};

/// How a disk label's new stripes' buckets are spread across its devices:
/// shared by its heads and repairs, freed only with the filesystem.
#[pin_data]
#[repr(C)]
#[derive(MaybeZeroable)]
pub struct EcDevStripeState {
    #[pin]
    pub lock: Locked<Lockdep<ByteLock>, DevStripes>,

    pub disk_label: u32,
}

keyed_by!(EcDevStripeState, |s| &s.disk_label => u32);

const EC_DRR_SCALE: i32 = 1 << 20;

#[repr(C)]
#[derive(Clone, Copy, MaybeZeroable)]
pub struct DevStripes {
    pub block_stripe: DevStripeState,
    pub parity_stripe: DevStripeState,
    pub drr_credit: [i32; MEMBERS_MAX as usize],
    pub parity_allocs: [u32; MEMBERS_MAX as usize],
    pub stripe_allocs: [u32; MEMBERS_MAX as usize],
    pub parity_cursor: u32,
}

/*
 * open:	the sector allocator can still hand blocks out of this stripe;
 *		it's the stripe head's h->s.
 * filling:	every block has been handed to a writer, but the writers haven't
 *		finished - buckets are still checked out, and the stripe can
 *		only be completed by the writers that already hold them.
 * in_flight:	every bucket has come back, the data is all in, and its task
 *		is creating it. This is the only state guaranteed to make
 *		progress on its own.
 *
 * The filling/in_flight split is what makes it possible to wait on stripe
 * buffer memory safely: a stripe that is filling may never complete (its
 * writers can go away), so blocking on one can deadlock, while an in_flight
 * stripe always drains.
 */
#[stable_enum(closed)]
#[nr]
#[repr(u32)]
pub enum EcStripeNewState {
    open,
    filling,
    in_flight,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeadKey {
    pub disk_label: u32,
    pub algo: u32,
    pub redundancy: u32,
    pub watermark: Watermark,
}

/// The sector allocator's source of erasure coded buckets. Made on first use,
/// freed with the filesystem.
#[pin_data]
#[derive(MaybeZeroable)]
pub struct EcStripeHead {
    #[pin]
    pub lock: Locked<Lockdep<ByteLock>, HeadState>,

    pub key: HeadKey,
}

keyed_by!(EcStripeHead, |h| &h.key => HeadKey);

/// All as of one rw_devs_change_count, set together.
#[derive(Default, MaybeZeroable)]
pub struct HeadDevs {
    pub change_count: usize,
    pub mask:         DevsMask,
    pub nr_active:    u32,
    pub blocksize:    u32,
    /// Too few for the head's redundancy: it makes no stripes
    pub insufficient: bool,
}

#[derive(Default, MaybeZeroable)]
pub struct HeadState {
    pub devs: HeadDevs,

    pub nr_created: u64,

    pub s: Option<StripeNewBox>,
}

fn disk_label_target(disk_label: u32) -> Target {
    if disk_label != 0 { Target::Group(disk_label - 1) } else { Target::Null }
}

impl Fs {
    /// The most common bucket size among @devs; on a tie, the smaller.
    fn ec_pick_blocksize(&self, devs: &DevsMask, rcu: &ReadGuard) -> u32 {
        let sizes = || self.devs_rcu_in(devs.iter_ones(), rcu).map(|ca| u32::from(ca.mi.get().bucket_size));

        sizes()
            .map(|size| (sizes().filter(|&s| s == size).count(), size))
            .fold((0, 0), |best, (nr, size)| {
                if nr > best.0 || (nr == best.0 && size < best.1) { (nr, size) } else { best }
            })
            .1
    }

    /// @blocksize 0: the most common size among them.
    pub fn disk_label_ec_devs(&self, disk_label: u32, blocksize: u32) -> (DevsMask, u32) {
        let mut devs = self.target_rw_devs(DataType::user, disk_label_target(disk_label));
        let rcu = read_lock();

        let all = devs;
        for ca in self.devs_rcu_in(all.iter_ones(), &rcu)
            .filter(|ca| ca.mi.get().durability == 0 || !ca.is_zoned_ec_eligible())
        {
            devs.set(ca.dev_idx.into(), false);
        }

        let blocksize = if blocksize != 0 { blocksize } else { self.ec_pick_blocksize(&devs, &rcu) };

        let all = devs;
        for ca in self.devs_rcu_in(all.iter_ones(), &rcu).filter(|ca| u32::from(ca.mi.get().bucket_size) != blocksize) {
            devs.set(ca.dev_idx.into(), false);
        }
        (devs, blocksize)
    }

    /// redundancy + 2, not + 1: one data block plus parity is worse than
    /// replication. Failure domains count separately: the allocator won't put
    /// two blocks in one.
    pub fn ec_devs_sufficient(&self, devs: &DevsMask, disk_label: u32, redundancy: u32,
                              out: Option<&mut Printbuf>) -> bool {
        let nr_devs = devs.count_ones() as u32;
        let nr_domains = self.target_nr_domains(devs);
        let need = redundancy + 2;

        if nr_devs >= need && nr_domains >= need {
            return true;
        }

        if let Some(out) = out {
            write!(out, "disk_label {disk_label}: {nr_devs} devs, {nr_domains} domains, need {need} of each\n\
                         (disk_label_ec_devs() drops durability 0, and every\n\
                         device whose bucket size isn't the most common one)");
        }
        false
    }

    /// For reconcile, so it doesn't queue EC work that can't progress.
    pub fn can_form_ec_stripe(&self, target: TargetEncoded, redundancy: u32, mut trace: Option<&mut Printbuf>) -> bool {
        if redundancy == 0 {
            if let Some(t) = trace.as_deref_mut() {
                write!(t, "redundancy 0");
            }
            return false;
        }

        let disk_label = match Target::from(target) {
            // not folded to label 0, which would say yes to a target the
            // allocator won't serve
            Target::Group(g) if g > u8::MAX.into() => {
                if let Some(t) = trace.as_deref_mut() {
                    write!(t, "target group {g} > U8_MAX");
                }
                return false;
            }
            Target::Group(g) => g + 1,
            _                => 0,
        };

        let (devs, _) = self.disk_label_ec_devs(disk_label, 0);
        self.ec_devs_sufficient(&devs, disk_label, redundancy, trace)
    }

    /// Configured rw, online or not: what can_widen is measured against. A
    /// label whose group is gone counts every device, as label 0.
    pub fn disk_label_ec_rw_member_devs(&self, disk_label: u32, blocksize: u32) -> DevsMask {
        let rcu = read_lock();
        let mut devs = DevsMask::default();

        let label = match disk_label {
            0 => None,
            l => self.target_to_mask(disk_label_target(l), &rcu),
        };
        let in_label = |ca: &&Dev| label.is_none_or(|t| t[usize::from(ca.dev_idx)]);

        for ca in self.devs_rcu_in(0..self.nr_devices() as usize, &rcu).filter(in_label) {
            let mi = ca.mi.get();
            // not rw_durability(): a device leaves that going offline
            if mi.state == MemberState::rw &&
               mi.durability != 0 &&
               ca.is_zoned_ec_eligible() &&
               mi.data_allowed.contains(DataType::user.into()) &&
               u32::from(mi.bucket_size) == blocksize
            {
                devs.set(ca.dev_idx.into(), true);
            }
        }
        devs
    }

    pub fn ec_rw_member_devs_nr(&self, disk_label: u8, sectors: u16) -> u32 {
        self.disk_label_ec_rw_member_devs(disk_label.into(), sectors.into()).count_ones() as u32
    }
}

// A head is locked from lookup until stripe_head_put(). It hands its stripe on
// when every data block's claimed, when its devices change under a stripe not
// yet allocated, or when the filesystem or a device goes read-only.

pub(crate) type HeadGuard<'f> = ExclusiveGuard<'f, Lockdep<ByteLock>, HeadState>;

fn head_stripe<'g>(g: &'g HeadGuard<'_>) -> Option<&'g StripeNew> {
    g.s.as_deref()
}

/// Hand the stripe @g is filling on to the create path, as it is, with
/// error @err if it's cancelled.
fn stripe_head_detach(fs: &Fs, g: &mut HeadGuard<'_>, err: Option<BchError>) {
    let s = g.s.take().expect("detaching a stripe head's stripe, with none");
    if let Some(err) = err {
        s.err.set_first(err);
    }
    set_pending(fs, s);
}

/// A stripe not yet allocated that devices have left is cancelled.
fn stripe_head_devs_update(fs: &Fs, h: &EcStripeHead, g: &mut HeadGuard<'_>, change_count: usize) {
    let (mask, blocksize) = fs.disk_label_ec_devs(h.key.disk_label, 0);
    let leaving = g.devs.mask & !mask;

    g.devs.change_count = change_count;
    g.devs.nr_active    = mask.count_ones() as u32;
    g.devs.insufficient = !fs.ec_devs_sufficient(&mask, h.key.disk_label, h.key.redundancy, None);
    g.devs.blocksize    = blocksize;
    g.devs.mask         = mask;

    if head_stripe(g).is_some_and(|s| !s.lock().allocated) && !leaving.not_any() {
        stripe_head_detach(fs, g, Some(fs.err(Errcode::EINTR_stripe_head_devs_changed)));
    }
}

/// Locked, made if there's none, its devices brought up to date.
// not inlined: head_get() allocates the stripe's buckets under its frame
#[inline(never)]
pub(crate) fn stripe_head_get<'f>(t: &TransAttempt<'_, 'f>, key: HeadKey)
    -> Result<(&'f EcStripeHead, HeadGuard<'f>), BchError>
{
    let fs = t.fs();
    if key.redundancy == 0 {
        return fs.throw(Errcode::ec_alloc_failed_no_redundancy);
    }
    if fs.flags.get(FsFlag::going_ro) {
        return fs.throw(Errcode::erofs_no_writes_stripe_head_get);
    }

    let h = fs.ec.stripe_heads
        .get_or_insert(&key, pin_init!(EcStripeHead {
            lock <- new_lock!(HeadState::default()),
            key,
        }? BchError))
        .or_else(|_| fs.throw(Errcode::ENOMEM_stripe_head_alloc))?;

    let mut g = h.lock.lock_trans(t)?;
    // the ec stop may have been through this head while we waited
    if fs.flags.get(FsFlag::going_ro) {
        return fs.throw(Errcode::erofs_no_writes_stripe_head_get_waited);
    }

    let count = fs.allocator.rw_devs_change_count.get();
    if g.devs.change_count != count {
        stripe_head_devs_update(fs, h, &mut g, count);
    }

    if g.devs.insufficient {
        return fs.throw(Errcode::ec_alloc_failed_insufficient_devs);
    }
    Ok((h, g))
}

/// Its stripe handed on if every data block's been claimed.
pub(crate) fn stripe_head_put(fs: &Fs, mut g: HeadGuard<'_>) {
    let full = head_stripe(&g).is_some_and(|s| {
        let s = s.lock();
        s.allocated && s.blocks[..s.nr_data() as usize].iter().all(Slot::allocated)
    });
    if full {
        stripe_head_detach(fs, &mut g, None);
    }
}

/// @ca None: the filesystem.
fn stripe_on_dev(s: &Internal, ca: Option<&Dev>) -> bool {
    let Some(ca) = ca else { return true };
    let v = s.new_stripe.stripe().v();

    (0..usize::from(v.nr_blocks)).any(|i| {
        let ob_dev = s.blocks[i].bucket().map(|b| u32::from(b.id().dev()));
        // a carried block has no bucket of ours, only the key's pointer
        ob_dev == Some(ca.dev_idx.into()) ||
            (s.blocks[i].allocated() && v.block_ptrs()[i].dev() == ca.dev_idx)
    })
}

/// @ca None: every stripe, for going read-only - already set, so heads stay
/// empty after.
pub(crate) fn stripe_heads_stop(fs: &Fs, ca: Option<&Dev>) {
    for h in fs.ec.stripe_heads.iter() {
        let mut g = h.lock.lock();
        if head_stripe(&g).is_some_and(|s| stripe_on_dev(&s.lock(), ca)) {
            stripe_head_detach(fs, &mut g, Some(BchError::from(Errcode::erofs_no_writes_stripe_heads_stop)));
        }
    }
}

/// Nothing to read now, but passes keep their numbers.
fn stripes_read(_fs: &Fs) -> Result<(), BchError> {
    Ok(())
}
crate::recovery_pass!(stripes_read => stripes_read);

pub fn ec_exit(fs: &Fs) {
    for h in fs.ec.stripe_heads.iter() {
        let mut g = h.lock.lock();
        if let Some(s) = head_stripe(&g) {
            let s = s.lock();
            let nr_blocks = usize::from(s.new_stripe.stripe().v().nr_blocks);
            assert!(s.blocks[..nr_blocks].iter().all(|b| b.bucket().is_none()),
                    "shutting down with a stripe head's stripe holding buckets");
            drop(s);
            stripe_new::discard_held(fs, g.s.take().expect("just seen"));
        }
    }
    assert!(fs.ec.new_stripes.lock().is_empty(), "shutting down with stripes still being made, or room kept for them");
}

pub(crate) fn stripe_heads_to_text(out: &mut Printbuf, fs: &Fs) {
    for h in fs.ec.stripe_heads.iter() {
        let g = h.lock.lock();
        prt!(out, "disk label {} algo {} redundancy {} {} nr created {}:\n",
             h.key.disk_label, h.key.algo, h.key.redundancy, h.key.watermark.name(), g.nr_created);
        if let Some(s) = head_stripe(&g) {
            stripe_new::new_stripe_to_text(out, fs, s);
        }
    }
}

pub(crate) fn dev_stripe_state_get(fs: &Fs, disk_label: u32) -> Result<&EcDevStripeState, BchError> {
    fs.ec.dev_stripe_states.get_or_insert(&disk_label, pin_init!(EcDevStripeState {
        lock <- new_lock!(::pin_init::zeroed::<DevStripes>()),
        disk_label,
    }? BchError))
}

/// Allocation health tier for EC device selection:
/// 2 = healthy (above stripe watermark or normal+cached, not pressured by copygc)
/// 1 = fallback (above normal watermark or reclaimable cached buckets)
/// 0 = full / unusable right now
pub(crate) fn ec_dev_tier(fs: &Fs, ca: &Dev, usage: &DevUsage) -> u8 {
    let avail_stripe = ca.free_buckets_at(usage, Watermark::stripe);
    let avail_normal = ca.free_buckets_at(usage, Watermark::normal);
    let cached = usage.buckets[DataType::cached];
    let wants_space = fs.copygc.wants_space.get().test(ca.dev_idx.into());

    if (avail_stripe != 0 || (avail_normal != 0 && cached != 0)) && !wants_space {
        2
    } else if avail_normal != 0 || ca.should_invalidate_buckets(usage) != 0 {
        1
    } else {
        0
    }
}

/// Water-filling deterministic DRR device and width selector for new EC stripes.
///
/// Filters out full/pressured disks via two-tier health gating (tier 2 healthy
/// first, falling back to tier 1 only if fewer than redundancy + 2 distinct
/// failure domains are healthy), then accumulates normalized credit proportional
/// to each disk's effective free space (free + reclaimable cached). Homogeneous
/// pools within ~3% of max_free always reach full width; heterogeneous pools
/// automatically adapt width and skip ratio so all disks fill proportionally.
fn ec_select_stripe_devs(fs: &Fs, devs: &DevsMask, redundancy: u32, max_data_blocks: u32,
                         credit: &mut [i32; MEMBERS_MAX as usize]) -> Option<(DevsMask, u32)> {
    let min_blocks = redundancy + 2;
    let max_blocks = if max_data_blocks != 0 {
        (max_data_blocks + redundancy).min(BKEY_PTRS_MAX)
    } else {
        BKEY_PTRS_MAX
    };

    let mut tier2 = DevsMask::default();
    let mut tier1 = DevsMask::default();
    {
        let rcu = read_lock();
        for d in devs.iter_ones() {
            let Some(ca) = fs.dev_rcu(d as u32, &rcu) else { continue };
            let usage = ca.usage_read_fast();
            let tier = ec_dev_tier(fs, ca, &usage);
            if tier >= 2 {
                tier2.set(d, true);
                tier1.set(d, true);
            } else if tier == 1 {
                tier1.set(d, true);
                if ca.free_buckets_at(&usage, Watermark::normal) == 0 &&
                   ca.should_invalidate_buckets(&usage) != 0 {
                    ca.do_invalidates();
                }
            }
        }
    }

    let eligible = if fs.target_nr_domains(&tier2) >= min_blocks {
        tier2
    } else if fs.target_nr_domains(&tier1) >= min_blocks {
        tier1
    } else {
        return None;
    };

    let mut selected = DevsMask::default();
    let mut nr_selected = 0u32;
    {
        let rcu = read_lock();
        let mut max_free = 1u64;
        for d in eligible.iter_ones() {
            if let Some(ca) = fs.dev_rcu(d as u32, &rcu) {
                let usage = ca.usage_read_fast();
                max_free = max_free.max(ca.effective_free_buckets(&usage, Watermark::normal));
            }
        }

        for d in 0..MEMBERS_MAX as usize {
            if !eligible[d] {
                credit[d] = 0;
                continue;
            }
            let eff = fs.dev_rcu(d as u32, &rcu).map_or(1, |ca| {
                let usage = ca.usage_read_fast();
                ca.effective_free_buckets(&usage, Watermark::normal).max(1)
            });
            // ~3% deadband prevents bucket-level jitter from narrowing homogeneous pools
            let inc = if eff.saturating_mul(32) >= max_free.saturating_mul(31) {
                EC_DRR_SCALE
            } else {
                ((u128::from(eff) * u128::from(EC_DRR_SCALE as u32)) / u128::from(max_free))
                    .clamp(1, EC_DRR_SCALE as u128) as i32
            };
            credit[d] = credit[d].saturating_add(inc).min(2 * EC_DRR_SCALE);
        }

        let mut used_domains = ArrayVec::<u16, { BKEY_PTRS_MAX as usize }>::new();
        while nr_selected < max_blocks {
            let mut best: Option<(usize, i32, u64, u16)> = None;
            for d in (eligible & !selected).iter_ones() {
                let domain = fs.dev_failure_domain(d, &rcu);
                if domain != 0 && used_domains.contains(&domain) {
                    continue;
                }
                let c = credit[d];
                let eff = fs.dev_rcu(d as u32, &rcu).map_or(0, |ca| {
                    let usage = ca.usage_read_fast();
                    ca.effective_free_buckets(&usage, Watermark::normal)
                });
                if best.is_none_or(|(_, bc, be, _)| (c, eff) > (bc, be)) {
                    best = Some((d, c, eff, domain));
                }
            }
            let Some((best_d, best_c, _, best_domain)) = best else { break };
            if nr_selected >= min_blocks && best_c < EC_DRR_SCALE {
                break;
            }
            selected.set(best_d, true);
            if best_domain != 0 {
                used_domains.push(best_domain);
            }
            nr_selected += 1;
        }
    }

    if nr_selected < min_blocks {
        return None;
    }

    for d in selected.iter_ones() {
        credit[d] = (credit[d] - EC_DRR_SCALE).max(-EC_DRR_SCALE);
    }
    Some((selected, nr_selected - redundancy))
}

fn alloc_for_head(fs: &Fs, h: &EcStripeHead, g: &mut HeadGuard<'_>,
                  stripe_devs: DevsMask, nr_data: u32)
    -> Result<StripeNewBox, BchError>
{
    let failed = || {
        fs.log().err(message!("failed to allocate new stripe"));
        fs.err(Errcode::ENOMEM_ec_new_stripe_alloc)
    };
    fs.ec.new_stripes.lock().reserve().map_err(|_| failed())?;
    let s = StripeNew::alloc(fs, stripe_devs, h.key.watermark, h.key.disk_label, h.key.algo,
                             nr_data, h.key.redundancy, g.devs.blocksize)
        .map_err(|_| {
            stripe_new::release_held(fs);
            failed()
        })?;
    g.nr_created += 1;
    Ok(s)
}

/// Into new_stripes, in the room kept for it: no longer its maker's.
pub(crate) fn set_pending(fs: &Fs, b: StripeNewBox) {
    {
        let i = b.lock();
        assert!(i.allocated || b.err.load().is_some(),
                "stripe {} handed on, neither allocated nor cancelled", i.new_stripe.idx());
    }

    let mut v = fs.ec.new_stripes.lock();
    v.push_reserved(b);
    v.last().expect("just pushed").fill(&v);
}

/// The first unclaimed block on a device this write may allocate from.
fn pick_block(req: &AllocRequest, i: &Internal) -> Option<usize> {
    let nr_data = i.nr_data() as usize;
    req.devs_sorted.as_slice().iter().find_map(|&dev| {
        (0..nr_data).find(|&j| matches!(&i.blocks[j], Slot::Bucket(StripeBlock::Pinned(b)) if b.id().dev() == dev))
    })
}

fn claim_block(s: &StripeNew, i: &mut Internal, idx: usize) -> OpenBucket {
    let Slot::Bucket(StripeBlock::Pinned(b)) = core::mem::take(&mut i.blocks[idx]) else {
        unreachable!("block {idx}, picked: a pinned block")
    };
    let io = i.io_ref();
    let (claimed, ob) = b.claim(s, idx as u8, io);
    i.blocks[idx] = Slot::Bucket(StripeBlock::Claimed(claimed));
    ob
}

/// @h's stripe allocated, its buffers made and its task started, and a block
/// claimed for this write if given @wp_stripe.
fn head_stage(t: &TransAttempt<'_, '_>, req: &mut AllocRequest, h: &EcStripeHead, g: &mut HeadGuard<'_>,
              wp_stripe: Option<&mut DevStripeState>) -> Result<Option<OpenBucket>, BchError> {
    let fs = t.fs();
    let dev_stripe = dev_stripe_state_get(fs, h.key.disk_label)?;
    if g.s.is_none() {
        let picked = {
            let mut ds = dev_stripe.lock.lock_trans(t)?;
            ec_select_stripe_devs(fs, &g.devs.mask, h.key.redundancy,
                                  req.ec_max_data_blocks.into(), &mut ds.drr_credit)
        };
        let (stripe_devs, nr_data) = match picked {
            Some(v) => v,
            None => {
                // Kick copygc/discards on full disks; non-blocking callers fail fast
                // instead of spinning on doomed bucket allocations.
                let mark = fs.mark_lock().read();
                let rcu = read_lock();
                for ca in fs.devs_rcu_in(g.devs.mask.iter_ones(), &rcu) {
                    let usage = ca.usage_read_fast();
                    let _ = ca.space_coming(&usage, &mark);
                }
                drop(rcu);
                drop(mark);

                if req.flags.contains(WriteFlags::alloc_nowait) || matches!(req.wait, AllocWait::Never) {
                    return fs.throw(Errcode::stripe_insufficient_devices);
                }
                let active = g.devs.nr_active.min(BKEY_PTRS_MAX);
                let nr_data = (active - h.key.redundancy)
                    .min(if req.ec_max_data_blocks != 0 { req.ec_max_data_blocks.into() } else { !0 })
                    .min(fs.target_nr_domains(&g.devs.mask) - h.key.redundancy);
                (g.devs.mask, nr_data)
            }
        };
        let s = alloc_for_head(fs, h, g, stripe_devs, nr_data)?;
        g.s = Some(s);
    }

    let s = g.s.as_deref().expect("the head's stripe, just made");
    let mut i = s.lock();
    if !i.allocated {
        if let Err(e) = stripe_alloc_or_reuse(t, req, dev_stripe, &mut i) {
            // Release stale unallocated stripe so the next attempt re-evaluates healthy devices
            if !e.is_restart() {
                drop(i);
                if let Some(s) = g.s.take() {
                    stripe_new::discard_held(fs, s);
                }
            }
            return Err(e);
        }

        fs.event_inc_trace(events::stripe_alloc, |out| {
            prt!(out, "\nnew: {}", i.new_stripe.stripe().to_text(fs));
            if let Some(r) = &i.reuse {
                prt!(out, "\nold: {}", r.stripe.stripe().to_text(fs));
            }
        });
    }

    // after the stripe's allocation, which clobbers devs_sorted
    let idx = wp_stripe.and_then(|stripe| {
        fs.dev_alloc_list(stripe, req);
        pick_block(req, &i)
    });

    // the buffers are the stripe's as soon as they're made: a retry makes only
    // what's still missing
    t.allocate_dropping_locks_big(|| {
        let seen = Blocked::StripeBuf.events(fs).snapshot();
        let ret = (|| {
            if i.new_buf.is_none() {
                // made while stripes in flight are under the limit - see buf.rs
                let (used, limit) = fs.stripe_buf_mem();
                if used > limit && !matches!(req.wait, AllocWait::Never) {
                    return fs.throw(Errcode::stripe_buf_mem_blocked);
                }
                i.make_bufs(fs)?;
            }
            idx.map_or(Ok(()), |idx| i.new_buf.as_mut().expect("a new stripe's buffer")
                       .alloc_block(fs, idx, MemWait::Building))
        })();
        if let (Err(e), AllocWait::Sync(blocked) | AllocWait::Async(blocked)) = (&ret, &mut req.wait) {
            if e.matches(Errcode::stripe_buf_mem_blocked) {
                *blocked = Some((Blocked::StripeBuf, seen));
            }
        }
        ret
    })?;

    s.launch(&mut i);
    let ob = idx.map(|idx| claim_block(s, &mut i, idx));

    t.verify_not_restarted();
    Ok(ob)
}

/// Errors are ec_alloc_failed subtypes naming the reason: not fatal to the
/// write, which falls back to replication.
pub(crate) fn head_get<'f>(t: &TransAttempt<'_, 'f>, req: &mut AllocRequest, algo: u32,
                           wp_stripe: Option<&mut DevStripeState>)
    -> Result<(&'f EcStripeHead, HeadGuard<'f>, Option<OpenBucket>), BchError>
{
    let fs = t.fs();
    let redundancy = u32::from(req.ec_replicas).wrapping_sub(1);
    // more parity than raid6's: 1.40's
    if redundancy > 2 && fs.request_incompat_feature(MetadataVersion::inline_data_csum).is_err() {
        return fs.throw(Errcode::ec_alloc_failed_redundancy_incompat);
    }
    let disk_label = match Target::from(req.target) {
        Target::Group(g) if g > u8::MAX.into() => return fs.throw(Errcode::ec_alloc_failed_disk_label_too_big),
        Target::Group(g) => g + 1, /* 0 == no label */
        _ => 0,
    };

    let (h, mut g) = stripe_head_get(t, HeadKey { disk_label, algo, redundancy, watermark: req.watermark })?;
    match head_stage(t, req, h, &mut g, wp_stripe) {
        Ok(ob) => Ok((h, g, ob)),
        Err(e) => {
            stripe_head_put(fs, g);
            Err(if e.matches(Errcode::stripe_insufficient_devices) {
                fs.err(Errcode::ec_alloc_failed_stripe_alloc)
            } else {
                e
            })
        }
    }
}

