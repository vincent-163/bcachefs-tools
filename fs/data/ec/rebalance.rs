// SPDX-License-Identifier: GPL-2.0

//! In-place erasure-coded stripe rebalance.
//!
//! Relocates individual EC stripe blocks (preferring parity-only zero-extent-update
//! moves first, then live data blocks) off over-utilized devices onto healthier,
//! substantially less-full EC-eligible devices using `repair_rebuild()`.
//!
//! All other live data blocks of each stripe are carried in place with zero
//! rewrite, preserving atomic crash safety and requiring zero on-disk format changes.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};

use crate::alloc::foreground::Watermark;
use crate::alloc::write_point::WritePointSpecifier;
use crate::btree::bkey::{pos, BkeySC, BkeyV};
use crate::btree::bkey_buf::BkeyBuf;
use crate::btree::iter::{BtreeIter, BtreeIterFlags};
use crate::data::ec::buf::validate_msg;
use crate::data::ec::format::Stripe;
use crate::data::ec::head::ec_dev_tier;
use crate::data::ec::repair::{repair_read, repair_rebuild, stripe_open, RepairRound, StripeBlocks};
use crate::data::ec::stripe::StripeBlockMask;
use crate::data::ec::FsEc;
use crate::data::moving::{BucketMoves, MoveStats, MovingCtxt};
use sum_refinements::Form;
use crate::errcode::BchError;
use crate::format::{Btree, DataType, BKEY_PTRS_MAX};
use crate::fs::{Fs, FsFlag};
use crate::init::dev::DevsMask;
use crate::os::kernel::cond_resched;
use crate::sb::members_format::MEMBERS_MAX;
use crate::util::place::Contained;
use crate::util::rcu::read_lock;
use crate::util::{vstructs::Validated, Printbuf};
use crate::{here, message, prt};
use cstruct_macros::MaybeZeroable;
use pin_init::stack_pin_init;

const DEFAULT_THRESHOLD_PERMILLE: u32 = 100; // 10.0% utilization spread
const MIN_HYSTERESIS_PERMILLE: u32 = 25;     // 2.5% minimum hysteresis margin
const BATCH_FLUSH_STRIPES: u32 = 4;

#[derive(MaybeZeroable)]
pub struct EcRebalanceStats {
    pub running:            AtomicBool,
    pub stop:               AtomicBool,
    pub threshold_permille: AtomicU32,
    pub stripes_scanned:    AtomicU64,
    pub stripes_moved:      AtomicU64,
    pub blocks_moved:       AtomicU64,
    pub parity_only_moved:  AtomicU64,
    pub stripes_skipped:    AtomicU64,
}

#[derive(Clone, Copy, Default)]
struct DevUtil {
    eligible:      bool,
    tier:          u8,
    used_permille: u32,
}

fn snapshot_ec_utils(fs: &Fs, disk_label: u32, blocksize: u32) -> (DevsMask, [DevUtil; MEMBERS_MAX as usize]) {
    let (ec_devs, _) = fs.disk_label_ec_devs(disk_label, blocksize);
    let mut utils = [DevUtil::default(); MEMBERS_MAX as usize];
    let rcu = read_lock();

    for d in ec_devs.iter_ones() {
        let Some(ca) = fs.dev_rcu(d as u32, &rcu) else { continue };
        let mi = ca.mi.get();
        let usable = mi.nbuckets.saturating_sub(u64::from(mi.first_bucket)).max(1);
        let usage = ca.usage_read_fast();
        let eff_free = ca.effective_free_buckets(&usage, Watermark::normal).min(usable);
        let free_pm = ((u128::from(eff_free) * 1000) / u128::from(usable)) as u32;
        let used_pm = 1000u32.saturating_sub(free_pm);
        let tier = ec_dev_tier(fs, ca, &usage);
        utils[d] = DevUtil {
            eligible: true,
            tier,
            used_permille: used_pm,
        };
    }

    (ec_devs, utils)
}

struct RebalancePlan {
    src_block:   usize,
    src_dev:     usize,
    parity_only: bool,
    carry:       StripeBlockMask,
    move_:       StripeBlockMask,
    devs:        DevsMask,
}

fn plan_stripe_rebalance(fs: &Fs, s: BkeySC<'_, Stripe<Validated>>, b: StripeBlocks,
                         threshold_pm: u32) -> Option<RebalancePlan> {
    let v = s.v();
    let nr_blocks = usize::from(v.nr_blocks);
    let nr_data = v.nr_data() as usize;
    let nr_parity = usize::from(v.nr_redundant);
    if nr_blocks == 0 || nr_parity == 0 || b.live.not_any() || b.bad.any()
        || v.needs_reconcile() || v.needs_raise()
    {
        return None;
    }

    let (ec_devs, utils) = snapshot_ec_utils(fs, v.disk_label.into(), v.sectors.get().into());
    if (ec_devs.count_ones() as usize) <= nr_blocks {
        return None;
    }

    let mut in_stripe = DevsMask::default();
    for i in 0..nr_blocks {
        let d = usize::from(v.block_ptrs()[i].dev());
        if d < MEMBERS_MAX as usize {
            in_stripe.set(d, true);
        }
    }

    // Find the emptiest tier-2 healthy EC device not currently holding a block of this stripe
    let mut min_outside_used = u32::MAX;
    for d in (ec_devs & !in_stripe).iter_ones() {
        let u = utils[d];
        if u.eligible && u.tier >= 2 {
            min_outside_used = min_outside_used.min(u.used_permille);
        }
    }
    if min_outside_used == u32::MAX {
        return None;
    }

    let hysteresis = (threshold_pm / 2).max(MIN_HYSTERESIS_PERMILLE);

    // Pick the block on the most over-utilized device (preferring parity blocks on tie
    // or whenever a parity block already crosses threshold: zero extent-pointer updates)
    let mut best_src: Option<(usize, usize, u32, bool)> = None;
    for i in 0..nr_blocks {
        let is_parity = i >= nr_data;
        if !is_parity && !b.live[i] {
            continue;
        }
        let d = usize::from(v.block_ptrs()[i].dev());
        if d >= MEMBERS_MAX as usize || !utils[d].eligible {
            continue;
        }
        let used = utils[d].used_permille;
        let pressured = utils[d].tier <= 1 && used >= min_outside_used.saturating_add(50);
        let spread_ok = used >= min_outside_used.saturating_add(threshold_pm);
        if !spread_ok && !pressured {
            continue;
        }
        let better = match best_src {
            None => true,
            Some((_, _, bu, bp)) => (used, is_parity) > (bu, bp),
        };
        if better {
            best_src = Some((i, d, used, is_parity));
        }
    }

    let (src_block, src_dev, src_used, parity_only) = best_src?;

    let mut carry = b.live;
    let mut move_ = StripeBlockMask::ZERO;
    if !parity_only {
        carry.set(src_block, false);
        move_.set(src_block, true);
    }

    let mut carried_devs = DevsMask::default();
    let mut old_parity_devs = DevsMask::default();
    for i in carry.iter_ones() {
        let d = usize::from(v.block_ptrs()[i].dev());
        if d < MEMBERS_MAX as usize {
            carried_devs.set(d, true);
        }
    }
    for i in nr_data..nr_blocks {
        let d = usize::from(v.block_ptrs()[i].dev());
        if d < MEMBERS_MAX as usize && d != src_dev && utils[d].eligible && utils[d].tier >= 2 {
            old_parity_devs.set(d, true);
        }
    }

    // Collect distinct failure domains already pinned by carried data blocks
    let rcu = read_lock();
    let mut carried_domains = [0u16; BKEY_PTRS_MAX as usize];
    let mut nr_carried_domains = 0usize;
    for d in carried_devs.iter_ones() {
        let dom = fs.dev_failure_domain(d, &rcu);
        if dom != 0 && nr_carried_domains < carried_domains.len() {
            carried_domains[nr_carried_domains] = dom;
            nr_carried_domains += 1;
        }
    }

    // Strictly emptier destination devices (by hysteresis margin) outside the stripe
    let mut dst_devs = DevsMask::default();
    for d in (ec_devs & !in_stripe).iter_ones() {
        if d == src_dev || !utils[d].eligible || utils[d].tier < 2 {
            continue;
        }
        if utils[d].used_permille.saturating_add(hysteresis) > src_used {
            continue;
        }
        let dom = fs.dev_failure_domain(d, &rcu);
        if dom != 0 && carried_domains[..nr_carried_domains].contains(&dom) {
            continue;
        }
        dst_devs.set(d, true);
    }
    drop(rcu);

    if dst_devs.not_any() {
        return None;
    }

    // Allowed allocation mask for repair_rebuild: strictly excludes src_dev and carried_devs.
    // Includes dst_devs plus healthy non-src old parity devices (net 0 buckets on old parity,
    // -1 on src_dev, +1 on dst_dev).
    let mut alloc_devs = dst_devs | (old_parity_devs & !carried_devs);
    alloc_devs.set(src_dev, false);

    let need_new = nr_parity as u32 + u32::from(!parity_only);
    if fs.target_nr_domains(&alloc_devs) < need_new {
        return None;
    }

    Some(RebalancePlan {
        src_block,
        src_dev,
        parity_only,
        carry,
        move_,
        devs: alloc_devs | carried_devs,
    })
}

pub(crate) fn ec_rebalance_work(ec: &FsEc) {
    let fs = ec.container();
    let st = &ec.rebalance;

    if st.running.swap(true, Relaxed) {
        return;
    }
    st.stop.store(false, Relaxed);
    st.stripes_scanned.store(0, Relaxed);
    st.stripes_moved.store(0, Relaxed);
    st.blocks_moved.store(0, Relaxed);
    st.parity_only_moved.store(0, Relaxed);
    st.stripes_skipped.store(0, Relaxed);

    let threshold_pm = st.threshold_permille.load(Relaxed).clamp(10, 500);
    let stats = MoveStats::default();
    stats.reset();

    let Ok(ctxt) = MovingCtxt::new(fs, &stats, WritePointSpecifier::RECONCILE, false, None) else {
        fs.log().err(message!("ec_rebalance: failed to allocate MovingCtxt"));
        st.running.store(false, Relaxed);
        return;
    };

    fs.log().info(message!(
        "ec_rebalance: starting pass (threshold={}.{}%)",
        threshold_pm / 10, threshold_pm % 10));

    let trans = ctxt.trans();
    let mut cur_idx = 0u64;
    let mut batch_in_flight = 0u32;

    while !st.stop.load(Relaxed) && !fs.flags.get(FsFlag::going_ro) {
        if ctxt.ratelimit().is_err() {
            break;
        }

        // Fetch next candidate stripe key from Btree::stripes
        let next_key: Result<Option<(u64, BkeyBuf)>, BchError> = trans.lockrestart_do(|t| {
            let mut iter = BtreeIter::new(t, Btree::stripes, pos(0, cur_idx), BtreeIterFlags::PREFETCH);
            while let Some(k) = iter.peek(t)? {
                if k.is::<Stripe>() {
                    return Ok(Some((k.k.p.offset, BkeyBuf::from_key(k))));
                }
                iter.advance();
            }
            Ok(None)
        });

        let Ok(Some((idx, key_buf))) = next_key else {
            break;
        };
        cur_idx = idx.saturating_add(1);
        st.stripes_scanned.fetch_add(1, Relaxed);

        if fs.stripe_is_open(idx) {
            st.stripes_skipped.fetch_add(1, Relaxed);
            continue;
        }

        let Some(s_pre) = BkeySC::from(&key_buf).arm::<Stripe>() else { continue };
        let Ok(b_pre) = StripeBlocks::get(fs, s_pre) else {
            st.stripes_skipped.fetch_add(1, Relaxed);
            continue;
        };
        if plan_stripe_rebalance(fs, s_pre, b_pre, threshold_pm).is_none() {
            st.stripes_skipped.fetch_add(1, Relaxed);
            if st.stripes_scanned.load(Relaxed) % 256 == 0 {
                trans.unlock_long();
                cond_resched();
            }
            continue;
        }

        // Open stripe exclusively and re-plan against the live stripe state
        let h = match stripe_open(trans, idx) {
            Ok(Some(h)) => h,
            Ok(None) => {
                st.stripes_skipped.fetch_add(1, Relaxed);
                continue;
            }
            Err(_) => break,
        };

        let mut live_key = BkeyBuf::new();
        let reloaded = trans.lockrestart_do(|t| {
            let mut iter = BtreeIter::new(t, Btree::stripes, pos(0, idx),
                                          BtreeIterFlags::CACHED | BtreeIterFlags::INTENT);
            let Some(k) = iter.peek_slot(t)?.filter(|k| k.is::<Stripe>()) else {
                return Ok(false);
            };
            live_key.set_key(k);
            Ok(true)
        });
        if !matches!(reloaded, Ok(true)) {
            drop(h);
            st.stripes_skipped.fetch_add(1, Relaxed);
            continue;
        }

        let s = BkeySC::from(&live_key).arm::<Stripe>().expect("reloaded stripe");
        let Ok(b) = StripeBlocks::get(fs, s) else {
            drop(h);
            st.stripes_skipped.fetch_add(1, Relaxed);
            continue;
        };
        let Some(plan) = plan_stripe_rebalance(fs, s, b, threshold_pm) else {
            drop(h);
            st.stripes_skipped.fetch_add(1, Relaxed);
            continue;
        };

        let (mut buf, read_all) = match repair_read(trans, s, b.live) {
            Ok(v) => v,
            Err(_) => {
                drop(h);
                st.stripes_skipped.fetch_add(1, Relaxed);
                continue;
            }
        };
        if read_all && validate_msg(fs, s, &mut buf, true, b.live, here!()).is_err() {
            drop(h);
            st.stripes_skipped.fetch_add(1, Relaxed);
            continue;
        }

        let redundancy = u32::from(s.v().nr_redundant);
        stack_pin_init!(let moves = BucketMoves::new());
        let r = RepairRound { trans, moving: ctxt.shared(), moves: &moves };
        let res = repair_rebuild(&r, s, h, buf, plan.devs, plan.carry, plan.move_, redundancy);
        ctxt.wait_until(|| moves.drained().then_some(()));

        match res {
            Ok(()) => {
                st.stripes_moved.fetch_add(1, Relaxed);
                st.blocks_moved.fetch_add(1, Relaxed);
                if plan.parity_only {
                    st.parity_only_moved.fetch_add(1, Relaxed);
                }
                batch_in_flight += 1;
                if batch_in_flight >= BATCH_FLUSH_STRIPES {
                    ctxt.flush_all();
                    batch_in_flight = 0;
                }
            }
            Err(_) => {
                st.stripes_skipped.fetch_add(1, Relaxed);
                ctxt.flush_all();
                batch_in_flight = 0;
            }
        }

        let _ = (plan.src_block, plan.src_dev);
        cond_resched();
    }

    ctxt.flush_all();
    fs.log().info(message!(
        "ec_rebalance: finished (scanned={}, moved={}, parity_only={}, skipped={})",
        st.stripes_scanned.load(Relaxed),
        st.stripes_moved.load(Relaxed),
        st.parity_only_moved.load(Relaxed),
        st.stripes_skipped.load(Relaxed)));
    st.running.store(false, Relaxed);
}

impl Fs {
    pub fn trigger_ec_rebalance(&self, arg: u32) -> Result<(), BchError> {
        let st = &self.ec.rebalance;
        if arg == 0 {
            st.stop.store(true, Relaxed);
            return Ok(());
        }
        let threshold_pm = if arg == 1 {
            DEFAULT_THRESHOLD_PERMILLE
        } else {
            (arg.clamp(2, 50)) * 10
        };
        st.threshold_permille.store(threshold_pm, Relaxed);
        st.stop.store(false, Relaxed);
        self.ec.rebalance_work.queue(self.write_ref_wq());
        Ok(())
    }

    pub fn ec_rebalance_status_to_text(&self, out: &mut Printbuf) {
        let st = &self.ec.rebalance;
        let pm = st.threshold_permille.load(Relaxed);
        let pm = if pm == 0 { DEFAULT_THRESHOLD_PERMILLE } else { pm };
        prt!(out, "state:              {}\n", if st.running.load(Relaxed) { "running" } else { "idle" });
        prt!(out, "threshold_pct:      {}.{}\n", pm / 10, pm % 10);
        prt!(out, "stripes_scanned:    {}\n", st.stripes_scanned.load(Relaxed));
        prt!(out, "stripes_moved:      {}\n", st.stripes_moved.load(Relaxed));
        prt!(out, "blocks_moved:       {}\n", st.blocks_moved.load(Relaxed));
        prt!(out, "parity_only_moved:  {}\n", st.parity_only_moved.load(Relaxed));
        prt!(out, "stripes_skipped:    {}\n", st.stripes_skipped.load(Relaxed));

        let rcu = read_lock();
        prt!(out, "ec_devices:\n");
        for d in 0..self.nr_devices() {
            let Some(ca) = self.dev_rcu(d, &rcu) else { continue };
            let mi = ca.mi.get();
            if mi.state != crate::format::MemberState::rw || mi.durability == 0 || ca.is_zoned()
                || !mi.data_allowed.contains(DataType::user.into())
            {
                continue;
            }
            let usable = mi.nbuckets.saturating_sub(u64::from(mi.first_bucket)).max(1);
            let usage = ca.usage_read_fast();
            let eff_free = ca.effective_free_buckets(&usage, Watermark::normal).min(usable);
            let used_pm = 1000u32.saturating_sub(((u128::from(eff_free) * 1000) / u128::from(usable)) as u32);
            let tier = ec_dev_tier(self, ca, &usage);
            prt!(out, "  dev-{d} ({ca}): used={}.{}% eff_free={eff_free}/{usable} stripe={} parity={} tier={tier}\n",
                 used_pm / 10, used_pm % 10,
                 usage.buckets[DataType::stripe], usage.buckets[DataType::parity]);
        }
    }
}
