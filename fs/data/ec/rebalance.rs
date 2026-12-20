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

use crate::alloc::background::alloc_to_v4;
use crate::alloc::backpointers::BackpointerPos;
use crate::alloc::discard::invalidate_one_bucket_by_bps;
use crate::alloc::foreground::Watermark;
use crate::alloc::write_point::WritePointSpecifier;
use crate::btree::bkey::{pos, BkeySC, BkeyV};
use crate::btree::bkey_buf::BkeyBuf;
use crate::btree::iter::{BtreeIter, BtreeIterFlags};
use crate::btree::write_buffer::WbMaybeFlush;
use crate::data::ec::buf::validate_msg;
use crate::data::ec::format::Stripe;
use crate::data::ec::head::ec_dev_tier;
use crate::data::ec::repair::{repair_read, repair_rebuild, stripe_open, RepairRound, StripeBlocks};
use crate::data::ec::stripe::StripeBlockMask;
use crate::data::ec::FsEc;
use crate::data::moving::{BucketMoves, MoveBucketKey, MoveStats, MovingCtxt};
use crate::data::update::{DataUpdateOpts, DataUpdateType};
use sum_refinements::Form;
use crate::errcode::BchError;
use crate::format::{Backpointer, Btree, DataType, BKEY_PTRS_MAX};
use crate::fs::{Dev, Fs, FsFlag};
use crate::init::dev::DevsMask;
use crate::init::zoned::{SUB_STATE_OPEN, SUB_STATE_RESETTING, SUB_STATE_ZONE_OPEN, SUB_WP_MASK};
use crate::os::kernel::cond_resched;
use crate::sb::members_format::MEMBERS_MAX;
use crate::util::alloc::Vec;
use crate::util::place::Contained;
use crate::util::rcu::read_lock;
use crate::util::{vstructs::Validated, Printbuf};
use crate::{here, message, prt};
use cstruct_macros::MaybeZeroable;
use pin_init::stack_pin_init;

const DEFAULT_THRESHOLD_PERMILLE: u32 = 100; // 10.0% utilization spread
const MIN_HYSTERESIS_PERMILLE: u32 = 25;     // 2.5% minimum hysteresis margin
const BATCH_FLUSH_STRIPES: u32 = 4;
const DEFAULT_ZONED_MAX_LIVE_PCT: u32 = 50;  // evacuate zones with <= 50% live sub-buckets
const DEFAULT_ZONED_AUTO_FREE_PCT: u32 = 25; // auto-trigger when free buckets < 25%
const ZONED_OPT_DISABLED: u32 = u32::MAX;

#[derive(MaybeZeroable)]
pub struct EcRebalanceStats {
    pub running:                 AtomicBool,
    pub stop:                    AtomicBool,
    pub zoned_defrag_only:       AtomicBool,
    pub threshold_permille:      AtomicU32,
    /// 0 => DEFAULT_ZONED_MAX_LIVE_PCT, ZONED_OPT_DISABLED => disabled, 1..=95 => custom %
    pub zoned_max_live_pct:      AtomicU32,
    /// 0 => DEFAULT_ZONED_AUTO_FREE_PCT, ZONED_OPT_DISABLED => disabled, 1..=95 => custom %
    pub zoned_auto_free_pct:     AtomicU32,
    pub stripes_scanned:         AtomicU64,
    pub stripes_moved:           AtomicU64,
    pub blocks_moved:            AtomicU64,
    pub parity_only_moved:       AtomicU64,
    pub stripes_skipped:         AtomicU64,
    pub zoned_zones_evacuated:   AtomicU64,
    pub zoned_buckets_evacuated: AtomicU64,
    pub zoned_ec_blocks_moved:   AtomicU64,
}

impl EcRebalanceStats {
    pub fn effective_zoned_max_live_pct(&self) -> u32 {
        match self.zoned_max_live_pct.load(Relaxed) {
            0 => DEFAULT_ZONED_MAX_LIVE_PCT,
            ZONED_OPT_DISABLED => 0,
            v => v.min(95),
        }
    }

    pub fn effective_zoned_auto_free_pct(&self) -> u32 {
        match self.zoned_auto_free_pct.load(Relaxed) {
            0 => DEFAULT_ZONED_AUTO_FREE_PCT,
            ZONED_OPT_DISABLED => 0,
            v => v.min(95),
        }
    }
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
    st.zoned_zones_evacuated.store(0, Relaxed);
    st.zoned_buckets_evacuated.store(0, Relaxed);
    st.zoned_ec_blocks_moved.store(0, Relaxed);

    let zoned_only = st.zoned_defrag_only.swap(false, Relaxed);
    let zoned_max_live = st.effective_zoned_max_live_pct();
    let threshold_pm = st.threshold_permille.load(Relaxed).clamp(10, 500);
    let stats = MoveStats::default();
    stats.reset();

    let Ok(ctxt) = MovingCtxt::new(fs, &stats, WritePointSpecifier::RECONCILE, false, None) else {
        fs.log().err(message!("ec_rebalance: failed to allocate MovingCtxt"));
        st.running.store(false, Relaxed);
        return;
    };

    fs.log().info(message!(
        "ec_rebalance: starting pass (threshold={}.{}%, zoned_only={zoned_only}, zoned_max_live={zoned_max_live}%)",
        threshold_pm / 10, threshold_pm % 10));

    let trans = ctxt.trans();
    let mut cur_idx = 0u64;
    let mut batch_in_flight = 0u32;

    while !zoned_only && !st.stop.load(Relaxed) && !fs.flags.get(FsFlag::going_ro) {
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

    if zoned_max_live != 0 && !st.stop.load(Relaxed) && !fs.flags.get(FsFlag::going_ro) {
        zoned_defrag_pass(fs, &ctxt, st, zoned_max_live);
    }

    fs.log().info(message!(
        "ec_rebalance: finished (scanned={}, moved={}, parity_only={}, skipped={}, \
         zoned_zones={}, zoned_buckets={}, zoned_ec_blocks={})",
        st.stripes_scanned.load(Relaxed),
        st.stripes_moved.load(Relaxed),
        st.parity_only_moved.load(Relaxed),
        st.stripes_skipped.load(Relaxed),
        st.zoned_zones_evacuated.load(Relaxed),
        st.zoned_buckets_evacuated.load(Relaxed),
        st.zoned_ec_blocks_moved.load(Relaxed)));
    st.running.store(false, Relaxed);
}

/// Evacuate fragmented physical SWR zones on sub-bucket zoned devices,
/// starting with the zones holding the fewest live sub-buckets first.
/// Handles both EC stripe/parity sub-buckets (via single-block `repair_rebuild`)
/// and regular/cached sub-buckets (via `evacuate_bucket` / `invalidate_one_bucket_by_bps`),
/// then triggers zone-level `REQ_OP_ZONE_RESET` via discard.
fn zoned_defrag_pass(fs: &Fs, ctxt: &MovingCtxt<'_>, st: &EcRebalanceStats, max_live_pct: u32) {
    let trans = ctxt.trans();
    let _ = trans.write_buffer_flush_sync();

    // (live_sub_buckets, dev_idx, phys_zone)
    let mut candidates: Vec<(u32, u32, u64)> = Vec::new();
    let mut any_reclaimable_empty = false;

    for dev_idx in 0..fs.nr_devices() {
        let Some(ca) = fs.dev_get(dev_idx) else { continue };
        let Some(z) = ca.zoned() else { continue };
        let s = z.sub_buckets_per_zone;
        if s <= 1 || ca.mi.get().state != crate::format::MemberState::rw {
            continue;
        }
        let conv_zones = u64::from(z.nr_conv_zones);
        let nr_zones = u64::from(z.nr_zones);
        let conv_buckets = z.nr_conv_buckets();
        let nbuckets = ca.mi.get().nbuckets;
        if nr_zones <= conv_zones || nbuckets <= conv_buckets {
            continue;
        }
        let swr_zones = (nr_zones - conv_zones) as usize;
        let mut live_counts: Vec<u32> = Vec::new();
        let mut discard_counts: Vec<u32> = Vec::new();
        if live_counts.reserve(swr_zones).is_err() || discard_counts.reserve(swr_zones).is_err() {
            continue;
        }
        for _ in 0..swr_zones {
            let _ = live_counts.push(0);
            let _ = discard_counts.push(0);
        }

        let scan_res = {
            let mut iter = BtreeIter::new(trans, Btree::alloc, pos(u64::from(dev_idx), conv_buckets),
                                          BtreeIterFlags::PREFETCH);
            let max_pos = pos(u64::from(dev_idx), nbuckets.saturating_sub(1));
            iter.for_each_max(trans, max_pos, |_t, _, k| {
                let b = k.k.p.offset;
                let zone = z.bucket_to_zone(b);
                if zone >= conv_zones && zone < nr_zones {
                    let zi = (zone - conv_zones) as usize;
                    let a = alloc_to_v4(k);
                    if a.dirty_sectors != 0 || a.stripe_sectors != 0 || a.cached_sectors != 0 {
                        live_counts[zi] = live_counts[zi].saturating_add(1);
                    } else if a.data_type() == DataType::need_discard {
                        discard_counts[zi] = discard_counts[zi].saturating_add(1);
                    }
                }
                Ok(())
            })
        };
        if scan_res.is_err() {
            continue;
        }

        let manual_defrag = st.zoned_defrag_only.load(Relaxed);
        for zi in 0..swr_zones {
            let zone = conv_zones + zi as u64;
            if z.zone_unwritable(zone) {
                continue;
            }
            let zst = z.zone_sub[zone as usize].load(core::sync::atomic::Ordering::Acquire);
            if (zst & (SUB_STATE_OPEN | SUB_STATE_RESETTING)) != 0 {
                continue;
            }
            let live = live_counts[zi];
            if (zst & SUB_STATE_ZONE_OPEN) != 0 {
                let wp = zst & SUB_WP_MASK;
                if wp == 0 {
                    continue;
                }
                if live == 0 {
                    if ca.zoned_sub_finish_idle_zone(zone) {
                        any_reclaimable_empty = true;
                    }
                } else if manual_defrag && u64::from(live) * 100 <= u64::from(wp) * u64::from(max_live_pct) {
                    if ca.zoned_sub_finish_idle_zone(zone) {
                        let _ = candidates.push((live, dev_idx, zone));
                    }
                }
                continue;
            }
            if live == 0 {
                if discard_counts[zi] != 0 {
                    any_reclaimable_empty = true;
                }
                continue;
            }
            if u64::from(live) * 100 <= u64::from(s) * u64::from(max_live_pct) {
                let _ = candidates.push((live, dev_idx, zone));
            }
        }
    }

    if any_reclaimable_empty {
        fs.do_discards_async();
    }
    if candidates.is_empty() {
        return;
    }

    // Sort sparsest physical zones first (fewest live sub-buckets -> max space reclaimed per MiB)
    candidates.sort_unstable_by_key(|&(live, dev, zone)| (live, dev, zone));

    let mut wb_flush = WbMaybeFlush::new();
    let mut stripe_copy = BkeyBuf::new();

    for &(_live, dev_idx, zone) in &candidates {
        if st.stop.load(Relaxed) || fs.flags.get(FsFlag::going_ro) {
            break;
        }
        let Some(ca) = fs.dev_get(dev_idx) else { continue };
        let Some(z) = ca.zoned() else { continue };
        let s = z.sub_buckets_per_zone;
        let first_b = z.zone_first_bucket(zone);
        let end_b = (first_b + u64::from(s)).min(ca.mi.get().nbuckets);
        let mut moved_any = false;

        for b in first_b..end_b {
            if st.stop.load(Relaxed) || fs.flags.get(FsFlag::going_ro) {
                break;
            }
            let bpos = pos(u64::from(dev_idx), b);
            let alloc_info = trans.lockrestart_do(|t| {
                let mut iter = BtreeIter::new(t, Btree::alloc, bpos,
                                              BtreeIterFlags::SLOTS | BtreeIterFlags::CACHED);
                let Some(k) = iter.peek_slot(t)? else {
                    return Ok(None);
                };
                let a = alloc_to_v4(k);
                Ok(Some((a.data_type(), a.generation, a.dirty_sectors, a.cached_sectors, a.stripe_sectors, a.stripe_refcount)))
            });
            let Ok(Some((dt, bgen, dirty, cached, stripe_secs, stripe_ref))) = alloc_info else {
                continue;
            };
            if dirty == 0 && cached == 0 && stripe_secs == 0 {
                continue;
            }

            // Case 1: EC stripe data or parity sub-bucket -> relocate owning stripe block(s)
            if stripe_ref != 0 || matches!(dt, DataType::stripe | DataType::parity) {
                let mut stripe_idxs: Vec<u64> = Vec::new();
                let bp_range = BackpointerPos::bucket_range(&ca, bpos);
                let _ = trans.lockrestart_do(|t| {
                    stripe_idxs.clear();
                    let mut iter = BtreeIter::new(t, Btree::backpointers, *bp_range.start(), BtreeIterFlags::empty());
                    while let Some(k) = iter.peek_max(t, *bp_range.end())? {
                        if let Some(bp) = k.arm::<Backpointer>() {
                            if bp.v().target().btree == Btree::stripes {
                                let idx = bp.v().pos.offset;
                                if !stripe_idxs.contains(&idx) {
                                    let _ = stripe_idxs.push(idx);
                                }
                            }
                        }
                        iter.advance();
                    }
                    Ok(())
                });

                for sidx in stripe_idxs {
                    if st.stop.load(Relaxed) || fs.flags.get(FsFlag::going_ro) {
                        break;
                    }
                    if evacuate_zoned_stripe_block(fs, ctxt, &mut stripe_copy, sidx, dev_idx, b) {
                        st.zoned_ec_blocks_moved.fetch_add(1, Relaxed);
                        moved_any = true;
                    }
                }
                continue;
            }

            // Case 2: Non-EC dirty user sub-bucket -> evacuate via MovingCtxt
            if dirty != 0 {
                let data_opts = DataUpdateOpts {
                    type_: DataUpdateType::copygc,
                    ..::pin_init::zeroed()
                };
                stack_pin_init!(let moves = BucketMoves::new());
                let res = ctxt.evacuate_bucket(&moves, MoveBucketKey { bucket: bpos, generation: u32::from(bgen) }, data_opts);
                ctxt.flush_all();
                if res.is_ok() {
                    st.zoned_buckets_evacuated.fetch_add(1, Relaxed);
                    moved_any = true;
                }
            } else if cached != 0 {
                // Case 3: Cached-only sub-bucket pinning this zone -> invalidate
                if invalidate_one_bucket_by_bps(trans, &ca, bpos, bgen, &mut wb_flush).is_ok() {
                    st.zoned_buckets_evacuated.fetch_add(1, Relaxed);
                    moved_any = true;
                }
            }
        }

        if moved_any {
            ctxt.flush_all();
            let _ = trans.write_buffer_flush_sync();
            let _ = fs.journal_flush();
            fs.do_discards_async();
            st.zoned_zones_evacuated.fetch_add(1, Relaxed);
        }
        cond_resched();
    }
}

/// Relocate the single EC block at `(src_dev, src_bucket)` in stripe `stripe_idx`
/// off a fragmented physical zone onto a fresh bucket (allocating from a fresh
/// non-fragmented zone on `src_dev`, preserving exact stripe failure domains).
fn evacuate_zoned_stripe_block(fs: &Fs, ctxt: &MovingCtxt<'_>, stripe_copy: &mut BkeyBuf,
                               stripe_idx: u64, src_dev: u32, src_bucket: u64) -> bool {
    let trans = ctxt.trans();
    if fs.stripe_is_open(stripe_idx) {
        return false;
    }
    let Ok(Some(h)) = stripe_open(trans, stripe_idx) else {
        return false;
    };
    let reloaded = trans.lockrestart_do(|t| {
        let mut iter = BtreeIter::new(t, Btree::stripes, pos(0, stripe_idx),
                                      BtreeIterFlags::CACHED | BtreeIterFlags::INTENT);
        let Some(k) = iter.peek_slot(t)?.filter(|k| k.is::<Stripe>()) else {
            return Ok(false);
        };
        stripe_copy.set_key(k);
        Ok(true)
    });
    if !matches!(reloaded, Ok(true)) {
        drop(h);
        return false;
    }
    let Some(s) = BkeySC::from(&*stripe_copy).arm::<Stripe>() else {
        drop(h);
        return false;
    };

    let v = s.v();
    let nr_data = v.nr_data() as usize;
    let mut blk_idx = None;
    for (i, ptr) in v.block_ptrs().iter().enumerate() {
        if u32::from(ptr.dev()) == src_dev {
            let rcu = read_lock();
            if fs.dev_rcu(src_dev, &rcu).is_some_and(|ca| ca.sector_to_bucket(ptr.offset()) == src_bucket) {
                blk_idx = Some(i);
                break;
            }
        }
    }
    let Some(blk_idx) = blk_idx else {
        drop(h);
        return false;
    };

    let Ok(b) = StripeBlocks::get(fs, s) else {
        drop(h);
        return false;
    };
    if b.live.not_any() || b.bad.any() {
        drop(h);
        return false;
    }

    let (mut buf, read_all) = match repair_read(trans, s, b.live) {
        Ok(val) => val,
        Err(_) => {
            drop(h);
            return false;
        }
    };
    if read_all && validate_msg(fs, s, &mut buf, true, b.live, here!()).is_err() {
        drop(h);
        return false;
    }

    // Carry every other live data block in place; move ONLY blk_idx if it is
    // a live data block (if parity block, move_ is empty -> parity-only move!).
    let mut carry = b.live;
    carry.set(blk_idx, false);
    let mut move_ = StripeBlockMask::ZERO;
    if blk_idx < nr_data && b.live[blk_idx] {
        move_.set(blk_idx, true);
    }

    // Keep the exact set of devices currently in the stripe: src_dev is already
    // domain-disjoint from every other block, and since the fragmented zone has
    // wp_sub == sub_per_zone, repair_rebuild() allocates a brand-new sub-bucket
    // in a fresh open/empty zone on src_dev (or any other eligible device).
    let mut devs = DevsMask::default();
    for ptr in v.block_ptrs() {
        let d = usize::from(ptr.dev());
        if d < MEMBERS_MAX as usize {
            devs.set(d, true);
        }
    }

    let redundancy = u32::from(v.nr_redundant);
    stack_pin_init!(let moves = BucketMoves::new());
    let round = RepairRound { trans, moving: ctxt.shared(), moves: &moves };
    let res = repair_rebuild(&round, s, h, buf, devs, carry, move_, redundancy);
    ctxt.flush_all();
    res.is_ok()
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
        st.zoned_defrag_only.store(false, Relaxed);
        st.stop.store(false, Relaxed);
        self.ec.rebalance_work.queue(self.write_ref_wq());
        Ok(())
    }

    pub fn trigger_zoned_defrag(&self, arg: u32) -> Result<(), BchError> {
        let st = &self.ec.rebalance;
        if arg == 0 {
            st.stop.store(true, Relaxed);
            return Ok(());
        }
        if arg >= 2 {
            st.zoned_max_live_pct.store(arg.clamp(1, 95), Relaxed);
        } else if st.zoned_max_live_pct.load(Relaxed) == ZONED_OPT_DISABLED {
            st.zoned_max_live_pct.store(DEFAULT_ZONED_MAX_LIVE_PCT, Relaxed);
        }
        st.zoned_defrag_only.store(true, Relaxed);
        st.stop.store(false, Relaxed);
        self.ec.rebalance_work.queue(self.write_ref_wq());
        Ok(())
    }

    pub fn set_ec_rebalance_zoned_defrag(&self, arg: u32) {
        let v = if arg == 0 { ZONED_OPT_DISABLED } else { arg.clamp(1, 95) };
        self.ec.rebalance.zoned_max_live_pct.store(v, Relaxed);
    }

    pub fn set_zoned_defrag_auto_free_pct(&self, arg: u32) {
        let v = if arg == 0 { ZONED_OPT_DISABLED } else { arg.clamp(1, 95) };
        self.ec.rebalance.zoned_auto_free_pct.store(v, Relaxed);
    }

    /// Auto-trigger zoned fragmentation compaction when a sub-bucket zoned
    /// device's free capacity drops below `zoned_auto_free_pct`.
    pub fn zoned_maybe_auto_defrag(&self, ca: &Dev) {
        let st = &self.ec.rebalance;
        if st.running.load(Relaxed) || self.flags.get(FsFlag::going_ro) {
            return;
        }
        let auto_pct = st.effective_zoned_auto_free_pct();
        let max_live = st.effective_zoned_max_live_pct();
        if auto_pct == 0 || max_live == 0 {
            return;
        }
        let Some(z) = ca.zoned() else { return };
        if z.sub_buckets_per_zone <= 1 {
            return;
        }
        let swr_buckets = ca.mi.get().nbuckets.saturating_sub(z.nr_conv_buckets());
        if swr_buckets == 0 {
            return;
        }
        let usage = ca.usage_read_fast();
        let free = usage.buckets[DataType::free];
        if free.saturating_mul(100) < swr_buckets.saturating_mul(u64::from(auto_pct)) {
            st.zoned_defrag_only.store(true, Relaxed);
            st.stop.store(false, Relaxed);
            self.ec.rebalance_work.queue(self.write_ref_wq());
        }
    }

    pub fn ec_rebalance_status_to_text(&self, out: &mut Printbuf) {
        let st = &self.ec.rebalance;
        let pm = st.threshold_permille.load(Relaxed);
        let pm = if pm == 0 { DEFAULT_THRESHOLD_PERMILLE } else { pm };
        prt!(out, "state:                   {}\n", if st.running.load(Relaxed) { "running" } else { "idle" });
        prt!(out, "ec_single_write:         {}\n", u8::from(self.ec.single_write.load(Relaxed)));
        prt!(out, "threshold_pct:           {}.{}\n", pm / 10, pm % 10);
        prt!(out, "zoned_defrag_max_live:   {}%\n", st.effective_zoned_max_live_pct());
        prt!(out, "zoned_auto_free_pct:     {}%\n", st.effective_zoned_auto_free_pct());
        prt!(out, "stripes_scanned:         {}\n", st.stripes_scanned.load(Relaxed));
        prt!(out, "stripes_moved:           {}\n", st.stripes_moved.load(Relaxed));
        prt!(out, "blocks_moved:            {}\n", st.blocks_moved.load(Relaxed));
        prt!(out, "parity_only_moved:       {}\n", st.parity_only_moved.load(Relaxed));
        prt!(out, "stripes_skipped:         {}\n", st.stripes_skipped.load(Relaxed));
        prt!(out, "zoned_zones_evacuated:   {}\n", st.zoned_zones_evacuated.load(Relaxed));
        prt!(out, "zoned_buckets_evacuated: {}\n", st.zoned_buckets_evacuated.load(Relaxed));
        prt!(out, "zoned_ec_blocks_moved:   {}\n", st.zoned_ec_blocks_moved.load(Relaxed));

        let rcu = read_lock();
        prt!(out, "ec_devices:\n");
        for d in 0..self.nr_devices() {
            let Some(ca) = self.dev_rcu(d, &rcu) else { continue };
            let mi = ca.mi.get();
            if mi.state != crate::format::MemberState::rw || mi.durability == 0 || !ca.is_zoned_ec_eligible()
                || !mi.data_allowed.contains(DataType::user.into())
            {
                continue;
            }
            let usable = mi.nbuckets.saturating_sub(u64::from(mi.first_bucket)).max(1);
            let usage = ca.usage_read_fast();
            let eff_free = ca.effective_free_buckets(&usage, Watermark::normal).min(usable);
            let used_pm = 1000u32.saturating_sub(((u128::from(eff_free) * 1000) / u128::from(usable)) as u32);
            let tier = ec_dev_tier(self, ca, &usage);
            prt!(out, "  dev-{d} ({ca}): used={}.{}% eff_free={eff_free}/{usable} stripe={} parity={} tier={tier}{}\n",
                 used_pm / 10, used_pm % 10,
                 usage.buckets[DataType::stripe], usage.buckets[DataType::parity],
                 if ca.is_zoned() { " [zoned-sub]" } else { "" });
        }
    }
}
