// SPDX-License-Identifier: GPL-2.0

//! Host-Managed SMR / Zoned Block Device (ZBD) runtime state, logical
//! sub-bucket sequential zone allocation, asynchronous zone close/pad/finish
//! worker, mount-time WP reconciliation, and observability (sysfs / debugfs).

use core::sync::atomic::{fence, AtomicU32, AtomicU8, Ordering::{AcqRel, Acquire, Relaxed, Release, SeqCst}};

use pin_init::Zeroable;

use crate::alloc::background::alloc_to_v4;
use crate::alloc::backpointers::BackpointerPos;
use crate::alloc::foreground::OpenBucketSlot;
use crate::btree::bkey::pos;
use crate::btree::iter::{BtreeIter, BtreeIterFlags};
use crate::btree_trans;
use crate::data_structures::array_vec::ArrayVec;
use crate::debug::trace::events;
use crate::errcode::{BchError, Errcode};
use crate::format::{Btree, DataType, Sb, SbFeature};
use crate::fs::{Dev, Fs, FsFlag};
use crate::os::blkdev::{self, BlockDevice};
use crate::os::workqueue::Queue;
use crate::os::zoned::{ZoneCond, ZoneMgmtOp};
use crate::sb::members::DevWriteRefKind;
use crate::util::alloc::{kbox_new, KBox, Vec};
use crate::util::errno::Errno;
use crate::util::futex::EventCount;
use crate::util::late::LateInit;
use crate::util::rcu::read_lock;
use crate::util::Printbuf;
use crate::{message, prt};

pub const ZONE_FLAG_CONV: u8 = 1 << 0;
pub const ZONE_FLAG_OFFLINE: u8 = 1 << 1;
pub const ZONE_FLAG_READONLY: u8 = 1 << 2;
pub const ZONE_FLAG_QUARANTINE: u8 = 1 << 3;
/// Idle hardware-open zone whose current `wp_sub` bucket is permanently
/// unallocatable (`data_type != free` or `bucket_nouse`): skipped by
/// `bucket_alloc_zoned_open_sub()` and prioritized for `ZONE_FINISH` by
/// `zoned_sub_reclaim_idle_open_zone()` so a single stale zone can never
/// poison global open-zone packing.
pub const ZONE_FLAG_FINISH_HINT: u8 = 1 << 4;
/// Physical zone (in `sub_buckets_per_zone > 1` mode) was scanned by
/// `do_discards` and still has at least one live sub-bucket; skip redundant
/// full-zone `Btree::alloc` scans until a sub-bucket in this zone transitions
/// to empty (`need_discard` / `free`).
pub const ZONE_FLAG_DISCARD_SKIP: u8 = 1 << 5;
/// Physical zone had all sub-buckets empty and past journal rewind except an
/// open sub-bucket or in-flight reset; the close/reset-done path enqueues the
/// zone for targeted discard re-check and wakes `do_discards_async()`.
pub const ZONE_FLAG_DISCARD_WAIT_CLOSE: u8 = 1 << 6;

/// Lock-free open-zone slot table capacity (covers typical `max_open_zones`
/// up to 128 in O(open_zones) without scanning 100k+ zones; overflow falls
/// back cleanly to a full `zone_sub` scan).
pub const ZONED_OPEN_SLOTS: usize = 128;

/// Maximum idle open-zone candidates returned per allocation / reclaim query.
pub const ZONED_OPEN_CANDIDATES_MAX: usize = 64;

/// Per-physical-zone atomic state bits for logical sub-buckets (`zone_sub[z]`):
/// - bits 0..16: `wp_sub` (`0..=sub_buckets_per_zone`), the next sub-bucket at hardware WP
/// - bit 16: a sub-bucket in this physical zone is currently open/writing
/// - bit 17: this physical zone is currently hardware-open (counted in `open_zones`)
/// - bit 18: `REQ_OP_ZONE_RESET` is currently in flight for this physical zone
pub const SUB_WP_MASK: u32         = 0x0000_FFFF;
pub const SUB_STATE_OPEN: u32      = 1 << 16;
pub const SUB_STATE_ZONE_OPEN: u32 = 1 << 17;
pub const SUB_STATE_RESETTING: u32 = 1 << 18;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneCloseAction {
    Finish = 1,
    /// Uncommitted SWR zone that had write IO submitted: finish it to release
    /// the hardware open-zone slot and quarantine it from further allocation
    /// rather than issuing an unchecked runtime ZONE_RESET.
    FinishQuarantine = 2,
    /// Logical sub-bucket mode (`sub_buckets_per_zone > 1`): clean partial
    /// sub-bucket closed early (`sub_idx + 1 < sub_buckets_per_zone`). Zero-pad
    /// to the exact `bucket_size` boundary so the rest of the 256 MiB physical
    /// zone stays usable sequentially.
    PadSub = 3,
}

impl ZoneCloseAction {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Finish),
            2 => Some(Self::FinishQuarantine),
            3 => Some(Self::PadSub),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZonedSubAcquire {
    Ok,
    /// Another sub-bucket in this zone is open/resetting, or WP does not match.
    Busy,
    /// Opening a fresh physical zone would exceed `effective_max_open`.
    NeedOpenSlot,
}

pub struct DevZoned {
    pub zone_sectors: u64,
    pub sub_buckets_per_zone: u32,
    pub nr_zones: u32,
    pub nr_conv_zones: u32,
    pub max_open_zones: u32,
    pub max_active_zones: u32,
    pub effective_max_open: u32,
    pub max_zone_append_sectors: u32,
    pub open_zones: AtomicU32,
    pub open_zone_seq: AtomicU32,
    pub open_zone_wait: EventCount,
    /// Lock-free index of zones currently having `SUB_STATE_ZONE_OPEN` set
    /// (`zone + 1`, or `0` for empty). Updated only while the caller holds
    /// exclusive `SUB_STATE_OPEN` or `SUB_STATE_RESETTING` on that zone.
    pub open_zone_slots: [AtomicU32; ZONED_OPEN_SLOTS],
    pub open_zone_overflow: AtomicU32,
    pub zone_cap: Vec<u32>,
    pub zone_flags: Vec<AtomicU8>,
    /// Length `nr_zones` when `sub_buckets_per_zone > 1`, empty when `== 1`.
    pub zone_sub: Vec<AtomicU32>,
}

impl DevZoned {
    #[inline]
    pub fn bump_open_zone_seq(&self) {
        self.open_zone_seq.fetch_add(1, Release);
    }

    #[inline]
    pub fn open_slot_insert(&self, zone: u32) {
        let needle = zone.wrapping_add(1);
        for slot in &self.open_zone_slots {
            if slot.load(Relaxed) == 0 &&
               slot.compare_exchange(0, needle, AcqRel, Relaxed).is_ok() {
                return;
            }
        }
        self.open_zone_overflow.fetch_add(1, AcqRel);
    }

    #[inline]
    pub fn open_slot_remove(&self, zone: u32) {
        let needle = zone.wrapping_add(1);
        for slot in &self.open_zone_slots {
            if slot.load(Relaxed) == needle &&
               slot.compare_exchange(needle, 0, AcqRel, Relaxed).is_ok() {
                return;
            }
        }
        let mut ov = self.open_zone_overflow.load(Acquire);
        while ov > 0 {
            match self.open_zone_overflow.compare_exchange_weak(ov, ov - 1, AcqRel, Acquire) {
                Ok(_) => break,
                Err(actual) => ov = actual,
            }
        }
    }

    #[inline]
    pub fn zone_finish_hint(&self, zone: u64) -> bool {
        self.zone_flags.get(zone as usize).is_some_and(|f| {
            f.load(Relaxed) & ZONE_FLAG_FINISH_HINT != 0
        })
    }

    #[inline]
    pub fn zone_clear_finish_hint(&self, zone: u64) {
        if let Some(f) = self.zone_flags.get(zone as usize) {
            f.fetch_and(!ZONE_FLAG_FINISH_HINT, Relaxed);
        }
    }

    #[inline]
    pub fn zone_discard_skip(&self, zone: u64) -> bool {
        self.zone_flags.get(zone as usize).is_some_and(|f| {
            f.load(Acquire) & ZONE_FLAG_DISCARD_SKIP != 0
        })
    }

    #[inline]
    pub fn zone_set_discard_skip(&self, zone: u64) {
        if let Some(f) = self.zone_flags.get(zone as usize) {
            f.fetch_or(ZONE_FLAG_DISCARD_SKIP, SeqCst);
        }
    }

    #[inline]
    pub fn zone_clear_discard_skip(&self, zone: u64) {
        if let Some(f) = self.zone_flags.get(zone as usize) {
            f.fetch_and(!ZONE_FLAG_DISCARD_SKIP, SeqCst);
        }
    }

    pub fn zone_clear_all_discard_skip(&self) {
        for f in &self.zone_flags {
            if (f.load(Relaxed) & ZONE_FLAG_DISCARD_SKIP) != 0 {
                f.fetch_and(!ZONE_FLAG_DISCARD_SKIP, SeqCst);
            }
        }
    }

    #[inline]
    pub fn zone_set_discard_wait_close(&self, zone: u64) {
        if let Some(f) = self.zone_flags.get(zone as usize) {
            f.fetch_or(ZONE_FLAG_DISCARD_WAIT_CLOSE, SeqCst);
        }
    }

    #[inline]
    pub fn zone_clear_discard_wait_close(&self, zone: u64) {
        if let Some(f) = self.zone_flags.get(zone as usize) {
            f.fetch_and(!ZONE_FLAG_DISCARD_WAIT_CLOSE, SeqCst);
        }
    }

    #[inline]
    pub fn zone_take_discard_wait_close(&self, zone: u64) -> bool {
        self.zone_flags.get(zone as usize).is_some_and(|f| {
            (f.fetch_and(!ZONE_FLAG_DISCARD_WAIT_CLOSE, SeqCst) & ZONE_FLAG_DISCARD_WAIT_CLOSE) != 0
        })
    }

    /// Collect all currently-idle hardware-open SWR zones (`ZONE_OPEN && !OPEN && !RESETTING`)
    /// within `[range_min, range_max.min(nbuckets))` that are writable and not marked
    /// `ZONE_FLAG_FINISH_HINT`, ordered **fullest-first** (`wp_sub` descending, ties by lower
    /// zone index) so allocations rapidly fill and close the fullest open zones rather than
    /// leaving a long staircase of half-empty open zones.
    #[inline(never)]
    pub fn zoned_sub_open_candidates_in(&self, range_min: u64, range_max: u64, nbuckets: u64)
        -> ArrayVec<u64, ZONED_OPEN_CANDIDATES_MAX>
    {
        let mut out = ArrayVec::<u64, ZONED_OPEN_CANDIDATES_MAX>::new();
        if self.sub_buckets_per_zone <= 1 {
            return out;
        }
        let s = self.sub_buckets_per_zone;
        let max_b = range_max.min(nbuckets);
        if range_min >= max_b {
            return out;
        }

        // Key packed as `(wp_sub << 32) | (!zone_idx)` so higher key = fuller zone
        // (tie-breaking on lower zone index).
        let mut ranked = ArrayVec::<(u64, u64), ZONED_OPEN_CANDIDATES_MAX>::new();
        let mut consider = |zone: u64| {
            if zone < u64::from(self.nr_conv_zones) || zone >= u64::from(self.nr_zones) {
                return;
            }
            if self.zone_unwritable(zone) || self.zone_finish_hint(zone) {
                return;
            }
            let cur = self.zone_sub[zone as usize].load(Acquire);
            if (cur & (SUB_STATE_OPEN | SUB_STATE_ZONE_OPEN | SUB_STATE_RESETTING)) != SUB_STATE_ZONE_OPEN {
                return;
            }
            let wp = cur & SUB_WP_MASK;
            if wp >= s {
                return;
            }
            let b = self.zone_first_bucket(zone) + u64::from(wp);
            if b < range_min || b >= max_b {
                return;
            }
            let score = (u64::from(wp) << 32) | u64::from(!(zone as u32));
            if ranked.len() < ZONED_OPEN_CANDIDATES_MAX {
                let _ = ranked.push((score, b));
            } else if let Some((min_idx, &(min_score, _))) = ranked.iter().enumerate().min_by_key(|&(_, &(sc, _))| sc) {
                if score > min_score {
                    ranked[min_idx] = (score, b);
                }
            }
        };

        if self.open_zone_overflow.load(Acquire) == 0 {
            for slot in &self.open_zone_slots {
                let v = slot.load(Acquire);
                if v != 0 {
                    consider(u64::from(v - 1));
                }
            }
        } else {
            let min_zone = self.bucket_to_zone(range_min).max(u64::from(self.nr_conv_zones));
            let max_zone = self.bucket_to_zone(max_b - 1).min(u64::from(self.nr_zones.saturating_sub(1)));
            for zone in min_zone..=max_zone {
                consider(zone);
            }
        }

        // Insertion sort descending by score (N <= 64, typically <= 16)
        for i in 1..ranked.len() {
            let cur = ranked[i];
            let mut j = i;
            while j > 0 && ranked[j - 1].0 < cur.0 {
                ranked[j] = ranked[j - 1];
                j -= 1;
            }
            ranked[j] = cur;
        }

        for &(_, b) in ranked.iter() {
            let _ = out.push(b);
        }
        out
    }

    /// Collect idle hardware-open SWR zones eligible for `ZONE_FINISH` reclaim,
    /// prioritizing permanently unallocatable zones (`FINISH_HINT` or `unwritable`)
    /// first, and (when `allow_finish_healthy` is true) ordering healthy idle zones
    /// **fullest-first** (`wp_sub` descending) to minimize wasted zone padding.
    #[inline(never)]
    pub fn zoned_sub_reclaim_candidates(&self, allow_finish_healthy: bool)
        -> ArrayVec<u32, ZONED_OPEN_CANDIDATES_MAX>
    {
        let mut out = ArrayVec::<u32, ZONED_OPEN_CANDIDATES_MAX>::new();
        if self.sub_buckets_per_zone <= 1 {
            return out;
        }
        let mut ranked = ArrayVec::<(u64, u32), ZONED_OPEN_CANDIDATES_MAX>::new();
        let mut consider = |zone: u64| {
            if zone < u64::from(self.nr_conv_zones) || zone >= u64::from(self.nr_zones) {
                return;
            }
            let cur = self.zone_sub[zone as usize].load(Acquire);
            if (cur & (SUB_STATE_OPEN | SUB_STATE_ZONE_OPEN | SUB_STATE_RESETTING)) != SUB_STATE_ZONE_OPEN {
                return;
            }
            let unalloc = self.zone_unwritable(zone) || self.zone_finish_hint(zone);
            if !unalloc && !allow_finish_healthy {
                return;
            }
            let wp = cur & SUB_WP_MASK;
            let prio = if unalloc { 1u64 << 63 } else { 0 };
            let score = prio | (u64::from(wp) << 32) | u64::from(!(zone as u32));
            if ranked.len() < ZONED_OPEN_CANDIDATES_MAX {
                let _ = ranked.push((score, zone as u32));
            } else if let Some((min_idx, &(min_score, _))) = ranked.iter().enumerate().min_by_key(|&(_, &(sc, _))| sc) {
                if score > min_score {
                    ranked[min_idx] = (score, zone as u32);
                }
            }
        };

        if self.open_zone_overflow.load(Acquire) == 0 {
            for slot in &self.open_zone_slots {
                let v = slot.load(Acquire);
                if v != 0 {
                    consider(u64::from(v - 1));
                }
            }
        } else {
            for zone in u64::from(self.nr_conv_zones)..u64::from(self.nr_zones) {
                consider(zone);
            }
        }

        for i in 1..ranked.len() {
            let cur = ranked[i];
            let mut j = i;
            while j > 0 && ranked[j - 1].0 < cur.0 {
                ranked[j] = ranked[j - 1];
                j -= 1;
            }
            ranked[j] = cur;
        }

        for &(_, zone) in ranked.iter() {
            let _ = out.push(zone);
        }
        out
    }
    #[inline]
    pub fn nr_conv_buckets(&self) -> u64 {
        u64::from(self.nr_conv_zones) * u64::from(self.sub_buckets_per_zone)
    }

    #[inline]
    pub fn bucket_to_zone(&self, b: u64) -> u64 {
        if self.sub_buckets_per_zone <= 1 { b } else { b / u64::from(self.sub_buckets_per_zone) }
    }

    #[inline]
    pub fn bucket_sub_idx(&self, b: u64) -> u32 {
        if self.sub_buckets_per_zone <= 1 { 0 } else { (b % u64::from(self.sub_buckets_per_zone)) as u32 }
    }

    #[inline]
    pub fn zone_first_bucket(&self, zone: u64) -> u64 {
        zone * u64::from(self.sub_buckets_per_zone)
    }

    #[inline]
    pub fn zone_start_sector(&self, zone: u64) -> u64 {
        zone * self.zone_sectors
    }

    #[inline]
    pub fn zone_unwritable(&self, zone: u64) -> bool {
        self.zone_flags.get(zone as usize).is_some_and(|f| {
            f.load(Relaxed) & (ZONE_FLAG_OFFLINE | ZONE_FLAG_READONLY | ZONE_FLAG_QUARANTINE) != 0
        })
    }
}

/// Zero-initialized `Late<DevZonedSlot, StateLock>` wrapper on `Dev`.
#[repr(transparent)]
pub struct DevZonedSlot(pub Option<KBox<DevZoned>>);

unsafe impl Zeroable for DevZonedSlot {}

impl LateInit for DevZonedSlot {
    fn is_made(&self) -> bool {
        self.0.is_some()
    }
}

fn min_non_zero(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

/// Probe and validate zoned geometry when attaching @bdev to @ca.
pub fn dev_zoned_init(fs: &Fs, ca: &Dev, bdev: &BlockDevice, sb: &Sb, err: &mut Printbuf)
    -> Result<Option<KBox<DevZoned>>, BchError>
{
    let mi = ca.mi.get();
    let is_zoned = blkdev::is_zoned(bdev);

    if !is_zoned {
        if mi.zoned {
            prt!(err, "device {}: formatted as zoned but underlying block device is not zoned\n", ca);
            if !fs.opts().read_only.get() {
                return Err(BchError::from(Errno::EINVAL));
            }
        }
        return Ok(None);
    }

    if !mi.zoned || !sb.features.has(SbFeature::zoned) {
        prt!(err, "Cannot online {}: zoned block device was not formatted for zoned/HM-SMR mode\n", ca);
        return Err(BchError::from(Errno::EINVAL));
    }

    let zone_sectors = blkdev::zone_sectors(bdev);
    let nr_zones = blkdev::nr_zones(bdev);
    if zone_sectors == 0 || nr_zones == 0 {
        prt!(err, "Cannot online {}: invalid zoned geometry (zone_sectors={zone_sectors}, nr_zones={nr_zones})\n", ca);
        return Err(BchError::from(Errno::EINVAL));
    }

    let bucket_sectors = u64::from(mi.bucket_size);
    if bucket_sectors == 0 || bucket_sectors > zone_sectors || zone_sectors % bucket_sectors != 0 {
        prt!(err, "Cannot online {}: bucket size ({bucket_sectors} sectors) must evenly divide zone size ({zone_sectors} sectors)\n",
             ca);
        return Err(BchError::from(Errno::EINVAL));
    }
    let sub_per_zone_u64 = zone_sectors / bucket_sectors;
    if sub_per_zone_u64 > u64::from(u16::MAX) {
        prt!(err, "Cannot online {}: too many logical sub-buckets per zone ({sub_per_zone_u64} > {})\n",
             ca, u16::MAX);
        return Err(BchError::from(Errno::EINVAL));
    }
    let sub_buckets_per_zone = sub_per_zone_u64 as u32;

    if u64::from(nr_zones) * u64::from(sub_buckets_per_zone) < mi.nbuckets {
        prt!(err, "Cannot online {}: device has {} buckets ({nr_zones} zones x {sub_buckets_per_zone}), fewer than sb nbuckets ({})\n",
             ca, u64::from(nr_zones) * u64::from(sub_buckets_per_zone), mi.nbuckets);
        return fs.throw(Errcode::device_size_too_small);
    }

    let mut zone_cap = Vec::new();
    let mut zone_flags = Vec::new();
    let mut zone_sub = Vec::new();
    let cap_len = nr_zones as usize;
    zone_cap.reserve(cap_len).map_err(|_| BchError::from(Errno::ENOMEM))?;
    zone_flags.reserve(cap_len).map_err(|_| BchError::from(Errno::ENOMEM))?;
    if sub_buckets_per_zone > 1 {
        zone_sub.reserve(cap_len).map_err(|_| BchError::from(Errno::ENOMEM))?;
    }
    for _ in 0..cap_len {
        let _ = zone_cap.push(zone_sectors as u32);
        let _ = zone_flags.push(AtomicU8::new(0));
        if sub_buckets_per_zone > 1 {
            let _ = zone_sub.push(AtomicU32::new(0));
        }
    }

    let mut nr_conv_zones: u32 = 0;
    let mut saw_non_conv = false;
    let mut preexisting_open: Vec<(u32, u64)> = Vec::new();
    blkdev::report_zones(bdev, 0, nr_zones, |z, idx| {
        let i = idx as usize;
        if i < cap_len {
            zone_cap[i] = z.capacity.min(zone_sectors) as u32;
            let mut f = 0u8;
            if z.zone_type.is_conventional() {
                f |= ZONE_FLAG_CONV;
                if !saw_non_conv {
                    nr_conv_zones += 1;
                }
            } else {
                saw_non_conv = true;
                if z.cond.is_open_or_closed() {
                    let _ = preexisting_open.push((idx, z.start));
                }
            }
            if z.cond.is_offline() {
                f |= ZONE_FLAG_OFFLINE;
            }
            if z.cond.is_readonly() {
                f |= ZONE_FLAG_READONLY;
            }
            zone_flags[i].store(f, Relaxed);
            if sub_buckets_per_zone > 1 && !z.zone_type.is_conventional() && !z.cond.is_empty() {
                zone_sub[i].store(sub_buckets_per_zone, Relaxed);
            }
        }
        Ok(())
    }).map_err(|e| {
        prt!(err, "Cannot online {}: report_zones failed: {e}\n", ca);
        BchError::from(e)
    })?;

    if nr_conv_zones == 0 {
        prt!(err, "Cannot online {}: zoned device has 0 conventional zones\n", ca);
        return Err(BchError::from(Errno::EINVAL));
    }

    let conv_end_sector = u64::from(nr_conv_zones) * zone_sectors;
    let sb_sectors = 1u64 << sb.layout.sb_max_size_bits;
    for i in 0..usize::from(sb.layout.nr_superblocks) {
        let off = sb.layout.sb_offset[i].get();
        if off + sb_sectors > conv_end_sector {
            prt!(err, "Cannot online {}: superblock copy {i} at sector {off} lies outside conventional zones (< {conv_end_sector})\n", ca);
            return Err(BchError::from(Errno::EINVAL));
        }
    }

    // Close any pre-existing hardware open/closed SWR zones left behind by a
    // prior unclean shutdown before journal replay allocates new SWR zones,
    // preventing BLK_STS_ZONE_OPEN_RESOURCE errors prior to fs_zoned_reconcile().
    // ZONE_FINISH never alters already-written data (0..wp), and fs_zoned_reconcile()
    // still resets any all-free full zones back to EMPTY afterwards.
    let mut hw_open_zones: u32 = 0;
    if !preexisting_open.is_empty() {
        if !fs.opts().read_only.get() && !fs.opts().nochanges.get() {
            let mut finished: u32 = 0;
            for &(zone, start) in &preexisting_open {
                match blkdev::zone_mgmt(bdev, ZoneMgmtOp::Finish, start, zone_sectors) {
                    Ok(()) => finished += 1,
                    Err(e) => {
                        hw_open_zones += 1;
                        if let Some(f) = zone_flags.get(zone as usize) {
                            f.fetch_or(ZONE_FLAG_QUARANTINE, Relaxed);
                        }
                        fs.log().warn(message!(
                            "zoned device {ca}: failed to finish pre-existing open/closed zone {zone} at sector {start}: {e}"));
                    }
                }
            }
            if finished != 0 {
                fs.log().info(message!(
                    "zoned device {ca}: finished {finished} pre-existing open/closed SWR zone(s) from prior unclean shutdown"));
            }
        } else {
            hw_open_zones = preexisting_open.len() as u32;
        }
    }

    let max_open_zones = blkdev::max_open_zones(bdev);
    let max_active_zones = blkdev::max_active_zones(bdev);
    let effective_max_open = min_non_zero(max_open_zones, max_active_zones);
    let max_zone_append_sectors = blkdev::max_zone_append_sectors(bdev);

    let dz = kbox_new(DevZoned {
        zone_sectors,
        sub_buckets_per_zone,
        nr_zones,
        nr_conv_zones,
        max_open_zones,
        max_active_zones,
        effective_max_open,
        max_zone_append_sectors,
        open_zones: AtomicU32::new(hw_open_zones),
        open_zone_seq: AtomicU32::new(0),
        open_zone_wait: EventCount::new(),
        open_zone_slots: [const { AtomicU32::new(0) }; ZONED_OPEN_SLOTS],
        open_zone_overflow: AtomicU32::new(0),
        zone_cap,
        zone_flags,
        zone_sub,
    }).map_err(|_| BchError::from(Errno::ENOMEM))?;

    fs.log().info(message!(
        "zoned device {ca}: zone_size={zone_sectors} sectors, bucket_size={bucket_sectors} sectors \
         (sub_buckets_per_zone={sub_buckets_per_zone}), nr_zones={nr_zones}, conv_zones={nr_conv_zones}, \
         max_open={max_open_zones}, max_active={max_active_zones}, max_append={max_zone_append_sectors} sectors"));

    Ok(Some(dz))
}

impl Dev {
    pub fn zoned(&self) -> Option<&DevZoned> {
        if self.zoned.is_made() {
            self.zoned.0.as_deref()
        } else {
            None
        }
    }

    pub fn is_zoned(&self) -> bool {
        self.zoned().is_some()
    }

    /// True if this device may participate in erasure-coded stripes.
    /// Conventional devices are always eligible; zoned devices are eligible
    /// when configured with logical sub-buckets fitting in `Stripe::sectors`
    /// (`bucket_size <= u16::MAX` sectors = ~32 MiB).
    pub fn is_zoned_ec_eligible(&self) -> bool {
        !self.is_zoned() || u64::from(self.mi.get().bucket_size) <= u64::from(u16::MAX)
    }

    pub fn zoned_sub_per_zone(&self) -> u32 {
        self.zoned().map_or(1, |z| z.sub_buckets_per_zone)
    }

    pub fn is_swr_bucket(&self, b: u64) -> bool {
        self.zoned().is_some_and(|z| b >= z.nr_conv_buckets())
    }

    /// Physical zone start sector for @b (required as `bi_sector` for `REQ_OP_ZONE_APPEND`).
    pub fn zoned_zone_start_sector(&self, b: u64) -> u64 {
        match self.zoned() {
            Some(z) => z.zone_start_sector(z.bucket_to_zone(b)),
            None => self.bucket_to_sector(b),
        }
    }

    pub fn zoned_bucket_cap(&self, b: u64) -> u32 {
        let bs = self.mi.get().bucket_size;
        match self.zoned() {
            Some(z) => {
                let zone = z.bucket_to_zone(b) as usize;
                let zcap = z.zone_cap.get(zone).copied().unwrap_or(z.zone_sectors as u32);
                if z.sub_buckets_per_zone <= 1 {
                    zcap
                } else {
                    let sub_off = z.bucket_sub_idx(b).saturating_mul(bs);
                    zcap.saturating_sub(sub_off).min(bs)
                }
            }
            None => bs,
        }
    }

    pub fn zoned_bucket_unwritable(&self, b: u64) -> bool {
        self.zoned().is_some_and(|z| z.zone_unwritable(z.bucket_to_zone(b)))
    }

    pub fn zoned_quarantine_bucket(&self, b: u64) {
        if let Some(z) = self.zoned() {
            let zone = z.bucket_to_zone(b) as usize;
            if let Some(f) = z.zone_flags.get(zone) {
                f.fetch_or(ZONE_FLAG_QUARANTINE, Relaxed);
            }
        }
    }

    pub fn zoned_quarantine_zone(&self, zone: u64) {
        if let Some(z) = self.zoned() {
            if let Some(f) = z.zone_flags.get(zone as usize) {
                f.fetch_or(ZONE_FLAG_QUARANTINE, Relaxed);
            }
        }
    }

    pub fn zoned_max_append_sectors(&self, b: u64) -> u32 {
        self.zoned().filter(|z| b >= z.nr_conv_buckets())
            .map_or(0, |z| z.max_zone_append_sectors)
    }

    /// True if this zoned device allocates `DataType::btree` buckets in SWR
    /// zones rather than conventional zones (enabled on low-conv zoned devices
    /// such as ZNS SSDs and cloud-backed ublk zoned devices with <= 32 conv zones,
    /// while preserving large CMR conventional areas on physical HM-SMR HDDs).
    pub fn zoned_btree_uses_swr(&self) -> bool {
        self.zoned().is_some_and(|z| z.nr_conv_zones <= 32)
    }

    /// Bucket allocation range `[min, max)` on this device for @data_type.
    pub fn alloc_bucket_range(&self, data_type: DataType) -> (u64, u64) {
        let first = u64::from(self.mi.get().first_bucket);
        let end = self.mi.get().nbuckets.min(self.shrink_nbuckets_limit());
        let Some(z) = self.zoned() else {
            return (first, end);
        };
        let conv_end = z.nr_conv_buckets().min(end);
        match data_type {
            DataType::journal | DataType::sb => (first, conv_end),
            DataType::btree if !self.zoned_btree_uses_swr() || self.fs().flags.get(FsFlag::going_ro) => (first, conv_end),
            _ => (first.max(conv_end), end),
        }
    }

    #[inline]
    fn zoned_open_zone_wake(&self, z: &DevZoned) {
        z.bump_open_zone_seq();
        z.open_zone_wait.wake();
        self.fs().allocator.zoned_open_zone_events.wake();
        self.fs().allocator.open_buckets_events.wake();
        self.alloc_wake();
    }

    pub fn zoned_open_zone_put(&self) {
        if let Some(z) = self.zoned() {
            z.open_zones.fetch_sub(1, Release);
            self.zoned_open_zone_wake(z);
        }
    }

    pub fn zoned_mark_finish_hint(&self, b: u64) {
        if let Some(z) = self.zoned() {
            let zone = z.bucket_to_zone(b) as usize;
            if let Some(f) = z.zone_flags.get(zone) {
                f.fetch_or(ZONE_FLAG_FINISH_HINT, Relaxed);
            }
        }
    }

    // ── Logical sub-bucket sequential zone state machine ────────────────

    /// Fast-path packing: return all eligible idle already-open SWR sub-bucket
    /// candidates within `[range_min, range_max)`, ordered **fullest-first**
    /// (`wp_sub` descending) so sequential writes rapidly complete and close
    /// the fullest zones and never suffer head-of-line poisoning from a single
    /// contended or unallocatable zone.
    pub fn zoned_sub_open_candidates(&self, range_min: u64, range_max: u64)
        -> ArrayVec<u64, ZONED_OPEN_CANDIDATES_MAX>
    {
        let Some(z) = self.zoned() else { return ArrayVec::new() };
        let nbuckets = self.mi.get().nbuckets.min(self.shrink_nbuckets_limit());
        z.zoned_sub_open_candidates_in(range_min, range_max, nbuckets)
    }

    /// True if logical bucket @b can currently be allocated (for non-zoned or
    /// 1:1 zoned devices, checks `!unwritable`; for sub-bucket zoned devices,
    /// requires @b == exact `wp_sub[zone]` and zone not open/resetting).
    pub fn zoned_can_alloc_bucket(&self, b: u64) -> bool {
        let Some(z) = self.zoned() else { return true };
        let zone = z.bucket_to_zone(b);
        if z.zone_unwritable(zone) {
            return false;
        }
        if z.sub_buckets_per_zone <= 1 || b < z.nr_conv_buckets() {
            return true;
        }
        let cur = z.zone_sub[zone as usize].load(Acquire);
        (cur & (SUB_STATE_OPEN | SUB_STATE_RESETTING)) == 0 && (cur & SUB_WP_MASK) == z.bucket_sub_idx(b)
    }

    /// For a sub-bucket zoned device, when @b is not currently allocatable,
    /// jump directly to the next candidate bucket at an eligible physical
    /// zone's `wp_sub[zone]` within `[range_min, range_max)`.
    pub fn zoned_next_alloc_bucket(&self, b: u64, range_min: u64, range_max: u64, forwards: bool) -> Option<u64> {
        let z = self.zoned()?;
        let s = z.sub_buckets_per_zone;
        if s <= 1 {
            return if forwards {
                (b + 1 < range_max).then_some(b + 1)
            } else {
                (b > range_min).then_some(b - 1)
            };
        }
        let min_zone = z.bucket_to_zone(range_min);
        let max_zone = z.bucket_to_zone(range_max.saturating_sub(1)).min(u64::from(z.nr_zones.saturating_sub(1)));
        let start_zone = z.bucket_to_zone(b);

        if forwards {
            let mut zone = start_zone;
            while zone <= max_zone {
                if !z.zone_unwritable(zone) {
                    let cur = z.zone_sub[zone as usize].load(Acquire);
                    if (cur & (SUB_STATE_OPEN | SUB_STATE_RESETTING)) == 0 {
                        let wp = cur & SUB_WP_MASK;
                        if wp < s {
                            let cand = z.zone_first_bucket(zone) + u64::from(wp);
                            if cand > b && cand < range_max {
                                return Some(cand);
                            }
                        }
                    }
                }
                zone += 1;
            }
            None
        } else {
            let mut zone = start_zone;
            loop {
                if !z.zone_unwritable(zone) {
                    let cur = z.zone_sub[zone as usize].load(Acquire);
                    if (cur & (SUB_STATE_OPEN | SUB_STATE_RESETTING)) == 0 {
                        let wp = cur & SUB_WP_MASK;
                        if wp < s {
                            let cand = z.zone_first_bucket(zone) + u64::from(wp);
                            if cand < b && cand >= range_min {
                                return Some(cand);
                            }
                        }
                    }
                }
                if zone <= min_zone {
                    break;
                }
                zone -= 1;
            }
            None
        }
    }

    /// Atomically claim sub-bucket @b (checking WP match, exclusive `SUB_STATE_OPEN`,
    /// and `open_zones < limit` when opening a fresh physical zone).
    pub fn zoned_sub_acquire(&self, b: u64, limit: u32) -> ZonedSubAcquire {
        let Some(z) = self.zoned() else { return ZonedSubAcquire::Ok };
        if z.sub_buckets_per_zone <= 1 {
            return ZonedSubAcquire::Ok;
        }
        let zone = z.bucket_to_zone(b) as usize;
        let sub = z.bucket_sub_idx(b);
        if z.zone_unwritable(zone as u64) {
            return ZonedSubAcquire::Busy;
        }

        let cell = &z.zone_sub[zone];
        loop {
            let cur = cell.load(Acquire);
            if (cur & (SUB_STATE_OPEN | SUB_STATE_RESETTING)) != 0 || (cur & SUB_WP_MASK) != sub {
                return ZonedSubAcquire::Busy;
            }
            if (cur & SUB_STATE_ZONE_OPEN) != 0 {
                // Continuing an already-open physical zone: zero new open-zone slots needed
                if cell.compare_exchange_weak(cur, cur | SUB_STATE_OPEN, AcqRel, Acquire).is_ok() {
                    return ZonedSubAcquire::Ok;
                }
                continue;
            }
            // Opening a fresh physical zone: reserve an open_zones slot first
            if limit != 0 {
                let mut oz = z.open_zones.load(Acquire);
                loop {
                    if oz >= limit {
                        return ZonedSubAcquire::NeedOpenSlot;
                    }
                    match z.open_zones.compare_exchange_weak(oz, oz + 1, AcqRel, Acquire) {
                        Ok(_) => break,
                        Err(actual) => oz = actual,
                    }
                }
            } else {
                z.open_zones.fetch_add(1, AcqRel);
            }
            let next = cur | SUB_STATE_OPEN | SUB_STATE_ZONE_OPEN;
            if cell.compare_exchange_weak(cur, next, AcqRel, Acquire).is_ok() {
                z.open_slot_insert(zone as u32);
                return ZonedSubAcquire::Ok;
            }
            z.open_zones.fetch_sub(1, Release);
        }
    }

    /// Release an unused sub-bucket (0 writes submitted).
    pub fn zoned_sub_release_unused(&self, b: u64) {
        let Some(z) = self.zoned() else { return };
        if z.sub_buckets_per_zone <= 1 {
            self.zoned_open_zone_put();
            return;
        }
        let zone = z.bucket_to_zone(b) as usize;
        let cell = &z.zone_sub[zone];
        let initial = cell.load(Acquire);
        if (initial & SUB_WP_MASK) == 0 && (initial & SUB_STATE_ZONE_OPEN) != 0 {
            z.open_slot_remove(zone as u32);
            z.zone_clear_finish_hint(zone as u64);
        }
        let released_zone = loop {
            let cur = cell.load(Acquire);
            let wp = cur & SUB_WP_MASK;
            let (next, rel) = if wp == 0 {
                (cur & !(SUB_STATE_OPEN | SUB_STATE_ZONE_OPEN), (cur & SUB_STATE_ZONE_OPEN) != 0)
            } else {
                (cur & !SUB_STATE_OPEN, false)
            };
            if cell.compare_exchange_weak(cur, next, AcqRel, Acquire).is_ok() {
                break rel;
            }
        };
        if released_zone {
            self.zoned_open_zone_put();
        } else {
            self.zoned_open_zone_wake(z);
        }
        self.zoned_notify_discard_zone_closed(zone as u64);
    }

    /// Clear `ZONE_FLAG_DISCARD_SKIP` for the physical zone owning sub-bucket @b
    /// when @b transitions to empty (`need_discard` or `free`).
    #[inline]
    pub fn zoned_clear_discard_skip_bucket(&self, b: u64) {
        if let Some(z) = self.zoned().filter(|z| z.sub_buckets_per_zone > 1) {
            z.zone_clear_discard_skip(z.bucket_to_zone(b));
        }
    }

    /// Notify the discard worker if @zone was waiting on an open sub-bucket or
    /// reset-in-flight to finish before issuing `REQ_OP_ZONE_RESET`.
    #[inline]
    pub fn zoned_notify_discard_zone_closed(&self, zone: u64) {
        let Some(z) = self.zoned().filter(|z| z.sub_buckets_per_zone > 1) else {
            return;
        };
        fence(SeqCst);
        if z.zone_take_discard_wait_close(zone) {
            let fs = self.fs();
            fs.discards.enqueue_zoned_recheck(self.dev_idx.into(), zone);
            fs.do_discards_async();
        }
    }

    #[inline]
    pub fn zoned_notify_discard_bucket_closed(&self, b: u64) {
        if let Some(z) = self.zoned().filter(|z| z.sub_buckets_per_zone > 1) {
            self.zoned_notify_discard_zone_closed(z.bucket_to_zone(b));
        }
    }

    /// Advance WP after a full sub-bucket (`written == sub_cap`) was written.
    /// Returns `true` if the physical zone still needs an async `ZoneCloseAction::Finish`
    /// (e.g. ZNS with `zone_cap < zone_sectors` on the last sub-bucket).
    pub fn zoned_sub_advance_full(&self, b: u64) -> bool {
        let Some(z) = self.zoned() else { return false };
        let s = z.sub_buckets_per_zone;
        if s <= 1 {
            self.zoned_open_zone_put();
            return false;
        }
        let zone = z.bucket_to_zone(b) as usize;
        let next_wp = z.bucket_sub_idx(b) + 1;
        if next_wp >= s {
            if z.zone_cap.get(zone).copied().unwrap_or(z.zone_sectors as u32) < z.zone_sectors as u32 {
                // Keep SUB_STATE_OPEN until async Finish completes
                return true;
            }
            z.open_slot_remove(zone as u32);
            z.zone_clear_finish_hint(zone as u64);
            let prev = z.zone_sub[zone].swap(s, AcqRel);
            if (prev & SUB_STATE_ZONE_OPEN) != 0 {
                self.zoned_open_zone_put();
            } else {
                self.zoned_open_zone_wake(z);
            }
            self.fs().zoned_maybe_auto_defrag(self);
            self.zoned_notify_discard_zone_closed(zone as u64);
            return false;
        }
        let cell = &z.zone_sub[zone];
        loop {
            let cur = cell.load(Acquire);
            let next = (cur & !(SUB_WP_MASK | SUB_STATE_OPEN)) | next_wp;
            if cell.compare_exchange_weak(cur, next, AcqRel, Acquire).is_ok() {
                break;
            }
        }
        self.zoned_open_zone_wake(z);
        self.zoned_notify_discard_zone_closed(zone as u64);
        false
    }

    /// Complete `ZoneCloseAction::PadSub` for sub-bucket @b.
    pub fn zoned_sub_pad_done(&self, b: u64) {
        let Some(z) = self.zoned() else { return };
        if z.sub_buckets_per_zone <= 1 {
            self.zoned_open_zone_put();
            return;
        }
        let zone = z.bucket_to_zone(b) as usize;
        let s = z.sub_buckets_per_zone;
        let next_wp = (z.bucket_sub_idx(b) + 1).min(s);
        let cell = &z.zone_sub[zone];
        if next_wp >= s {
            z.open_slot_remove(zone as u32);
            z.zone_clear_finish_hint(zone as u64);
            let prev = cell.swap(s, AcqRel);
            if (prev & SUB_STATE_ZONE_OPEN) != 0 {
                self.zoned_open_zone_put();
            } else {
                self.zoned_open_zone_wake(z);
            }
            self.zoned_notify_discard_zone_closed(zone as u64);
            return;
        }
        loop {
            let cur = cell.load(Acquire);
            let next = (cur & !(SUB_WP_MASK | SUB_STATE_OPEN)) | next_wp;
            if cell.compare_exchange_weak(cur, next, AcqRel, Acquire).is_ok() {
                break;
            }
        }
        self.zoned_open_zone_wake(z);
        self.zoned_notify_discard_zone_closed(zone as u64);
    }

    /// Complete `ZoneCloseAction::Finish` / `FinishQuarantine` for physical zone of @b.
    pub fn zoned_sub_finish_done(&self, b: u64) {
        let Some(z) = self.zoned() else { return };
        if z.sub_buckets_per_zone <= 1 {
            self.zoned_open_zone_put();
            return;
        }
        let zone = z.bucket_to_zone(b) as usize;
        z.open_slot_remove(zone as u32);
        z.zone_clear_finish_hint(zone as u64);
        let prev = z.zone_sub[zone].swap(z.sub_buckets_per_zone, AcqRel);
        if (prev & SUB_STATE_ZONE_OPEN) != 0 {
            self.zoned_open_zone_put();
        } else {
            self.zoned_open_zone_wake(z);
        }
        self.zoned_notify_discard_zone_closed(zone as u64);
    }

    /// Mark physical @zone as resetting if no sub-bucket in it is open or resetting.
    pub fn zoned_sub_try_start_reset(&self, zone: u64) -> bool {
        let Some(z) = self.zoned() else { return false };
        if z.sub_buckets_per_zone <= 1 {
            return true;
        }
        let Some(cell) = z.zone_sub.get(zone as usize) else { return false };
        loop {
            let cur = cell.load(Acquire);
            if (cur & (SUB_STATE_OPEN | SUB_STATE_RESETTING)) != 0 {
                return false;
            }
            if cell.compare_exchange_weak(cur, cur | SUB_STATE_RESETTING, AcqRel, Acquire).is_ok() {
                return true;
            }
        }
    }

    /// Complete a physical @zone reset (if @ok, reset `wp_sub = 0` and release open slot).
    pub fn zoned_sub_reset_done(&self, zone: u64, ok: bool) {
        let Some(z) = self.zoned() else { return };
        if z.sub_buckets_per_zone <= 1 {
            return;
        }
        let Some(cell) = z.zone_sub.get(zone as usize) else { return };
        if ok {
            z.open_slot_remove(zone as u32);
            z.zone_clear_finish_hint(zone);
            z.zone_clear_discard_skip(zone);
            z.zone_clear_discard_wait_close(zone);
            let prev = cell.swap(0, AcqRel);
            if (prev & SUB_STATE_ZONE_OPEN) != 0 {
                self.zoned_open_zone_put();
            } else {
                self.zoned_open_zone_wake(z);
            }
        } else {
            cell.fetch_and(!SUB_STATE_RESETTING, AcqRel);
            self.zoned_notify_discard_zone_closed(zone);
        }
    }

    /// Finish a specific idle hardware-open physical @zone (`ZONE_OPEN && !SUB_OPEN && !RESETTING`).
    /// Used by zoned defrag to close empty or sparse idle open zones before resetting/evacuating them.
    pub fn zoned_sub_finish_idle_zone(&self, zone: u64) -> bool {
        let fs = self.fs();
        if fs.opts().nochanges.get() {
            return false;
        }
        let Some(z) = self.zoned() else { return false };
        if z.sub_buckets_per_zone <= 1 {
            return false;
        }
        let Some(cell) = z.zone_sub.get(zone as usize) else { return false };
        let cur = cell.load(Acquire);
        if (cur & (SUB_STATE_OPEN | SUB_STATE_ZONE_OPEN | SUB_STATE_RESETTING)) != SUB_STATE_ZONE_OPEN {
            return false;
        }
        let Some(ca_io) = fs.dev_get_ioref::<DevWriteRefKind>(self.dev_idx.into()) else {
            return false;
        };
        if cell.compare_exchange(cur, cur | SUB_STATE_OPEN, AcqRel, Acquire).is_err() {
            return false;
        }
        let sector = z.zone_start_sector(zone);
        let ok = match blkdev::zone_mgmt(ca_io.bdev(), ZoneMgmtOp::Finish, sector, z.zone_sectors) {
            Ok(()) => {
                fs.event_inc_trace(events::zoned_zone_finish, |out| {
                    prt!(out, "dev {self} zone {zone} sector {sector} (defrag finish)");
                });
                true
            }
            Err(e) => {
                self.zoned_quarantine_zone(zone);
                fs.event_inc_trace(events::zoned_io_error, |out| {
                    prt!(out, "dev {self} zone {zone} defrag finish failed: {e}");
                });
                false
            }
        };
        z.open_slot_remove(zone as u32);
        z.zone_clear_finish_hint(zone);
        z.zone_clear_discard_skip(zone);
        let prev = cell.swap(z.sub_buckets_per_zone, AcqRel);
        if (prev & SUB_STATE_ZONE_OPEN) != 0 {
            self.zoned_open_zone_put();
        }
        if ok {
            z.zone_clear_discard_wait_close(zone);
            fs.discards.enqueue_zoned_recheck(self.dev_idx.into(), zone);
        } else {
            self.zoned_notify_discard_zone_closed(zone);
        }
        ok
    }

    /// Finish one idle hardware-open physical zone (`ZONE_OPEN && !SUB_OPEN`)
    /// to free a hardware `open_zones` slot. Permanently unallocatable zones
    /// (`ZONE_FLAG_FINISH_HINT` or unwritable) are always prioritized first;
    /// when `allow_finish_healthy` is true, healthy idle zones are reclaimed
    /// **fullest-first** (`wp_sub` descending) to minimize wasted zone padding.
    pub fn zoned_sub_reclaim_idle_open_zone(&self, allow_finish_healthy: bool) -> bool {
        let fs = self.fs();
        if fs.opts().nochanges.get() {
            return false;
        }
        let Some(z) = self.zoned() else { return false };
        if z.sub_buckets_per_zone <= 1 {
            return false;
        }
        let Some(ca_io) = fs.dev_get_ioref::<DevWriteRefKind>(self.dev_idx.into()) else {
            return false;
        };
        let s = z.sub_buckets_per_zone;
        let candidates = z.zoned_sub_reclaim_candidates(allow_finish_healthy);
        for zone_u32 in candidates {
            let zone = u64::from(zone_u32);
            let cell = &z.zone_sub[zone as usize];
            let cur = cell.load(Acquire);
            if (cur & (SUB_STATE_OPEN | SUB_STATE_ZONE_OPEN | SUB_STATE_RESETTING)) != SUB_STATE_ZONE_OPEN {
                continue;
            }
            if cell.compare_exchange(cur, cur | SUB_STATE_OPEN, AcqRel, Acquire).is_err() {
                continue;
            }
            let sector = z.zone_start_sector(zone);
            match blkdev::zone_mgmt(ca_io.bdev(), ZoneMgmtOp::Finish, sector, z.zone_sectors) {
                Ok(()) => {
                    fs.event_inc_trace(events::zoned_zone_finish, |out| {
                        prt!(out, "dev {self} zone {zone} sector {sector} (idle reclaim)");
                    });
                }
                Err(e) => {
                    self.zoned_quarantine_zone(zone);
                    fs.event_inc_trace(events::zoned_io_error, |out| {
                        prt!(out, "dev {self} zone {zone} idle finish failed: {e}");
                    });
                }
            }
            z.open_slot_remove(zone_u32);
            z.zone_clear_finish_hint(zone);
            let prev = cell.swap(s, AcqRel);
            if (prev & SUB_STATE_ZONE_OPEN) != 0 {
                self.zoned_open_zone_put();
            }
            self.zoned_notify_discard_zone_closed(zone);
            return true;
        }
        false
    }

    pub(crate) fn zoned_enqueue_close(&self, o: &OpenBucketSlot, action: ZoneCloseAction) -> bool {
        let idx = o.idx();
        {
            let mut head = self.zoned_close_head.lock();
            o.zoned_close_action.set(action as u8);
            o.zoned_close_next.set(*head);
            *head = Some(idx);
        }
        if !self.zoned_close_work.queue(Queue::system_dfl()) && self.io_ref_write.is_zero() {
            let fs = self.fs();
            let mut head = self.zoned_close_head.lock();
            if *head == Some(idx) {
                *head = o.zoned_close_next.get();
                o.zoned_close_next.set(None);
                return false;
            }
            let mut cur = *head;
            while let Some(c) = cur {
                let slot = fs.allocator.slot(c);
                let next = slot.zoned_close_next.get();
                if next == Some(idx) {
                    slot.zoned_close_next.set(o.zoned_close_next.get());
                    o.zoned_close_next.set(None);
                    return false;
                }
                cur = next;
            }
        }
        true
    }

    pub fn zoned_info_to_text(&self, out: &mut Printbuf) {
        let Some(z) = self.zoned() else {
            writeln!(out, "zoned: false");
            return;
        };
        let (mut ro, mut off, mut quar) = (0u32, 0u32, 0u32);
        for f in &z.zone_flags {
            let v = f.load(Relaxed);
            if v & ZONE_FLAG_READONLY != 0 { ro += 1; }
            if v & ZONE_FLAG_OFFLINE != 0 { off += 1; }
            if v & ZONE_FLAG_QUARANTINE != 0 { quar += 1; }
        }
        writeln!(out, "zoned: true");
        writeln!(out, "zone_sectors: {}", z.zone_sectors);
        writeln!(out, "zone_bytes: {}", z.zone_sectors << 9);
        writeln!(out, "bucket_sectors: {}", self.mi.get().bucket_size);
        writeln!(out, "sub_buckets_per_zone: {}", z.sub_buckets_per_zone);
        writeln!(out, "ec_eligible: {}", self.is_zoned_ec_eligible());
        writeln!(out, "nr_zones: {}", z.nr_zones);
        writeln!(out, "nr_conv_zones: {}", z.nr_conv_zones);
        writeln!(out, "nr_swr_zones: {}", z.nr_zones.saturating_sub(z.nr_conv_zones));
        writeln!(out, "open_zones: {}", z.open_zones.load(Relaxed));
        writeln!(out, "max_open_zones: {}", z.max_open_zones);
        writeln!(out, "max_active_zones: {}", z.max_active_zones);
        writeln!(out, "effective_max_open: {}", z.effective_max_open);
        writeln!(out, "max_zone_append_sectors: {}", z.max_zone_append_sectors);
        writeln!(out, "readonly_zones: {ro}");
        writeln!(out, "offline_zones: {off}");
        writeln!(out, "quarantined_zones: {quar}");
    }
}

/// Asynchronous worker that pads partial sub-buckets or finishes partial/failed
/// SWR zones before releasing their open_buckets_hash slots and zone locks.
pub(crate) fn zoned_close_work(ca: &Dev) {
    let fs = ca.fs();
    let Some(z) = ca.zoned() else { return };

    loop {
        let idx = {
            let mut head = ca.zoned_close_head.lock();
            let idx = head.take();
            if let Some(i) = idx {
                let o = fs.allocator.slot(i);
                *head = o.zoned_close_next.get();
                o.zoned_close_next.set(None);
            }
            idx
        };
        let Some(ob_idx) = idx else { break };

        let o = fs.allocator.slot(ob_idx);
        let bucket = o.id().bucket();
        let zone = z.bucket_to_zone(bucket);
        let zone_sector = z.zone_start_sector(zone);
        let Some(action) = ZoneCloseAction::from_u8(o.zoned_close_action.get()) else {
            ca.zoned_sub_finish_done(bucket);
            fs.open_bucket_close_complete(ob_idx);
            continue;
        };

        if action == ZoneCloseAction::PadSub {
            let written = o.zoned_sectors_written.load(Relaxed);
            let sub_cap = ca.zoned_bucket_cap(bucket);
            let pad_sectors = u64::from(sub_cap.saturating_sub(written));
            let pad_start = ca.bucket_to_sector(bucket) + u64::from(written);
            let mut padded_ok = false;

            if !fs.opts().nochanges.get() && !ca.zoned_bucket_unwritable(bucket) {
                if let Some(ca_io) = fs.dev_get_ioref::<DevWriteRefKind>(ca.dev_idx.into()) {
                    match blkdev::zone_zero_pad(ca_io.bdev(), pad_start, pad_sectors) {
                        Ok(()) => {
                            padded_ok = true;
                        }
                        Err(e) => {
                            fs.log().warn(message!(
                                "zoned: dev {ca} zone {zone} sub-bucket {bucket} zero-pad ({pad_sectors} sectors) failed: {e}; finishing zone"));
                            let _ = blkdev::zone_mgmt(ca_io.bdev(), ZoneMgmtOp::Finish, zone_sector, z.zone_sectors);
                            ca.zoned_quarantine_zone(zone);
                            fs.event_inc_trace(events::zoned_io_error, |out| {
                                prt!(out, "dev {ca} zone {zone} PadSub failed: {e}");
                            });
                        }
                    }
                }
            } else {
                padded_ok = true;
            }

            if padded_ok {
                ca.zoned_sub_pad_done(bucket);
            } else {
                ca.zoned_sub_finish_done(bucket);
            }
            fs.open_bucket_close_complete(ob_idx);
            continue;
        }

        if action == ZoneCloseAction::FinishQuarantine {
            fs.log().warn(message!(
                "zoned: dev {ca} zone {zone} (bucket {bucket}) had uncommitted write IO; finishing and quarantining until next verified recovery"));
        }

        if !fs.opts().nochanges.get() && !ca.zoned_bucket_unwritable(bucket) {
            if let Some(ca_io) = fs.dev_get_ioref::<DevWriteRefKind>(ca.dev_idx.into()) {
                match blkdev::zone_mgmt(ca_io.bdev(), ZoneMgmtOp::Finish, zone_sector, z.zone_sectors) {
                    Ok(()) => {
                        fs.event_inc_trace(events::zoned_zone_finish, |out| {
                            prt!(out, "dev {ca} zone {zone} sector {zone_sector}");
                        });
                    }
                    Err(e) => {
                        ca.zoned_quarantine_zone(zone);
                        fs.event_inc_trace(events::zoned_io_error, |out| {
                            prt!(out, "dev {ca} zone {zone} {action:?} failed: {e}");
                        });
                        let mut msg = fs.log().msg();
                        prt!(msg, "zoned: dev {ca} zone {zone} {action:?} at sector {zone_sector} failed: {e}\n");
                        fs.emergency_read_only(&mut msg);
                    }
                }
            }
        }
        if action == ZoneCloseAction::FinishQuarantine {
            ca.zoned_quarantine_zone(zone);
        }

        ca.zoned_sub_finish_done(bucket);
        fs.open_bucket_close_complete(ob_idx);
    }
}

/// Finish any remaining hardware-open physical zones on a sub-bucket device
/// (called on clean shutdown / umount after all open buckets have been closed).
fn zoned_finish_open_sub_zones(ca: &Dev) {
    let fs = ca.fs();
    if fs.opts().nochanges.get() {
        return;
    }
    let Some(z) = ca.zoned() else { return };
    if z.sub_buckets_per_zone <= 1 {
        return;
    }
    let Some(ca_io) = fs.dev_get_ioref::<DevWriteRefKind>(ca.dev_idx.into()) else {
        return;
    };
    let s = z.sub_buckets_per_zone;
    for zone in u64::from(z.nr_conv_zones)..u64::from(z.nr_zones) {
        let cell = &z.zone_sub[zone as usize];
        let cur = cell.load(Acquire);
        if (cur & SUB_STATE_ZONE_OPEN) == 0 || (cur & SUB_STATE_OPEN) != 0 {
            continue;
        }
        if cell.compare_exchange(cur, cur | SUB_STATE_OPEN, AcqRel, Acquire).is_err() {
            continue;
        }
        let sector = z.zone_start_sector(zone);
        if !z.zone_unwritable(zone) {
            match blkdev::zone_mgmt(ca_io.bdev(), ZoneMgmtOp::Finish, sector, z.zone_sectors) {
                Ok(()) => {
                    fs.event_inc_trace(events::zoned_zone_finish, |out| {
                        prt!(out, "dev {ca} zone {zone} sector {sector} (shutdown)");
                    });
                }
                Err(e) => {
                    ca.zoned_quarantine_zone(zone);
                    fs.event_inc_trace(events::zoned_io_error, |out| {
                        prt!(out, "dev {ca} zone {zone} shutdown finish failed: {e}");
                    });
                }
            }
        }
        z.open_slot_remove(zone as u32);
        z.zone_clear_finish_hint(zone);
        let prev = cell.swap(s, AcqRel);
        if (prev & SUB_STATE_ZONE_OPEN) != 0 {
            ca.zoned_open_zone_put();
        }
    }
}

/// Drain all queued zone close operations on @ca (or all zoned devices if None).
pub fn zoned_close_flush(fs: &Fs, ca: Option<&Dev>) {
    if let Some(ca) = ca {
        if ca.is_zoned() {
            zoned_close_work(ca);
            zoned_finish_open_sub_zones(ca);
        }
        return;
    }

    for dev_idx in 0..fs.nr_devices() {
        let Some(ca) = fs.dev_get_ioref::<DevWriteRefKind>(dev_idx) else { continue };
        if ca.is_zoned() {
            zoned_close_work(&ca);
            zoned_finish_open_sub_zones(&ca);
        }
    }
}

/// Mount-time reconciliation between hardware zone write pointers/conditions
/// and bcachefs's `Btree::alloc` state (handles both 1:1 and logical sub-bucket modes).
pub fn fs_zoned_reconcile(fs: &Fs) -> Result<(), BchError> {
    if !fs.feature(SbFeature::zoned) {
        return Ok(());
    }

    let rw = !fs.opts().read_only.get() && !fs.opts().nochanges.get() && fs.flags.get(FsFlag::may_go_rw);
    let allow_auto_reset = rw
        && !fs.opts().norecovery.get()
        && !fs.btree_lost_data(Btree::alloc)
        && !fs.btree_lost_data(Btree::backpointers)
        && !fs.flags.get(FsFlag::errors_not_fixed)
        && !fs.flags.get(FsFlag::error);
    let trans = btree_trans!(fs);
    let mut wb_flushed = false;
    let mut total_mismatches: u32 = 0;

    for dev_idx in 0..fs.nr_devices() {
        let ca_opt = {
            let rcu = read_lock();
            fs.dev_rcu(dev_idx, &rcu)
                .and_then(|ca| ca.is_zoned().then(|| fs.dev_get_ioref::<DevWriteRefKind>(dev_idx)))
                .flatten()
        };
        let Some(ca_io) = ca_opt else { continue };
        let ca: &Dev = &ca_io;
        let Some(z) = ca.zoned() else { continue };

        let s = z.sub_buckets_per_zone;
        let conv_zones = u64::from(z.nr_conv_zones);
        let conv_buckets = z.nr_conv_buckets();

        // Verify journal ring lives strictly inside conventional zones
        let bad_journal = ca.with_journal_ring(|r| r.buckets().iter().any(|&b| b >= conv_buckets));
        if bad_journal {
            fs.log().err(message!("zoned: dev {ca} has journal bucket(s) outside conventional zones (< {conv_buckets})"));
            return Err(BchError::from(Errno::EINVAL));
        }

        let nbuckets = ca.mi.get().nbuckets;
        let nr_swr_zones = u64::from(z.nr_zones).saturating_sub(conv_zones) as u32;
        if nr_swr_zones == 0 || nbuckets <= conv_buckets {
            continue;
        }

        let mut actions: Vec<(u64, u64, ZoneCond, u64)> = Vec::new();
        blkdev::report_zones(ca_io.bdev(), conv_zones * z.zone_sectors, nr_swr_zones, |zi, _idx| {
            let zone = zi.start / z.zone_sectors;
            if (zone as usize) < z.zone_flags.len() {
                let mut f = if zi.zone_type.is_conventional() { ZONE_FLAG_CONV } else { 0 };
                if zi.cond.is_offline() { f |= ZONE_FLAG_OFFLINE; }
                if zi.cond.is_readonly() { f |= ZONE_FLAG_READONLY; }
                z.zone_flags[zone as usize].store(f, Relaxed);
            }
            if zi.zone_type.is_seq_write_required() {
                let _ = actions.push((zone, zi.start, zi.cond, zi.wp));
            }
            Ok(())
        }).map_err(BchError::from)?;

        // Single sequential scan of Btree::alloc over all SWR buckets
        let mut alloc_entries: Vec<(u64, DataType, u32, u32, u32)> = Vec::new();
        {
            let mut iter = BtreeIter::new(&trans, Btree::alloc, pos(u64::from(dev_idx), conv_buckets),
                                          BtreeIterFlags::PREFETCH);
            let max_pos = pos(u64::from(dev_idx), nbuckets.saturating_sub(1));
            iter.for_each_max(&trans, max_pos, |_t, _, k| {
                let a = alloc_to_v4(k);
                let entry = (k.k.p.offset, a.data_type(), a.dirty_sectors, a.cached_sectors, a.stripe_sectors);
                if let Some(last) = alloc_entries.last_mut().filter(|e| e.0 == entry.0) {
                    *last = entry;
                } else {
                    let _ = alloc_entries.push(entry);
                }
                Ok(())
            })?;
        }

        let (mut resets, mut finishes, mut mismatches) = (0u32, 0u32, 0u32);
        let mut alloc_idx = 0usize;

        for &(zone, start, cond, wp) in &actions {
            let first_b = z.zone_first_bucket(zone);
            let end_b = (first_b + u64::from(s)).min(nbuckets);

            // Never reconcile/finish zones already claimed by this mount's own
            // journal_replay / recovery writes: touching them out from under
            // live writes causes EIO and leaks z.open_zones slots.
            if s > 1 {
                let cur = z.zone_sub[zone as usize].load(Acquire);
                if (cur & (SUB_STATE_OPEN | SUB_STATE_ZONE_OPEN | SUB_STATE_RESETTING)) != 0 {
                    continue;
                }
            } else if (first_b..end_b).any(|b| fs.bucket_is_open(dev_idx, b)) {
                continue;
            }

            if cond.is_offline() || cond.is_readonly() {
                if s > 1 {
                    z.zone_sub[zone as usize].store(s, Release);
                }
                fs.log().warn(message!("zoned: dev {ca} zone {zone} is {:?}; marking unwritable", cond));
                continue;
            }

            while alloc_idx < alloc_entries.len() && alloc_entries[alloc_idx].0 < first_b {
                alloc_idx += 1;
            }

            // Aggregate state across all sub-buckets in [first_b, end_b)
            let mut has_live = false;
            let mut all_free = true;
            let mut has_need_discard = false;
            let mut any_live_sectors = false;

            if s == 1 {
                let (data_type, dirty_sectors, cached_sectors, stripe_sectors) =
                    if alloc_idx < alloc_entries.len() && alloc_entries[alloc_idx].0 == first_b {
                        let (_, dt, dirty, cached, stripe) = alloc_entries[alloc_idx];
                        (dt, dirty, cached, stripe)
                    } else if cond.is_empty()
                        && trans.btree_key_cache_find(Btree::alloc, pos(u64::from(dev_idx), first_b)).is_none()
                    {
                        continue;
                    } else {
                        trans.lockrestart_do(|t| {
                            let mut iter = BtreeIter::new(t, Btree::alloc, pos(u64::from(dev_idx), first_b),
                                                          BtreeIterFlags::SLOTS | BtreeIterFlags::CACHED);
                            let Some(k) = iter.peek_slot(t)? else {
                                return Ok((DataType::free, 0u32, 0u32, 0u32));
                            };
                            let a = alloc_to_v4(k);
                            Ok((a.data_type(), a.dirty_sectors, a.cached_sectors, a.stripe_sectors))
                        })?
                    };
                if dirty_sectors != 0 || cached_sectors != 0 || stripe_sectors != 0 {
                    any_live_sectors = true;
                }
                match data_type {
                    DataType::free => {}
                    DataType::need_discard | DataType::need_gc_gens => {
                        all_free = false;
                        has_need_discard = true;
                    }
                    _ => {
                        all_free = false;
                        has_live = true;
                    }
                }
            } else {
                // Sub-bucket mode: inspect all entries in [first_b, end_b)
                let mut i = alloc_idx;
                while i < alloc_entries.len() && alloc_entries[i].0 < end_b {
                    let (_, dt, dirty, cached, stripe) = alloc_entries[i];
                    if dirty != 0 || cached != 0 || stripe != 0 {
                        any_live_sectors = true;
                    }
                    match dt {
                        DataType::free => {}
                        DataType::need_discard | DataType::need_gc_gens => {
                            all_free = false;
                            has_need_discard = true;
                        }
                        _ => {
                            all_free = false;
                            has_live = true;
                        }
                    }
                    i += 1;
                }
                // Also check key cache for any dirty alloc updates not yet flushed
                if !cond.is_empty() || has_live {
                    for b in first_b..end_b {
                        if trans.btree_key_cache_find(Btree::alloc, pos(u64::from(dev_idx), b)).is_some() {
                            let (dt, dirty, cached, stripe) = trans.lockrestart_do(|t| {
                                let mut iter = BtreeIter::new(t, Btree::alloc, pos(u64::from(dev_idx), b),
                                                              BtreeIterFlags::SLOTS | BtreeIterFlags::CACHED);
                                let Some(k) = iter.peek_slot(t)? else {
                                    return Ok((DataType::free, 0u32, 0u32, 0u32));
                                };
                                let a = alloc_to_v4(k);
                                Ok((a.data_type(), a.dirty_sectors, a.cached_sectors, a.stripe_sectors))
                            })?;
                            if dirty != 0 || cached != 0 || stripe != 0 {
                                any_live_sectors = true;
                            }
                            match dt {
                                DataType::free => {}
                                DataType::need_discard | DataType::need_gc_gens => {
                                    all_free = false;
                                    has_need_discard = true;
                                }
                                _ => {
                                    all_free = false;
                                    has_live = true;
                                }
                            }
                        }
                    }
                }
            }

            if all_free {
                if !cond.is_empty() {
                    if !rw {
                        if s > 1 { z.zone_sub[zone as usize].store(s, Release); }
                        fs.log().warn(message!("zoned: dev {ca} free zone {zone} is non-empty ({:?}, wp={wp}) on ro mount", cond));
                    } else if !allow_auto_reset {
                        mismatches += 1;
                        if s > 1 { z.zone_sub[zone as usize].store(s, Release); }
                        fs.event_inc_trace(events::zoned_wp_mismatch, |out| {
                            prt!(out, "dev {ca} zone {zone} refusing recovery reset (alloc/backpointers damaged or norecovery)");
                        });
                        fs.log().err(message!(
                            "zoned: refusing automatic ZONE_RESET on dev {ca} zone {zone} ({:?}, wp={wp}): \
                             alloc/backpointers damaged or norecovery active; mount with -o ro,nochanges or run fsck",
                            cond));
                    } else if any_live_sectors {
                        mismatches += 1;
                        if s > 1 { z.zone_sub[zone as usize].store(s, Release); }
                        fs.event_inc_trace(events::zoned_wp_mismatch, |out| {
                            prt!(out, "dev {ca} zone {zone} free alloc has live sectors");
                        });
                        fs.log().err(message!(
                            "zoned: refusing ZONE_RESET on dev {ca} zone {zone}: alloc says free but live sectors present"));
                    } else {
                        if !wb_flushed {
                            trans.write_buffer_flush_sync()?;
                            wb_flushed = true;
                        }
                        let bp_start = *BackpointerPos::bucket_range(ca, pos(u64::from(dev_idx), first_b)).start();
                        let bp_end = *BackpointerPos::bucket_range(ca, pos(u64::from(dev_idx), end_b - 1)).end();
                        let live_bp = trans.lockrestart_do(|t| {
                            let mut iter = BtreeIter::new(t, Btree::backpointers, bp_start,
                                                          BtreeIterFlags::empty());
                            Ok(iter.peek(t)?.filter(|k| k.k.p <= bp_end).map(|k| k.k.p))
                        })?;
                        if let Some(bp_pos) = live_bp {
                            mismatches += 1;
                            if s > 1 { z.zone_sub[zone as usize].store(s, Release); }
                            fs.event_inc_trace(events::zoned_wp_mismatch, |out| {
                                prt!(out, "dev {ca} zone {zone} free alloc has live backpointer at {bp_pos}");
                            });
                            fs.log().err(message!(
                                "zoned: refusing ZONE_RESET on dev {ca} zone {zone}: alloc says free but \
                                 live backpointer exists at {bp_pos}"));
                        } else {
                            if let Err(e) = blkdev::zone_mgmt(ca_io.bdev(), ZoneMgmtOp::Reset, start, z.zone_sectors) {
                                fs.event_inc(events::zoned_io_error);
                                fs.log().err(message!("zoned: recovery reset failed on dev {ca} zone {zone}: {e}"));
                                return Err(BchError::from(e));
                            }
                            if s > 1 { z.zone_sub[zone as usize].store(0, Release); }
                            fs.event_inc_trace(events::zoned_recovery_reset, |out| {
                                prt!(out, "dev {ca} zone {zone} cond {:?} wp {wp}", cond);
                            });
                            resets += 1;
                        }
                    }
                } else if s > 1 {
                    z.zone_sub[zone as usize].store(0, Release);
                }
            } else if !has_live && has_need_discard {
                // All non-free sub-buckets are need_discard/need_gc_gens.
                // Mark wp_sub=s if hardware is non-empty so discard will reset the whole zone.
                if s > 1 {
                    z.zone_sub[zone as usize].store(if cond.is_empty() { 0 } else { s }, Release);
                }
            } else {
                // Zone contains live allocated data/stripes.
                if cond.is_empty() {
                    mismatches += 1;
                    if s > 1 { z.zone_sub[zone as usize].store(s, Release); }
                    fs.event_inc_trace(events::zoned_wp_mismatch, |out| {
                        prt!(out, "dev {ca} zone {zone} has live alloc but hw zone is EMPTY");
                    });
                    fs.log().err(message!("zoned: WP mismatch on dev {ca} zone {zone}: live alloc but hardware zone is EMPTY"));
                } else if cond.is_open_or_closed() {
                    if rw {
                        if let Err(e) = blkdev::zone_mgmt(ca_io.bdev(), ZoneMgmtOp::Finish, start, z.zone_sectors) {
                            fs.event_inc(events::zoned_io_error);
                            fs.log().err(message!("zoned: recovery finish failed on dev {ca} zone {zone}: {e}"));
                            return Err(BchError::from(e));
                        }
                        fs.event_inc_trace(events::zoned_recovery_finish, |out| {
                            prt!(out, "dev {ca} zone {zone} cond {:?} wp {wp}", cond);
                        });
                        finishes += 1;
                    }
                    if s > 1 { z.zone_sub[zone as usize].store(s, Release); }
                } else if s > 1 {
                    // Hardware zone is Full: no more sub-buckets allocatable until zone reset
                    z.zone_sub[zone as usize].store(s, Release);
                }
            }
        }

        total_mismatches += mismatches;
        if resets != 0 || finishes != 0 || mismatches != 0 {
            fs.log().info(message!(
                "zoned: reconciled dev {ca}: reset={resets}, finished={finishes}, wp_mismatches={mismatches}"));
        }
    }

    if total_mismatches != 0 && rw {
        fs.log().err(message!(
            "zoned: failing rw mount due to {total_mismatches} zone/metadata mismatch(es); \
             mount with -o ro,nochanges to salvage data or run bcachefs fsck"));
        return Err(BchError::from(Errno::EIO));
    }

    fs.zoned_clamp_writepoints();
    Ok(())
}

impl Fs {
    /// True if btree node pointer key @k has any valid pointer targeting a
    /// zoned SWR bucket (requiring `REQ_OP_ZONE_APPEND` on initial write and
    /// CoW full-node rewrite on subsequent writes instead of in-place bset append).
    pub fn btree_key_has_swr_ptr(&self, k: crate::btree::bkey::BkeySC<'_>) -> bool {
        use crate::btree::bkey::BkeyV;
        use crate::data::ptrs::BkeyVPtrs;
        if !self.feature(SbFeature::zoned) {
            return false;
        }
        let Some(ptrs) = k.arm::<crate::data::ptrs::Ptrs>() else {
            return false;
        };
        let rcu = read_lock();
        for p in ptrs.ptrs(self) {
            if let Some(ca) = self.dev_rcu(p.dev().into(), &rcu) {
                if ca.is_swr_bucket(ca.ptr_bucket(p)) {
                    return true;
                }
            }
        }
        false
    }
}

/// Debugfs streaming dump of all zones on all zoned devices (`/sys/kernel/debug/bcachefs/<fs>/zones`).
#[cfg(CONFIG_DEBUG_FS)]
pub enum ZonedZones {}

#[cfg(CONFIG_DEBUG_FS)]
impl crate::os::debugfs::DebugFile for ZonedZones {
    type Obj = Fs;

    async fn show(fs: &Fs, out: &mut crate::os::debugfs::DebugOut) -> Result<(), Errno> {
        let trans = btree_trans!(fs);
        for dev_idx in 0..fs.nr_devices() {
            let Some(ca_io) = fs.dev_get_ioref::<DevWriteRefKind>(dev_idx) else { continue };
            let ca: &Dev = &ca_io;
            let Some(z) = ca.zoned() else { continue };
            let s = z.sub_buckets_per_zone;

            let mut report: Vec<(u64, u8, u8, u64, u64)> = Vec::new();
            let _ = blkdev::report_zones(ca_io.bdev(), 0, z.nr_zones, |zi, _idx| {
                let zone = zi.start / z.zone_sectors;
                let zt = if zi.zone_type.is_conventional() { 1 } else { 2 };
                let cond = match zi.cond {
                    ZoneCond::NotWp => 0,
                    ZoneCond::Empty => 1,
                    ZoneCond::ImpOpen => 2,
                    ZoneCond::ExpOpen => 3,
                    ZoneCond::Closed => 4,
                    ZoneCond::ReadOnly => 0xD,
                    ZoneCond::Full => 0xE,
                    ZoneCond::Offline => 0xF,
                    ZoneCond::Active => 0xFF,
                    ZoneCond::Unknown(v) => v,
                };
                let _ = report.push((zone, zt, cond, zi.wp.saturating_sub(zi.start), zi.capacity));
                Ok(())
            });

            let mut idx = 0usize;
            let mut printed_hdr = false;
            out.print_each(|buf| {
                if !printed_hdr {
                    printed_hdr = true;
                    prt!(buf, "=== dev {dev_idx} ({ca}) zone_sectors={} sub_per_zone={s} nr_zones={} conv={} open={}/{} ===\n",
                         z.zone_sectors, z.nr_zones, z.nr_conv_zones,
                         z.open_zones.load(Relaxed), z.effective_max_open);
                    return Ok(true);
                }
                let Some(&(zone, zt, cond, wp_off, cap)) = report.get(idx) else {
                    return Ok(false);
                };
                idx += 1;
                let first_b = z.zone_first_bucket(zone);
                let kind = if zt == 1 { "CONV" } else { "SWR " };
                if s <= 1 {
                    let (dt, dirty) = trans.lockrestart_do(|t| {
                        let mut iter = BtreeIter::new(t, Btree::alloc, pos(u64::from(dev_idx), first_b),
                                                      BtreeIterFlags::SLOTS | BtreeIterFlags::CACHED);
                        let Some(k) = iter.peek_slot(t)? else { return Ok((DataType::free, 0u32)) };
                        let a = alloc_to_v4(k);
                        Ok((a.data_type(), a.dirty_sectors))
                    }).unwrap_or((DataType::free, 0));
                    let open = fs.bucket_is_open(dev_idx, first_b) as u8;
                    prt!(buf, "  z={zone:<6} {kind} cond=0x{cond:02x} wp={wp_off:<7}/{cap:<7} alloc={dt:<12} dirty={dirty:<7} open={open}\n");
                } else {
                    let st = z.zone_sub.get(zone as usize).map_or(0, |a| a.load(Relaxed));
                    let wp_sub = st & SUB_WP_MASK;
                    let flags = st >> 16;
                    prt!(buf, "  z={zone:<6} {kind} cond=0x{cond:02x} wp={wp_off:<7}/{cap:<7} wp_sub={wp_sub}/{s} flags=0x{flags:x}\n");
                }
                Ok(true)
            }).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod zoned_packing_tests {
    use super::*;

    fn make_test_zoned(nr_zones: u32, nr_conv: u32, sub_per_zone: u32) -> DevZoned {
        let mut zone_cap = Vec::new();
        let mut zone_flags = Vec::new();
        let mut zone_sub = Vec::new();
        let _ = zone_cap.reserve(nr_zones as usize);
        let _ = zone_flags.reserve(nr_zones as usize);
        let _ = zone_sub.reserve(nr_zones as usize);
        for z in 0..nr_zones {
            let _ = zone_cap.push(524288);
            let _ = zone_flags.push(AtomicU8::new(if z < nr_conv { ZONE_FLAG_CONV } else { 0 }));
            let _ = zone_sub.push(AtomicU32::new(0));
        }
        DevZoned {
            zone_sectors: 524288,
            sub_buckets_per_zone: sub_per_zone,
            nr_zones,
            nr_conv_zones: nr_conv,
            max_open_zones: 64,
            max_active_zones: 128,
            effective_max_open: 64,
            max_zone_append_sectors: 1024,
            open_zones: AtomicU32::new(0),
            open_zone_seq: AtomicU32::new(0),
            open_zone_wait: EventCount::new(),
            open_zone_slots: [const { AtomicU32::new(0) }; ZONED_OPEN_SLOTS],
            open_zone_overflow: AtomicU32::new(0),
            zone_cap,
            zone_flags,
            zone_sub,
        }
    }

    fn mark_idle_open(dz: &DevZoned, zone: u32, wp: u32) {
        dz.zone_sub[zone as usize].store(SUB_STATE_ZONE_OPEN | (wp & SUB_WP_MASK), Release);
        dz.open_slot_insert(zone);
        dz.open_zones.fetch_add(1, AcqRel);
    }

    #[test]
    fn candidates_fullest_first_and_tiebreak_lower_zone() {
        let dz = make_test_zoned(64, 2, 128);
        let nbuckets = 64u64 * 128;

        // Open zones out of order with varying fill levels (staircase)
        mark_idle_open(&dz, 10, 5);
        mark_idle_open(&dz, 20, 120);
        mark_idle_open(&dz, 15, 64);
        mark_idle_open(&dz, 30, 120); // tie with zone 20 -> zone 20 wins
        mark_idle_open(&dz, 5, 1);

        let cands = dz.zoned_sub_open_candidates_in(2 * 128, nbuckets, nbuckets);
        assert_eq!(cands.len(), 5);
        assert_eq!(cands[0], 20 * 128 + 120);
        assert_eq!(cands[1], 30 * 128 + 120);
        assert_eq!(cands[2], 15 * 128 + 64);
        assert_eq!(cands[3], 10 * 128 + 5);
        assert_eq!(cands[4], 5 * 128 + 1);
    }

    #[test]
    fn head_of_line_poisoning_bypass_and_reclaim_priority() {
        let dz = make_test_zoned(64, 2, 128);
        let nbuckets = 64u64 * 128;

        // Zone 3 (lowest index, fullest) is poisoned with FINISH_HINT
        mark_idle_open(&dz, 3, 125);
        dz.zone_flags[3].fetch_or(ZONE_FLAG_FINISH_HINT, Relaxed);

        // Zone 4 is quarantined
        mark_idle_open(&dz, 4, 110);
        dz.zone_flags[4].fetch_or(ZONE_FLAG_QUARANTINE, Relaxed);

        // Zone 5 is actively writing (SUB_STATE_OPEN)
        dz.zone_sub[5].store(SUB_STATE_ZONE_OPEN | SUB_STATE_OPEN | 100, Release);
        dz.open_slot_insert(5);

        // Zone 8 and 12 are healthy idle open zones
        mark_idle_open(&dz, 8, 20);
        mark_idle_open(&dz, 12, 90);

        // Allocation candidates must skip poisoned/quarantined/busy zones and return 12 then 8
        let cands = dz.zoned_sub_open_candidates_in(2 * 128, nbuckets, nbuckets);
        assert_eq!(cands.as_slice(), &[12 * 128 + 90, 8 * 128 + 20]);

        // Reclaim with allow_finish_healthy=false returns ONLY unallocatable zones (3 then 4)
        let r_unalloc = dz.zoned_sub_reclaim_candidates(false);
        assert_eq!(r_unalloc.as_slice(), &[3, 4]);

        // Reclaim with allow_finish_healthy=true returns unallocatable first, then fullest healthy (12 then 8)
        let r_all = dz.zoned_sub_reclaim_candidates(true);
        assert_eq!(r_all.as_slice(), &[3, 4, 12, 8]);
    }

    #[test]
    fn range_and_shrink_limit_respected() {
        let dz = make_test_zoned(32, 2, 128);
        mark_idle_open(&dz, 5, 50);
        mark_idle_open(&dz, 10, 100);
        mark_idle_open(&dz, 20, 120);

        // Shrink limit cuts off zone 20; range_min cuts off zone 5
        let cands = dz.zoned_sub_open_candidates_in(6 * 128, 32 * 128, 15 * 128);
        assert_eq!(cands.as_slice(), &[10 * 128 + 100]);
    }

    #[test]
    fn open_slot_table_overflow_fallback_and_cleanup() {
        let dz = make_test_zoned(200, 2, 128);
        let nbuckets = 200u64 * 128;

        // Open 140 zones (> ZONED_OPEN_SLOTS = 128) to exercise overflow fallback
        for z in 2..142u32 {
            let wp = (z - 1).min(127);
            mark_idle_open(&dz, z, wp);
        }
        assert!(dz.open_zone_overflow.load(Acquire) > 0);

        // Fullest candidate must still be found via overflow fallback scan
        let cands = dz.zoned_sub_open_candidates_in(2 * 128, nbuckets, nbuckets);
        assert_eq!(cands.len(), ZONED_OPEN_CANDIDATES_MAX);
        // Zones 128..=141 all have wp=127, lowest zone index 128 wins tie-break
        assert_eq!(cands[0], 128 * 128 + 127);

        // Remove all zones and verify overflow returns cleanly to 0
        for z in 2..142u32 {
            dz.open_slot_remove(z);
            dz.zone_sub[z as usize].store(128, Release);
        }
        assert_eq!(dz.open_zone_overflow.load(Acquire), 0);
        assert!(dz.zoned_sub_open_candidates_in(2 * 128, nbuckets, nbuckets).is_empty());

        let s0 = dz.open_zone_seq.load(Acquire);
        dz.bump_open_zone_seq();
        assert_eq!(dz.open_zone_seq.load(Acquire), s0.wrapping_add(1));
    }

    #[test]
    fn discard_skip_and_wait_close_flags_isolated() {
        let dz = make_test_zoned(16, 2, 128);
        assert!(!dz.zone_discard_skip(4));
        dz.zone_set_discard_skip(4);
        assert!(dz.zone_discard_skip(4));
        assert!(!dz.zone_discard_skip(5));

        dz.zone_set_discard_wait_close(4);
        assert!(dz.zone_discard_skip(4));
        assert!(dz.zone_take_discard_wait_close(4));
        assert!(!dz.zone_take_discard_wait_close(4));
        assert!(dz.zone_discard_skip(4));

        dz.zone_set_discard_skip(7);
        dz.zone_clear_discard_skip(4);
        assert!(!dz.zone_discard_skip(4));
        assert!(dz.zone_discard_skip(7));

        dz.zone_clear_all_discard_skip();
        assert!(!dz.zone_discard_skip(7));
    }
}
