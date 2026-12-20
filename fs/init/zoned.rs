// SPDX-License-Identifier: GPL-2.0

//! Host-Managed SMR / Zoned Block Device (ZBD) runtime state, asynchronous
//! zone close/finish/reset worker, mount-time WP reconciliation, and
//! observability (sysfs / debugfs).

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering::Relaxed};

use pin_init::Zeroable;

use crate::alloc::background::alloc_to_v4;
use crate::alloc::backpointers::BackpointerPos;
use crate::alloc::foreground::OpenBucketSlot;
use crate::btree::bkey::pos;
use crate::btree::iter::{BtreeIter, BtreeIterFlags};
use crate::btree_trans;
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

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneCloseAction {
    Finish = 1,
    /// Uncommitted SWR zone that had write IO submitted: finish it to release
    /// the hardware open-zone slot and quarantine it from further allocation
    /// rather than issuing an unchecked runtime ZONE_RESET.
    FinishQuarantine = 2,
}

impl ZoneCloseAction {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Finish),
            2 => Some(Self::FinishQuarantine),
            _ => None,
        }
    }
}

pub struct DevZoned {
    pub zone_sectors: u64,
    pub nr_zones: u32,
    pub nr_conv_zones: u32,
    pub max_open_zones: u32,
    pub max_active_zones: u32,
    pub effective_max_open: u32,
    pub max_zone_append_sectors: u32,
    pub open_zones: AtomicU32,
    pub open_zone_wait: EventCount,
    pub zone_cap: Vec<u32>,
    pub zone_flags: Vec<AtomicU8>,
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

    if zone_sectors != u64::from(mi.bucket_size) {
        prt!(err, "Cannot online {}: zone size ({zone_sectors} sectors) != bucket size ({} sectors)\n",
             ca, mi.bucket_size);
        return Err(BchError::from(Errno::EINVAL));
    }

    if u64::from(nr_zones) < mi.nbuckets {
        prt!(err, "Cannot online {}: device has {nr_zones} zones, fewer than sb nbuckets ({})\n",
             ca, mi.nbuckets);
        return fs.throw(Errcode::device_size_too_small);
    }

    let mut zone_cap = Vec::new();
    let mut zone_flags = Vec::new();
    let cap_len = nr_zones as usize;
    zone_cap.reserve(cap_len).map_err(|_| BchError::from(Errno::ENOMEM))?;
    zone_flags.reserve(cap_len).map_err(|_| BchError::from(Errno::ENOMEM))?;
    for _ in 0..cap_len {
        let _ = zone_cap.push(zone_sectors as u32);
        let _ = zone_flags.push(AtomicU8::new(0));
    }

    let mut nr_conv_zones: u32 = 0;
    let mut saw_non_conv = false;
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
            }
            if z.cond.is_offline() {
                f |= ZONE_FLAG_OFFLINE;
            }
            if z.cond.is_readonly() {
                f |= ZONE_FLAG_READONLY;
            }
            zone_flags[i].store(f, Relaxed);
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

    let max_open_zones = blkdev::max_open_zones(bdev);
    let max_active_zones = blkdev::max_active_zones(bdev);
    let effective_max_open = min_non_zero(max_open_zones, max_active_zones);
    let max_zone_append_sectors = blkdev::max_zone_append_sectors(bdev);

    let dz = kbox_new(DevZoned {
        zone_sectors,
        nr_zones,
        nr_conv_zones,
        max_open_zones,
        max_active_zones,
        effective_max_open,
        max_zone_append_sectors,
        open_zones: AtomicU32::new(0),
        open_zone_wait: EventCount::new(),
        zone_cap,
        zone_flags,
    }).map_err(|_| BchError::from(Errno::ENOMEM))?;

    fs.log().info(message!(
        "zoned device {ca}: zone_size={} sectors, nr_zones={nr_zones}, conv_zones={nr_conv_zones}, \
         max_open={max_open_zones}, max_active={max_active_zones}, max_append={max_zone_append_sectors} sectors",
        zone_sectors));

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

    pub fn is_swr_bucket(&self, b: u64) -> bool {
        self.zoned().is_some_and(|z| b >= u64::from(z.nr_conv_zones))
    }

    pub fn zoned_bucket_cap(&self, b: u64) -> u32 {
        match self.zoned() {
            Some(z) => z.zone_cap.get(b as usize).copied().unwrap_or(self.mi.get().bucket_size),
            None => self.mi.get().bucket_size,
        }
    }

    pub fn zoned_bucket_unwritable(&self, b: u64) -> bool {
        self.zoned().is_some_and(|z| {
            z.zone_flags.get(b as usize).is_some_and(|f| {
                f.load(Relaxed) & (ZONE_FLAG_OFFLINE | ZONE_FLAG_READONLY | ZONE_FLAG_QUARANTINE) != 0
            })
        })
    }

    pub fn zoned_quarantine_bucket(&self, b: u64) {
        if let Some(z) = self.zoned() {
            if let Some(f) = z.zone_flags.get(b as usize) {
                f.fetch_or(ZONE_FLAG_QUARANTINE, Relaxed);
            }
        }
    }

    pub fn zoned_max_append_sectors(&self, b: u64) -> u32 {
        self.zoned().filter(|z| b >= u64::from(z.nr_conv_zones))
            .map_or(0, |z| z.max_zone_append_sectors)
    }

    /// Bucket allocation range `[min, max)` on this device for @data_type.
    pub fn alloc_bucket_range(&self, data_type: DataType) -> (u64, u64) {
        let first = u64::from(self.mi.get().first_bucket);
        let end = self.mi.get().nbuckets;
        let Some(z) = self.zoned() else {
            return (first, end);
        };
        let conv_end = u64::from(z.nr_conv_zones).min(end);
        match data_type {
            DataType::btree | DataType::journal | DataType::sb => (first, conv_end),
            _ => (first.max(conv_end), end),
        }
    }

    pub fn zoned_open_zone_put(&self) {
        if let Some(z) = self.zoned() {
            z.open_zones.fetch_sub(1, core::sync::atomic::Ordering::Release);
            z.open_zone_wait.wake();
            self.fs().allocator.open_buckets_events.wake();
            self.alloc_wake();
        }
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

/// Asynchronous worker that finishes partial SWR zones or resets uncommitted
/// SWR zones before releasing their open_buckets_hash slots and open_zones count.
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
        let Some(action) = ZoneCloseAction::from_u8(o.zoned_close_action.get()) else {
            ca.zoned_open_zone_put();
            fs.open_bucket_close_complete(ob_idx);
            continue;
        };

        let sector = ca.bucket_to_sector(bucket);
        if action == ZoneCloseAction::FinishQuarantine {
            fs.log().warn(message!(
                "zoned: dev {ca} zone {bucket} had uncommitted write IO; finishing and quarantining until next verified recovery"));
        }

        if !fs.opts().nochanges.get() && !ca.zoned_bucket_unwritable(bucket) {
            if let Some(ca_io) = fs.dev_get_ioref::<DevWriteRefKind>(ca.dev_idx.into()) {
                match blkdev::zone_mgmt(ca_io.bdev(), ZoneMgmtOp::Finish, sector, z.zone_sectors) {
                    Ok(()) => {
                        fs.event_inc_trace(events::zoned_zone_finish, |out| {
                            prt!(out, "dev {ca} zone {bucket} sector {sector}");
                        });
                    }
                    Err(e) => {
                        ca.zoned_quarantine_bucket(bucket);
                        fs.event_inc_trace(events::zoned_io_error, |out| {
                            prt!(out, "dev {ca} zone {bucket} {action:?} failed: {e}");
                        });
                        let mut msg = fs.log().msg();
                        prt!(msg, "zoned: dev {ca} zone {bucket} {action:?} at sector {sector} failed: {e}\n");
                        fs.emergency_read_only(&mut msg);
                    }
                }
            }
        }
        if action == ZoneCloseAction::FinishQuarantine {
            ca.zoned_quarantine_bucket(bucket);
        }

        ca.zoned_open_zone_put();
        fs.open_bucket_close_complete(ob_idx);
    }
}

/// Drain all queued zone close operations on @ca (or all zoned devices if None).
pub fn zoned_close_flush(fs: &Fs, ca: Option<&Dev>) {
    if let Some(ca) = ca {
        if ca.is_zoned() {
            zoned_close_work(ca);
        }
        return;
    }

    for dev_idx in 0..fs.nr_devices() {
        let Some(ca) = fs.dev_get_ioref::<DevWriteRefKind>(dev_idx) else { continue };
        if ca.is_zoned() {
            zoned_close_work(&ca);
        }
    }
}

/// Mount-time reconciliation between hardware zone write pointers/conditions
/// and bcachefs's `Btree::alloc` state.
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

        // Verify journal ring lives strictly inside conventional zones
        let conv_end = u64::from(z.nr_conv_zones);
        let bad_journal = ca.with_journal_ring(|r| r.buckets().iter().any(|&b| b >= conv_end));
        if bad_journal {
            fs.log().err(message!("zoned: dev {ca} has journal bucket(s) outside conventional zones (< {conv_end})"));
            return Err(BchError::from(Errno::EINVAL));
        }

        let nbuckets = ca.mi.get().nbuckets;
        let nr_swr = nbuckets.saturating_sub(conv_end) as u32;
        if nr_swr == 0 {
            continue;
        }

        let mut actions: Vec<(u64, u64, ZoneCond, u64)> = Vec::new();
        blkdev::report_zones(ca_io.bdev(), conv_end * z.zone_sectors, nr_swr, |zi, _idx| {
            let b = zi.start / z.zone_sectors;
            if (b as usize) < z.zone_flags.len() {
                let mut f = if zi.zone_type.is_conventional() { ZONE_FLAG_CONV } else { 0 };
                if zi.cond.is_offline() { f |= ZONE_FLAG_OFFLINE; }
                if zi.cond.is_readonly() { f |= ZONE_FLAG_READONLY; }
                z.zone_flags[b as usize].store(f, Relaxed);
            }
            if zi.zone_type.is_seq_write_required() {
                let _ = actions.push((b, zi.start, zi.cond, zi.wp));
            }
            Ok(())
        }).map_err(BchError::from)?;

        // Single sequential scan of Btree::alloc over SWR zones (automatically
        // merges dirty key_cache entries via KEY_CACHED) instead of O(nr_swr)
        // independent btree descents on multi-10TB HM-SMR drives.
        let mut alloc_entries: Vec<(u64, DataType, u32, u32, u32)> = Vec::new();
        {
            let mut iter = BtreeIter::new(&trans, Btree::alloc, pos(u64::from(dev_idx), conv_end),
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
        for &(b, start, cond, wp) in &actions {
            if cond.is_offline() || cond.is_readonly() {
                fs.log().warn(message!("zoned: dev {ca} zone {b} is {:?}; marking unwritable", cond));
                continue;
            }

            while alloc_idx < alloc_entries.len() && alloc_entries[alloc_idx].0 < b {
                alloc_idx += 1;
            }

            let (data_type, dirty_sectors, cached_sectors, stripe_sectors) =
                if alloc_idx < alloc_entries.len() && alloc_entries[alloc_idx].0 == b {
                    let (_, dt, dirty, cached, stripe) = alloc_entries[alloc_idx];
                    (dt, dirty, cached, stripe)
                } else if cond.is_empty()
                    && trans.btree_key_cache_find(Btree::alloc, pos(u64::from(dev_idx), b)).is_none()
                {
                    continue;
                } else {
                    trans.lockrestart_do(|t| {
                        let mut iter = BtreeIter::new(t, Btree::alloc, pos(u64::from(dev_idx), b),
                                                      BtreeIterFlags::SLOTS | BtreeIterFlags::CACHED);
                        let Some(k) = iter.peek_slot(t)? else {
                            return Ok((DataType::free, 0u32, 0u32, 0u32));
                        };
                        let a = alloc_to_v4(k);
                        Ok((a.data_type(), a.dirty_sectors, a.cached_sectors, a.stripe_sectors))
                    })?
                };

            match data_type {
                DataType::free => {
                    if !cond.is_empty() {
                        if !rw {
                            fs.log().warn(message!("zoned: dev {ca} free zone {b} is non-empty ({:?}, wp={wp}) on ro mount", cond));
                        } else if !allow_auto_reset {
                            mismatches += 1;
                            fs.event_inc_trace(events::zoned_wp_mismatch, |out| {
                                prt!(out, "dev {ca} zone {b} refusing recovery reset (alloc/backpointers damaged or norecovery)");
                            });
                            fs.log().err(message!(
                                "zoned: refusing automatic ZONE_RESET on dev {ca} zone {b} ({:?}, wp={wp}): \
                                 alloc/backpointers damaged or norecovery active; mount with -o ro,nochanges or run fsck",
                                cond));
                        } else if dirty_sectors != 0 || cached_sectors != 0 || stripe_sectors != 0 {
                            mismatches += 1;
                            fs.event_inc_trace(events::zoned_wp_mismatch, |out| {
                                prt!(out, "dev {ca} zone {b} free alloc has live sectors dirty={dirty_sectors} cached={cached_sectors} stripe={stripe_sectors}");
                            });
                            fs.log().err(message!(
                                "zoned: refusing ZONE_RESET on dev {ca} zone {b}: alloc says free but \
                                 dirty={dirty_sectors} cached={cached_sectors} stripe={stripe_sectors}"));
                        } else {
                            if !wb_flushed {
                                trans.write_buffer_flush_sync()?;
                                wb_flushed = true;
                            }
                            let bp_range = BackpointerPos::bucket_range(ca, pos(u64::from(dev_idx), b));
                            let live_bp = trans.lockrestart_do(|t| {
                                let mut iter = BtreeIter::new(t, Btree::backpointers, *bp_range.start(),
                                                              BtreeIterFlags::empty());
                                Ok(iter.peek(t)?.filter(|k| k.k.p <= *bp_range.end()).map(|k| k.k.p))
                            })?;
                            if let Some(bp_pos) = live_bp {
                                mismatches += 1;
                                fs.event_inc_trace(events::zoned_wp_mismatch, |out| {
                                    prt!(out, "dev {ca} zone {b} free alloc has live backpointer at {bp_pos}");
                                });
                                fs.log().err(message!(
                                    "zoned: refusing ZONE_RESET on dev {ca} zone {b}: alloc says free but \
                                     live backpointer exists at {bp_pos}"));
                            } else {
                                if let Err(e) = blkdev::zone_mgmt(ca_io.bdev(), ZoneMgmtOp::Reset, start, z.zone_sectors) {
                                    fs.event_inc(events::zoned_io_error);
                                    fs.log().err(message!("zoned: recovery reset failed on dev {ca} zone {b}: {e}"));
                                    return Err(BchError::from(e));
                                }
                                fs.event_inc_trace(events::zoned_recovery_reset, |out| {
                                    prt!(out, "dev {ca} zone {b} cond {:?} wp {wp}", cond);
                                });
                                resets += 1;
                            }
                        }
                    }
                }
                DataType::need_discard | DataType::need_gc_gens => {}
                _ => {
                    if cond.is_empty() {
                        mismatches += 1;
                        fs.event_inc_trace(events::zoned_wp_mismatch, |out| {
                            prt!(out, "dev {ca} zone {b} alloc={data_type} but hw zone is EMPTY");
                        });
                        fs.log().err(message!("zoned: WP mismatch on dev {ca} zone {b}: alloc={data_type} but hardware zone is EMPTY"));
                    } else if cond.is_open_or_closed() {
                        if rw {
                            if let Err(e) = blkdev::zone_mgmt(ca_io.bdev(), ZoneMgmtOp::Finish, start, z.zone_sectors) {
                                fs.event_inc(events::zoned_io_error);
                                fs.log().err(message!("zoned: recovery finish failed on dev {ca} zone {b}: {e}"));
                                return Err(BchError::from(e));
                            }
                            fs.event_inc_trace(events::zoned_recovery_finish, |out| {
                                prt!(out, "dev {ca} zone {b} cond {:?} wp {wp}", cond);
                            });
                            finishes += 1;
                        }
                    }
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

    Ok(())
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

            let mut report: Vec<(u64, u8, u8, u64, u64)> = Vec::new();
            let _ = blkdev::report_zones(ca_io.bdev(), 0, z.nr_zones, |zi, _idx| {
                let b = zi.start / z.zone_sectors;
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
                let _ = report.push((b, zt, cond, zi.wp.saturating_sub(zi.start), zi.capacity));
                Ok(())
            });

            let mut idx = 0usize;
            let mut printed_hdr = false;
            out.print_each(|buf| {
                if !printed_hdr {
                    printed_hdr = true;
                    prt!(buf, "=== dev {dev_idx} ({ca}) zone_sectors={} nr_zones={} conv={} open={}/{} ===\n",
                         z.zone_sectors, z.nr_zones, z.nr_conv_zones,
                         z.open_zones.load(Relaxed), z.effective_max_open);
                    return Ok(true);
                }
                let Some(&(b, zt, cond, wp_off, cap)) = report.get(idx) else {
                    return Ok(false);
                };
                idx += 1;
                let (dt, dirty) = trans.lockrestart_do(|t| {
                    let mut iter = BtreeIter::new(t, Btree::alloc, pos(u64::from(dev_idx), b),
                                                  BtreeIterFlags::SLOTS | BtreeIterFlags::CACHED);
                    let Some(k) = iter.peek_slot(t)? else { return Ok((DataType::free, 0u32)) };
                    let a = alloc_to_v4(k);
                    Ok((a.data_type(), a.dirty_sectors))
                }).unwrap_or((DataType::free, 0));
                let open = fs.bucket_is_open(dev_idx, b) as u8;
                let kind = if zt == 1 { "CONV" } else { "SWR " };
                prt!(buf, "  z={b:<6} {kind} cond=0x{cond:02x} wp={wp_off:<7}/{cap:<7} alloc={dt:<12} dirty={dirty:<7} open={open}\n");
                Ok(true)
            }).await?;
        }
        Ok(())
    }
}
