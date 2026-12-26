// SPDX-License-Identifier: GPL-2.0

//! Write points - foreground.c's: what a write allocates its sectors from,
//! and how it finds one.
//!
//! A write point holds open buckets, one per copy, that writes append to:
//! with what a write allocating from it uses, WritePointLocked, under its
//! lock, held for a write by a LockedWritePoint - see sector_alloc.rs.
//!
//! A write names one by a specifier (WritePointSpec): by name - the btree's,
//! copygc's or reconcile's own - or by a hashed value, bit 0 set, for
//! which one of write_points[0..nr] is found, or the least recently used
//! given it. Those are in a hash by the specifier each was last used for,
//! write_points_hash_lock's to change, walked without it: write points are
//! never freed, so a walk racing a move only strays into another chain -
//! bounded, and a miss falls to the least recently used, under the lock,
//! where it's looked for again. A write point's specifier is written under
//! its own lock and the hash lock, so a finder holding its lock can check it
//! still has the one it wanted.
//!
//! The write points in use grow while free space is plentiful against what
//! they strand - a bucket each - and shrink when an allocation finds it
//! isn't: too_many_writepoints().

use crate::alloc::{dev_select::DevStripeState, foreground::{FsAllocator, OpenBuckets}};
use crate::btree::iter::TransAttempt;
use crate::data::ec::head::stripe_heads_stop;
use crate::format::DataType;
use crate::fs::{Dev, Fs};
use crate::locking::{ByteLock, ExclusiveGuard, Lockdep, Locked};
use crate::os::{kernel::local_clock, workqueue::Queue};
use crate::types::CacheAligned;
use crate::util::hash::hash_64;
use crate::util::maybe_rcu_alloc::MaybeRcuAlloc;
use crate::util::projections::Volatile;
use crate::util::rcu::read_lock;
use crate::util::task::SingleThreadQueue;
use crate::util::{HumanReadable, Nsecs, Printbuf, ToText};
use crate::{new_lock, prt};
use cstruct_macros::{Init, MaybeZeroable, Publish, NonZeroPlain, NonZeroWord};
use pin_init::pin_data;

pub const WRITE_POINT_HASH_NR: u32 = 32;
pub const WRITE_POINT_MAX: u32 = 32;

/// A write point's index in c->allocator.write_points, plus one: a link in
/// the write point hash, which C has as a u8, 0 for none.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, NonZeroWord, NonZeroPlain)]
pub struct WritePointIdx(core::num::NonZero<u8>);

impl WritePointIdx {
    pub fn new(idx: usize) -> Self {
        WritePointIdx(u8::try_from(idx + 1).ok().and_then(core::num::NonZero::new).expect("a write point's index"))
    }

    pub fn get(self) -> usize {
        usize::from(self.0.get()) - 1
    }
}

/* the write point lock's: what a write allocating from it uses */
#[derive(MaybeZeroable)]
pub struct WritePointLocked {
    /* calculated based on how many pointers we're actually going to use: */
    pub sectors_free: u32,
    pub prev_sectors_free: u32,

    pub ptrs: OpenBuckets,
    pub stripe: DevStripeState,

    pub sectors_allocated: u64,
}

/// Which write point it is, and when it was last used: written under its
/// lock - and the identity under write_points_hash_lock too - and read
/// without either, to find one or the one to reuse.
#[repr(C)]
#[derive(MaybeZeroable, Publish)]
pub struct WritePointId {
    pub last_used: u64,
    pub write_point: usize,
}

#[pin_data]
#[derive(MaybeZeroable, Init)]
#[init_args(data_type: DataType)]
pub struct WritePointAlloc {
    pub __align: CacheAligned,
    /* the next in its hash chain: write_points_hash_lock's */
    pub hash_next: Volatile<Option<WritePointIdx>>,
    #[init(data_type)]
    pub data_type: DataType,
    #[pin]
    #[init(new_lock!(<- ::pin_init::init_zeroed(), ::pin_init::zeroed(), "WritePointAlloc::lock"))]
    pub lock: Locked<Lockdep<ByteLock>, WritePointLocked, WritePointId>,
}

#[pin_data]
#[derive(MaybeZeroable, Init)]
#[init_args(data_type: DataType)]
pub struct WritePoint {
    #[pin]
    #[init(WritePointAlloc::init(data_type))]
    pub alloc: WritePointAlloc,
    pub __align: CacheAligned,
    /*
     * its writes, their IO done, run by its work item: their index updates -
     * queued on the queue it's given, once that's made
     */
    #[init(MaybeRcuAlloc::new(SingleThreadQueue::init()))]
    pub index_updates: MaybeRcuAlloc<SingleThreadQueue>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, MaybeZeroable)]
pub struct WritePointSpecifier {
    pub v: usize,
}

/// The write points in use, of write_points[], and their hash, by the
/// specifier each was last used for: read without write_points_hash_lock
/// - write_point.rs.
#[repr(C)]
#[derive(MaybeZeroable, Publish)]
pub struct WritePointsHash {
    pub write_points_nr: u32,
    pub write_points_hash: [Option<WritePointIdx>; WRITE_POINT_HASH_NR as usize],
}

/// write_points_hash_lock, held.
type HashGuard<'a> = ExclusiveGuard<'a, Lockdep<ByteLock>, (), WritePointsHash>;

/// A write point's lock, held.
pub(crate) type WritePointGuard<'a> = ExclusiveGuard<'a, Lockdep<ByteLock>, WritePointLocked, WritePointId>;

/// A write point, as a write names it.
#[derive(Clone, Copy)]
pub(crate) enum WritePointSpec<'a> {
    Named(&'a WritePoint),
    Hashed(usize),
}

impl WritePointSpecifier {
    /// The filesystem's own write points, by name.
    pub const BTREE: Self     = Self { v: 2 };
    pub const COPYGC: Self    = Self { v: 4 };
    pub const RECONCILE: Self = Self { v: 6 };

    /// One of write_points[] - the same for the same @v, while it's in use:
    /// bit 0 marks it hashed.
    pub const fn hashed(v: usize) -> Self {
        Self { v: v | 1 }
    }

    pub(crate) fn spec(self, fs: &Fs) -> WritePointSpec<'_> {
        match self {
            Self::BTREE     => WritePointSpec::Named(&fs.allocator.btree_write_point),
            Self::COPYGC    => WritePointSpec::Named(&fs.copygc.write_point),
            Self::RECONCILE => WritePointSpec::Named(&fs.allocator.reconcile_write_point),
            Self { v } if v & 1 != 0 => WritePointSpec::Hashed(v),
            Self { v } => panic!("write point specifier {v:#x}: neither hashed nor one of the filesystem's write points"),
        }
    }
}

// ── The hash ─────────────────────────────────────────────────────────────

impl FsAllocator {
    fn wp_hash_slot(write_point: usize) -> usize {
        hash_64(write_point as u64, WRITE_POINT_HASH_NR.ilog2()) as usize
    }

    /// The write point last used for @write_point, if a walk without the
    /// lock finds it: one may be missed, or moved since.
    fn wp_hash_find(&self, write_point: usize) -> Option<&WritePoint> {
        let at = |i: WritePointIdx| &self.write_points[i.get()];
        let first = self.write_points_hash_lock.write_points_hash[Self::wp_hash_slot(write_point)].get().map(at);
        core::iter::successors(first, |wp| wp.alloc.hash_next.get().map(at))
            // bounded: a link followed racing a move may lead anywhere
            .take(self.write_points.len())
            .find(|wp| wp.alloc.lock.write_point.get() == write_point)
    }

    /// Write point @i into the hash, by its specifier.
    fn wp_hash_add(&self, g: &mut HashGuard<'_>, i: WritePointIdx) {
        let wp = &self.write_points[i.get()];
        let head = &g.published().write_points_hash[Self::wp_hash_slot(wp.alloc.lock.write_point.get())];
        wp.alloc.hash_next.set(head.get());
        head.set(Some(i));
    }

    /// Write point @i out of the hash. Its own link stays: a walk on it
    /// carries on.
    fn wp_hash_del(&self, g: &mut HashGuard<'_>, i: WritePointIdx) {
        let wp = &self.write_points[i.get()];
        let head = &g.published().write_points_hash[Self::wp_hash_slot(wp.alloc.lock.write_point.get())];
        if head.get() == Some(i) {
            head.set(wp.alloc.hash_next.get());
            return;
        }

        let mut j = head.get();
        loop {
            let prev = &self.write_points[j.expect("a write point in its hash chain").get()];
            if prev.alloc.hash_next.get() == Some(i) {
                prev.alloc.hash_next.set(wp.alloc.hash_next.get());
                return;
            }
            j = prev.alloc.hash_next.get();
        }
    }
}

// ── Finding one ──────────────────────────────────────────────────────────

impl Fs {
    /// Whether the write points in use strand more than 1/@factor of the
    /// free space: an open bucket each.
    fn too_many_writepoints(&self, factor: u64) -> bool {
        let stranded = u64::from(self.allocator.write_points_hash_lock.write_points_nr.get()) *
            u64::from(self.capacity.bucket_size_max.get());
        stranded * factor > self.usage_read_short().free
    }

    fn zoned_max_writepoints(&self) -> Option<u32> {
        let rcu = read_lock();
        let mut cap: Option<u32> = None;
        for ca in self.rw_devs_rcu(&rcu) {
            if let Some(z) = ca.zoned() {
                if z.effective_max_open != 0 {
                    // Keep hashed foreground write points well below the normal
                    // watermark open-zone budget so idle write points + in-flight
                    // IOs cannot pin the entire hardware open_zones pool.
                    let normal_limit = crate::alloc::foreground::zoned_open_zones_limit(
                        z.effective_max_open,
                        crate::alloc::foreground::Watermark::normal,
                    );
                    let dev_cap = (normal_limit / 2).max(1);
                    cap = Some(cap.map_or(dev_cap, |c| c.min(dev_cap)));
                }
            }
        }
        cap
    }

    /// Clamp active hashed write points down to `zoned_max_writepoints()`
    /// (called after zoned devices are brought online / reconciled so the
    /// default 32-entry pool never oversubscribes low `max_open_zones` devices).
    pub(crate) fn zoned_clamp_writepoints(&self) {
        let Some(cap) = self.zoned_max_writepoints() else { return };
        let a = &self.allocator;
        loop {
            let wp = {
                let mut g = a.write_points_hash_lock.lock();
                let nr = a.write_points_hash_lock.write_points_nr.get();
                if nr <= cap || nr <= 1 {
                    return;
                }
                g.published().write_points_nr.set(nr - 1);
                let i = WritePointIdx::new(nr as usize - 1);
                a.wp_hash_del(&mut g, i);
                &a.write_points[i.get()]
            };
            let mut g = wp.alloc.lock.lock();
            let evicted: OpenBuckets = g.ptrs.drain(..).collect();
            g.sectors_free = 0;
            drop(g);
            evicted.into_iter().for_each(|i| self.open_bucket_free_unused(i.into_ob(self)));
        }
    }

    /// Evict any open bucket on @dev with `bucket >= min_bucket` from every
    /// write point (used before shrinking a device to @min_bucket).
    pub(crate) fn evict_writepoints_above(&self, dev: u8, min_bucket: u64) {
        let a = &self.allocator;
        let all_wps = [
            &a.btree_write_point,
            &a.reconcile_write_point,
        ];
        for wp in all_wps.into_iter().chain(a.write_points.iter()) {
            let mut g = wp.alloc.lock.lock();
            let evicted: OpenBuckets = g.ptrs.extract_if(.., |i| {
                let ob = i.get(self);
                ob.id().dev() == dev && ob.id().bucket() >= min_bucket
            }).collect();
            if !evicted.is_empty() {
                g.sectors_free = 0;
            }
            drop(g);
            evicted.into_iter().for_each(|i| i.put(self));
        }
    }

    /// Reclaim an open-zone slot or idle an SWR zone when a zoned device hits
    /// its open-zone limit.
    ///
    /// 1. Always finishes permanently unallocatable (`FINISH_HINT` / unwritable)
    ///    idle open zones first.
    /// 2. When `allow_finish_healthy` is true, finishes the **fullest** idle
    ///    open zone (`wp_sub` descending) to minimize wasted zone padding.
    /// 3. Evicts an SWR open bucket from another `WritePoint` (preferring
    ///    truly-idle `pin == 1` buckets first, falling back to LRU active ones
    ///    so their in-flight IO completion closes the bucket and wakes waiters).
    ///    Returns `true` ONLY when a slot/zone became immediately reusable
    ///    synchronously; if closing was queued asynchronously (`PadSub`/`Finish`
    ///    or in-flight IO), returns `false` so callers sleep cleanly instead of
    ///    spinning.
    pub(crate) fn zoned_reclaim_open_zone(&self, skip_wp: Option<&WritePoint>,
                                          target_dev: Option<u8>,
                                          allow_finish_healthy: bool) -> bool {
        use core::sync::atomic::Ordering::{Acquire, Relaxed};

        let reclaim_idle_sub_zone = |finish_healthy: bool| -> bool {
            let start = target_dev.map_or(0, u32::from);
            let end = target_dev.map_or(self.nr_devices(), |d| u32::from(d) + 1);
            for dev_idx in start..end {
                let ca_opt = {
                    let rcu = read_lock();
                    self.dev_rcu(dev_idx, &rcu)
                        .and_then(|ca| {
                            (ca.zoned_sub_per_zone() > 1)
                                .then(|| self.dev_get_ioref::<crate::sb::members::DevWriteRefKind>(dev_idx))
                        })
                        .flatten()
                };
                if let Some(ca_io) = ca_opt {
                    if ca_io.zoned_sub_reclaim_idle_open_zone(finish_healthy) {
                        return true;
                    }
                }
            }
            false
        };

        // Step 1: Always clean up permanently unallocatable idle zones first.
        if reclaim_idle_sub_zone(false) {
            return true;
        }
        // Step 2: When explicitly allowed, finish the fullest healthy idle zone.
        if allow_finish_healthy && reclaim_idle_sub_zone(true) {
            return true;
        }

        // Step 3: Evict an SWR open bucket from another WritePoint.
        // Snapshot open_zone_seq on the evicted device(s) so we only return
        // true if eviction synchronously made a zone idle or closed a zone.
        let try_evict_wp = |wp: &WritePoint, idle_only: bool| -> Option<bool> {
            if skip_wp.is_some_and(|s| core::ptr::eq(s, wp)) {
                return None;
            }
            let Some(mut g) = wp.alloc.lock.try_lock() else {
                return None;
            };
            let matches_bucket = |ob: &crate::alloc::foreground::OpenBucketRef| {
                let dev_ok = target_dev.is_none_or(|d| ob.id().dev() == d);
                let pin_ok = !idle_only || ob.pin.load(Relaxed) == 1;
                dev_ok && pin_ok && ob.ca().is_swr_bucket(ob.id().bucket())
            };
            let evicted: OpenBuckets = g.ptrs.extract_if(.., |i| matches_bucket(&i.get(self))).collect();
            if evicted.is_empty() {
                return None;
            }
            let mut before_seq: crate::data_structures::array_vec::ArrayVec<(u8, u32), 8> =
                crate::data_structures::array_vec::ArrayVec::new();
            for i in &evicted {
                let ob = i.get(self);
                if let Some(z) = ob.ca().zoned() {
                    let _ = before_seq.push((ob.id().dev(), z.open_zone_seq.load(Acquire)));
                }
            }
            g.sectors_free = 0;
            drop(g);
            evicted.into_iter().for_each(|i| i.put(self));

            let rcu = read_lock();
            let sync_progress = before_seq.iter().any(|&(dev, seq)| {
                self.dev_rcu(dev.into(), &rcu)
                    .and_then(|ca| ca.zoned())
                    .is_some_and(|z| z.open_zone_seq.load(Acquire) != seq)
            });
            Some(sync_progress)
        };

        let a = &self.allocator;
        let nr = a.write_points_hash_lock.write_points_nr.get() as usize;

        // First pass: truly idle WritePoints (pin == 1); second pass: LRU active WritePoints
        for idle_only in [true, false] {
            if let Some(sync) = try_evict_wp(&a.reconcile_write_point, idle_only) {
                return sync;
            }
            if let Some(sync) = try_evict_wp(&self.copygc.write_point, idle_only) {
                return sync;
            }

            let mut best: Option<(usize, u64)> = None;
            for (idx, wp) in a.write_points[..nr].iter().enumerate() {
                if skip_wp.is_some_and(|s| core::ptr::eq(s, wp)) {
                    continue;
                }
                let ts = wp.alloc.lock.last_used.get();
                if best.is_none_or(|(_, bts)| ts < bts) {
                    best = Some((idx, ts));
                }
            }
            if let Some((idx, _)) = best {
                if let Some(sync) = try_evict_wp(&a.write_points[idx], idle_only) {
                    return sync;
                }
            }
            for wp in &a.write_points[..nr] {
                if let Some(sync) = try_evict_wp(wp, idle_only) {
                    return sync;
                }
            }
        }
        false
    }

    /// One more write point in use - its last specifier, which nothing may
    /// name any more, into the hash - if there's room for one.
    fn try_increase_writepoints(&self, g: &mut HashGuard<'_>) -> bool {
        let a = &self.allocator;
        let nr = a.write_points_hash_lock.write_points_nr.get();
        if nr as usize == a.write_points.len() ||
           self.too_many_writepoints(32) ||
           self.zoned_max_writepoints().is_some_and(|cap| nr >= cap) {
            return false;
        }

        g.published().write_points_nr.set(nr + 1);
        a.wp_hash_add(g, WritePointIdx::new(nr as usize));
        true
    }

    /// One fewer write point in use, if there are too many - or if another's
    /// already dropped one since @old_nr: its buckets onto the partial list.
    /// Whether there are fewer: an allocation failed for space is worth
    /// retrying.
    pub(crate) fn try_decrease_writepoints(&self, t: &TransAttempt<'_, '_>, old_nr: u32) -> bool {
        let a = &self.allocator;
        let wp = {
            let mut g = a.write_points_hash_lock.lock();
            let nr = a.write_points_hash_lock.write_points_nr.get();
            if nr < old_nr {
                return true;
            }
            if nr == 1 || (!self.too_many_writepoints(8) && !self.zoned_max_writepoints().is_some_and(|cap| nr > cap)) {
                return false;
            }

            g.published().write_points_nr.set(nr - 1);
            let i = WritePointIdx::new(nr as usize - 1);
            a.wp_hash_del(&mut g, i);
            &a.write_points[i.get()]
        };

        let mut g = wp.alloc.lock.lock_trans_norelock(t);
        g.ptrs.drain(..).for_each(|i| self.open_bucket_free_unused(i.into_ob(self)));
        true
    }

    /// The write point @spec names, locked: the one named, or for a hashed
    /// specifier the write point last used for it - or the least recently
    /// used, given it, the write points in use grown first if they may be.
    /// Waiting for its lock may drop the btree locks: the caller relocks.
    // not inlined: alloc_sectors_req() allocates under its frame
    #[inline(never)]
    pub(crate) fn writepoint_find<'a>(&'a self, t: &TransAttempt<'_, '_>, spec: WritePointSpec<'a>)
        -> (&'a WritePoint, WritePointGuard<'a>)
    {
        let a = &self.allocator;
        let write_point = match spec {
            WritePointSpec::Named(wp) => return (wp, wp.alloc.lock.lock_trans_norelock(t)),
            WritePointSpec::Hashed(v) => v,
        };

        let mut found = a.wp_hash_find(write_point);
        let (wp, mut g) = loop {
            if let Some(wp) = found {
                let g = wp.alloc.lock.lock_trans_norelock(t);
                if wp.alloc.lock.write_point.get() == write_point {
                    break (wp, g);
                }
                drop(g);
                found = a.wp_hash_find(write_point);
                continue;
            }

            let nr = a.write_points_hash_lock.write_points_nr.get() as usize;
            let (oldest_idx, oldest) = a.write_points[..nr].iter().enumerate()
                .min_by_key(|(_, wp)| wp.alloc.lock.last_used.get())
                .expect("a write point in use");

            let mut og = oldest.alloc.lock.lock_trans_norelock(t);
            let mut hg = a.write_points_hash_lock.lock_trans_norelock(t);
            if oldest_idx >= a.write_points_hash_lock.write_points_nr.get() as usize ||
               self.try_increase_writepoints(&mut hg) {
                continue;
            }

            found = a.wp_hash_find(write_point);
            if found.is_some_and(|wp| !core::ptr::eq(wp, oldest)) {
                continue;
            }

            let i = WritePointIdx::new(oldest_idx);
            a.wp_hash_del(&mut hg, i);
            og.published().write_point.set(write_point);
            a.wp_hash_add(&mut hg, i);
            drop(hg);
            break (oldest, og);
        };

        g.published().last_used.set(local_clock());
        (wp, g)
    }
}

// ── Stopping ─────────────────────────────────────────────────────────────

impl Fs {
    /// @wp's buckets that go - see open_bucket_should_drop() - put.
    fn writepoint_stop(&self, wp: &WritePoint, ca: Option<&Dev>, ec: bool) {
        let mut g = wp.alloc.lock.lock();
        g.ptrs.extract_if(.., |i| self.open_bucket_should_drop(&i.get(self), ca, ec)).for_each(|i| i.put(self));
    }

    /// The open buckets that would keep writing to @ca - or with @ec, to
    /// stripes being made - or with neither, any: closed, the write points'
    /// and the partial list's, and the btree's reserve cache emptied; the
    /// stripes being made on @ca stopped.
    pub fn open_buckets_stop(&self, ca: Option<&Dev>, ec: bool) {
        for wp in self.write_points_all() {
            self.writepoint_stop(wp, ca, ec);
        }

        {
            let mut g = self.btree.reserve_cache.lock.lock();
            g.drain(..).flat_map(|a| a.ob).for_each(|i| i.put(self));
        }

        self.open_buckets_partial_stop(ca, ec);
        stripe_heads_stop(self, ca);
        crate::init::zoned::zoned_close_flush(self, ca);
    }
}

// ── Starting ─────────────────────────────────────────────────────────────

impl Fs {
    /// Every write point: the hashed ones, and copygc's, reconcile's and the
    /// btree's.
    fn write_points_all(&self) -> impl Iterator<Item = &WritePoint> {
        let a = &self.allocator;
        a.write_points.iter().chain([&self.copygc.write_point, &a.reconcile_write_point, &a.btree_write_point])
    }

    /// Each write point's index updates given the queue they run on, once
    /// it's made: copygc's copygc's queue, every other's btree_update_wq.
    pub(crate) fn write_points_index_updates_init(&self) {
        for wp in self.write_points_all() {
            let q: &Queue = if core::ptr::eq(wp, &self.copygc.write_point) {
                &self.copygc.wq
            } else {
                &self.btree_update_wq
            };
            unsafe { wp.index_updates.set_queue(q) };
        }
    }

    /// Every write point in use, each last used for its own address - which
    /// no write names, a hashed specifier having bit 0 set - and in the hash
    /// for it.
    pub(crate) fn write_points_init(&self) {
        let a = &self.allocator;
        a.write_points_hash_lock.lock().published().write_points_nr.set(a.write_points.len() as u32);

        for (i, wp) in a.write_points.iter().enumerate() {
            let mut g = wp.alloc.lock.lock();
            let mut hg = a.write_points_hash_lock.lock();
            g.published().last_used.set(local_clock());
            g.published().write_point.set(core::ptr::from_ref(wp) as usize);
            a.wp_hash_add(&mut hg, WritePointIdx::new(i));
        }
    }
}

// ── Debug ────────────────────────────────────────────────────────────────

impl Fs {
    #[cold]
    fn write_point_to_text(&self, out: &mut Printbuf, wp: &WritePoint) {
        let g = wp.alloc.lock.lock();

        prt!(out, "{}: {} last wrote: {}", wp.alloc.lock.write_point.get(),
             HumanReadable(g.sectors_allocated << 9),
             Nsecs(local_clock().wrapping_sub(wp.alloc.lock.last_used.get())));
        writeln!(out);

        let mut out = out.indent(2);
        g.ptrs.iter().map(|i| i.get(self)).for_each(|ob| ob.to_text(&mut out));
    }

    #[cold]
    pub fn write_points_to_text(&self, out: &mut Printbuf) {
        let a = &self.allocator;
        write!(out, "Foreground write points\n");
        a.write_points.iter().for_each(|wp| self.write_point_to_text(out, wp));

        write!(out, "Copygc write point\n");
        self.write_point_to_text(out, &self.copygc.write_point);

        write!(out, "Rebalance write point\n");
        self.write_point_to_text(out, &a.reconcile_write_point);

        write!(out, "Btree write point\n");
        self.write_point_to_text(out, &a.btree_write_point);
    }

    pub fn reset_alloc_cursors(&self) {
        let rcu = read_lock();
        for ca in self.devs_rcu(&rcu) {
            ca.alloc_cursor.iter().for_each(|cursor| cursor.set(0));
        }
    }
}

