// SPDX-License-Identifier: GPL-2.0

//! Discards and invalidates - discard.c's.
//!
//! A bucket emptied goes need_discard, keyed by the journal seq that emptied
//! it. It's free again only once its old contents can't be read back: that
//! journal entry flushed, and the journal's rewind point past it. The discard
//! worker walks need_discard, oldest first, up to what the journal allows,
//! and for each bucket issues a discard - committing it free when the discard
//! completes - or, on a device that doesn't take them, commits it free at
//! once: Worker::mark_free_key(), the one writer of a free bucket.
//!
//! A worker's discards are its own: each pass of the discard worker, and each
//! run of a device's fast discard work, has a Gather - Discards - its bios put
//! into as they complete, each its Discard: the bucket, and its device's
//! write io ref. The worker reaps them as it goes, marking their buckets
//! free, and waits out the rest at the end. The io ref is held until the
//! bucket's marked free, so device removal can't delete the alloc range under
//! an update still to commit.
//!
//! Shared between the workers: each device's count of discards in flight, at
//! most DEV_IN_FLIGHT_MAX - one more for the fast path - so they don't
//! saturate it, a worker refused sleeping on the count till one completes;
//! and c->discards' in_flight, the buckets with a discard issued and not yet
//! marked free, so no bucket has two: the second could land after the first
//! had it marked free, and the bucket was written again.
//!
//! Fast discards: a bucket whose emptying needed no journal flush - the alloc
//! trigger's call - skips the wait in need_discard, queued on its device's
//! discard_fast for the device's fast discard work.
//!
//! Free space short, the worker releases buckets for discard by advancing the
//! journal's rewind seq, flushing the journal, and flushing the write buffer,
//! where need_discard updates from the alloc trigger may be:
//! calculate_discard_sectors_to_release(). Short is the filesystem's, summed,
//! or a waiter's (discards_await()) - not a device's alone, which may be
//! short by how it's used, with nothing wanting room there.
//!
//! Invalidates: a device short of free buckets turns over cached ones, its
//! read lru oldest first, dropping its pointers from what each bucket's
//! backpointers point to.
//!
//! The work items are ReffedWorks: the worker holds a write ref, a device's
//! fast discard and invalidate works the device's write io ref and a write
//! ref - so going read-only, and a device going offline, wait for them.

use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::alloc::background::alloc_to_v4;
use crate::alloc::backpointers::{backpointer_get_key, BackpointerPos};
use crate::alloc::buckets::{bucket_to_u64, u64_to_bucket};
use crate::alloc::capacity::DiskReservation;
use crate::alloc::check_backpointers::check_one_bucket_backpointer_mismatch;
use crate::alloc::format::AllocV4;
use crate::alloc::lru::LruPos;
use crate::alloc::lru_format::LRU_TIME_MAX;
use crate::btree::bkey::prelude::*;
use crate::btree::bkey::{pos, BkeySC};
use crate::btree::bkey_buf::BkeyBuf;
use crate::btree::iter::{BtreeIter, BtreeIterFlags, BtreeTrans, CommitFlags, CommitOpts, LoopFlow,
    TransAttempt, TransBkey, UpdateTriggerFlags, Watermark};
use crate::btree::trans::TransGuard;
use crate::btree::write_buffer::{WbFlush, WbMaybeFlush};
use crate::c;
use crate::data_structures::enum_array::{ArrayEnum, EnumArray};
use crate::util::errno::Errno;
use crate::data::ptrs::Ptrs;
use crate::debug::trace::events;
use crate::errcode::{BchError, Errcode};
use crate::format::{Backpointer, Bpos, Btree, DataType, ErrorKeyReason, MemberState};
use crate::fs::{Dev, Fs, FsFlag};
use crate::init::{damage, error::id};
use crate::locking::{Locked, MemallocFlags, Mutex, SeqLock};
use crate::os::bio::{Bio, BioSet, BioSubmit, BlkStatus, Gathered, HoldsDev};
use crate::os::blkdev;
use crate::os::kernel::{unlikely, READ};
use crate::os::workqueue::ReffedWork;
use crate::sb::members::{DevIoRef, DevWriteRefKind};
use crate::util::alloc::Vec;
use crate::util::atomic::try_update;
use crate::util::futex::{futex_wait, futex_wake};
use crate::util::gather::{Gather, GatherRef, Scope};
use crate::util::place::Contained;
use crate::util::rcu::read_lock;
use crate::util::rcu_pending::RcuRealloc;
use crate::util::sleep::Sleep;
use crate::util::task::{waiter, WaitSync};
use crate::util::time_stats::TimeStat;
use crate::util::{HumanReadable, Printbuf, ToText};
use crate::{fsck_err, has_bio, message, new_lock, prt};
use cstruct_macros::{placed, Init, MaybeZeroable, TypeInfo};
use pin_init::{pin_data, pin_init, stack_pin_init};

/// The discard worker's: its work, its bios, the discards in flight - see
/// alloc/discard.rs.
#[placed(Fs.discards)]
#[pin_data]
#[derive(MaybeZeroable, TypeInfo, Init)]
pub struct FsDiscards {
    #[pin]
    pub(crate) work: ReffedWork<do_discards_work, crate::field!(super.writes)>,
    #[pin]
    #[init(BioSet::new(4))]
    pub(crate) bioset: BioSet<DiscardBio>,

    /// Buckets with a discard issued, by any worker, not yet marked free.
    #[pin]
    #[init(new_lock!(Vec::new()))]
    pub(crate) in_flight: Locked<Mutex, Vec<u64>>,

    /// Zoned physical zones (`(dev << 32) | zone`) queued for targeted
    /// discard re-check (e.g. after an open sub-bucket/zone closed or defrag
    /// finished an empty idle zone) without rescanning `Btree::need_discard`.
    #[pin]
    #[init(new_lock!(Vec::new()))]
    pub(crate) zoned_recheck: Locked<Mutex, Vec<u64>>,

    /// Lowest `journal_seq` in `Btree::need_discard` that `do_discards()` must
    /// scan from on its next pass (only stored by `do_discards()`).
    pub(crate) cursor_seq: AtomicU64,

    /// Lowest `journal_seq + 1` of newly flushed or newly eligible
    /// `need_discard` keys that arrived concurrently (`0` = none).
    pub(crate) min_pending_seq_plus1: AtomicU64,

    /// The worker's progress, for sysfs and the allocator's stuck report.
    #[pin]
    #[init(SeqLock::new(DiscardState::default()))]
    pub(crate) s: SeqLock<DiscardState>,

    /// Something's waiting on buckets waiting on discard: discards_await()'s,
    /// taken by the worker's next run.
    pub(crate) awaited: AtomicBool,
}


/// Discards in flight at once on a device.
const DEV_IN_FLIGHT_MAX: u8 = 4;

// ── State ────────────────────────────────────────────────────────────────

/// What became of the buckets a discard worker looked at: each bucket
/// counted once, by why it was passed over or what was done.
#[derive(Clone, Copy, ToText, ArrayEnum)]
#[allow(non_camel_case_types)]
enum DiscardCount {
    seen,
    not_rw,
    eexist,
    eagain,
    open,
    need_journal_commit,
    need_rewind_advance,
    bad_data_type,
    zoned_partial,
    discarded,
    committed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BucketOutcome {
    /// Discarded/freed, or definitively skipped (nouse, nochanges, unwritable,
    /// zoned partial zone, zoned waiting on unrewound sibling or close-recheck):
    /// does not need to hold back `cursor_seq`.
    Done,
    /// Skipped for a transient condition (not_rw, eexist, open, bad_data_type,
    /// need_journal_commit, need_rewind_advance): `do_discards()` must not
    /// advance `cursor_seq` past this key's `journal_seq`.
    RetryLater,
}

/// The buckets a discard worker looked at, in sectors, and what it last
/// released.
#[derive(Clone, Copy, Default)]
pub struct DiscardState {
    n: EnumArray<DiscardCount, u64>,
    r: DiscardRelease,
}

/// What the worker releases for discard when free space is short, in
/// sectors: calculate_discard_sectors_to_release()'s.
#[derive(Clone, Copy, Default)]
pub(crate) struct DiscardRelease {
    buffer:         u64,
    pending_total:  u64,
    free:           u64,
    reserve:        u64,
    buffer_clamped: u64,
    release:        i64,
    new_rewind_seq: u64,
    awaited:        bool,
    flush_journal:  bool,
    flush_wb:       bool,
}

/// A discard issued, until its bucket's marked free: its claim on the bucket
/// in c->discards.in_flight, released when it's dropped, and its device's
/// write io ref.
pub struct Discard {
    ca:            DevIoRef<DevWriteRefKind>,
    dev_bucket:    u64,
    is_zone_reset: bool,
    status:        Result<(), BlkStatus>,
}

/// A worker's discards: those in flight, and those done, to reap.
type Discards<'a> = Scope<'a, Vec<Discard>, waiter::Sync>;

enum NotAdded {
    /// One is in flight for the bucket already.
    Exists,
    /// The device has as many in flight as it may - or there was no memory.
    Full(BchError),
}

/// A run of discards - a pass of the discard worker, or a run of a device's
/// fast discard work: its Discards, room for those it reaps, and its counts.
struct Worker<'a> {
    g:        Discards<'a>,
    done:     Vec<Discard>,
    s:        &'a SeqLock<DiscardState>,
    fastpath: bool,
}

/// A discard bio: its Discard, and a ref on its worker's Discards to put it
/// with - Options, for the endio to take.
#[pin_data]
#[repr(C)]
#[derive(cstruct_macros::RcuHead)]
pub struct DiscardBio {
    discard: Option<Discard>,
    #[pin]
    #[rcu_head]
    bio:     Bio,
}
has_bio!(DiscardBio, bio);

// as reusable as its bio: nothing else of it is read under RCU
unsafe impl RcuRealloc for DiscardBio {
    type Claim<'a> = () where Self: 'a;

    fn try_claim(&self) -> Option<()> {
        Some(())
    }
}

impl HoldsDev for DiscardBio {
    type Dev = Discard;

    fn hold(self: Pin<&mut Self>, d: Discard) {
        *self.project().discard = Some(d);
    }

    fn bdev(&self) -> &blkdev::BlockDevice {
        self.discard.as_ref().expect("a discard bio's discard, before it's submitted").ca.bdev()
    }
}

// ── to_text ──────────────────────────────────────────────────────────────

/// Sectors, as bytes - the release calculation's figures are all sectors.
fn prt_sectors(out: &mut Printbuf, label: &str, sectors: i64) {
    prt!(out, "{label}:\t{}\n", HumanReadable(sectors << 9));
}

impl Fs {
    pub fn discards_to_text(&self, out: &mut Printbuf) {
        let d = &self.discards;
        let s = d.s.read();
        out.tabstop_push(32);
        s.n.to_text(out);

        prt!(out, "Discard release:\n");
        {
            let mut out = out.indent(2);
            prt_sectors(&mut out, "buffer", s.r.buffer as i64);
            prt_sectors(&mut out, "pending_total", s.r.pending_total as i64);
            prt_sectors(&mut out, "free", s.r.free as i64);
            prt_sectors(&mut out, "reserve", s.r.reserve as i64);
            prt_sectors(&mut out, "buffer_clamped", s.r.buffer_clamped as i64);
            prt_sectors(&mut out, "release", s.r.release);
            prt!(out, "awaited:\t{}\n", u8::from(s.r.awaited));
            prt!(out, "flush_journal:\t{}\n", u8::from(s.r.flush_journal));
            prt!(out, "flush_wb:\t{}\n", u8::from(s.r.flush_wb));
        }

        let j = &self.journal;
        prt!(out, "journal seq:\t{}\n", self.journal_cur_seq());
        prt!(out, "journal flushed seq:\t{} -> {}\n",
             j.flushing_seq.load(core::sync::atomic::Ordering::Relaxed), j.lock.flushed_seq_ondisk.get());
        prt!(out, "journal rewind seq:\t{} -> {}\n", j.lock.rewind_seq.get(), j.lock.rewind_seq_ondisk.get());
        prt!(out, "discard cursor seq:\t{}\n", d.cursor_seq.load(Ordering::Relaxed));

        prt!(out, "In flight:\n");
        let mut out = out.indent(2);
        // a mutex: taken before RCU, never under it
        let in_flight = d.in_flight.lock();
        let rcu = read_lock();
        for &b in in_flight.iter() {
            let b = u64_to_bucket(b);
            match self.dev_rcu(b.inode as u32, &rcu) {
                Some(ca) => prt!(out, "{}:{}\n", ca.name(), { b.offset }),
                None     => prt!(out, "?:{}\n", { b.offset }),
            }
        }
    }
}

impl Dev {
    pub fn fast_discards_to_text(&self, out: &mut Printbuf) {
        prt!(out, "{}\n", self.discard_fast.lock().len());
    }
}

// ── Discards in flight ───────────────────────────────────────────────────

fn dev_bucket_size(fs: &Fs, dev: u64) -> u64 {
    let rcu = read_lock();
    fs.dev_rcu(dev as u32, &rcu).map_or(0, |ca| ca.mi.get().bucket_size.into())
}

/// Whether @bucket is one the allocator mustn't use - a device that isn't
/// there, as one.
fn dev_bucket_nouse(fs: &Fs, bucket: Bpos) -> bool {
    let rcu = read_lock();
    fs.dev_rcu(bucket.inode as u32, &rcu).is_none_or(|ca| ca.bucket_nouse(bucket.offset))
}

/*
 * This is needed because discard is both a filesystem option and a device
 * option, and mount options are supposed to apply to that mount and not be
 * persisted, i.e. if it's set as a mount option we can't propagate it to the
 * device.
 */
/// Discards on, for @ca: the mount option, if it was given, or the device's
/// own.
pub(crate) fn discard_opt_enabled(fs: &Fs, ca: &Dev) -> bool {
    if fs.flags.get(FsFlag::discard_mount_opt_set) {
        fs.opts.discard.get()
    } else {
        ca.mi.get().discard
    }
}

impl FsDiscards {
    /// Rewind the discard scan cursor so the next pass of `do_discards()`
    /// starts at or below `seq`. Lock-free and race-free with concurrent passes.
    pub fn rewind_cursor(&self, seq: u64) {
        rewind_min_seq_plus1(&self.min_pending_seq_plus1, seq);
    }

    fn take_pending_cursor(&self) -> Option<u64> {
        take_min_seq_plus1(&self.min_pending_seq_plus1)
    }

    /// Clear cached per-zone `ZONE_FLAG_DISCARD_SKIP` hints across all zoned
    /// devices and rewind `do_discards()` to `POS_MIN`.
    pub fn reset_cursor(&self) {
        let fs = self.container();
        {
            let rcu = read_lock();
            for ca in fs.devs_rcu(&rcu) {
                if let Some(z) = ca.zoned().filter(|z| z.sub_buckets_per_zone > 1) {
                    z.zone_clear_all_discard_skip();
                }
            }
        }
        self.rewind_cursor(0);
    }

    /// Queue a specific zoned physical zone for targeted discard re-check at
    /// the start of the next `do_discards()` pass.
    pub fn enqueue_zoned_recheck(&self, dev: u32, zone: u64) {
        let key = (u64::from(dev) << 32) | (zone & 0xFFFF_FFFF);
        let mut q = self.zoned_recheck.lock();
        if q.contains(&key) {
            return;
        }
        if q.push(key).is_err() {
            drop(q);
            self.rewind_cursor(0);
        }
    }

    /// Whether a discard of @bucket could be issued, with none in flight for
    /// it and room on its device.
    fn check(&self, bucket: Bpos, fastpath: bool) -> Result<(), NotAdded> {
        if self.in_flight.lock().contains(&bucket_to_u64(bucket)) {
            return Err(NotAdded::Exists);
        }
        let fs = self.container();
        let rcu = read_lock();
        match fs.dev_rcu(bucket.inode as u32, &rcu) {
            Some(ca) if !ca.discard_slot_free(fastpath) =>
                Err(NotAdded::Full(fs.err(Errcode::max_discards_in_flight))),
            _ => Ok(()),
        }
    }
}

/// One more for the fast path, so the discard worker can't keep it from its
/// own.
fn dev_in_flight_max(fastpath: bool) -> u8 {
    DEV_IN_FLIGHT_MAX + u8::from(fastpath)
}

impl Dev {
    fn discard_slot_free(&self, fastpath: bool) -> bool {
        self.discards_in_flight.load(Ordering::Relaxed) < dev_in_flight_max(fastpath)
    }

    /// A discard in flight, if there's room.
    fn discard_slot_get(&self, fastpath: bool) -> bool {
        let max = dev_in_flight_max(fastpath);
        try_update(&self.discards_in_flight, Ordering::Relaxed, Ordering::Relaxed, |n| (n < max).then_some(n + 1))
            .is_ok()
    }

    /// One done: from its endio.
    fn discard_slot_put(&self) {
        let n = self.discards_in_flight.fetch_sub(1, Ordering::Release);
        assert!(n != 0, "discards in flight on {} gone below zero", self.name().to_str().unwrap_or("?"));
        futex_wake(core::ptr::from_ref(&self.discards_in_flight), usize::MAX);
    }

    /// Sleep until there's room for a discard - the transaction's locks
    /// dropped: what's waited for is IO.
    fn discard_slot_wait(&self, trans: &BtreeTrans<'_>, fastpath: bool) {
        loop {
            let n = self.discards_in_flight.load(Ordering::Acquire);
            if n < dev_in_flight_max(fastpath) {
                return;
            }
            trans.unlock_long();
            let Ok(()) = futex_wait(&self.discards_in_flight, n, Sleep::IDLE);
        }
    }
}

impl Discard {
    /// @bucket claimed for a discard by @ca, and a slot on it - unless one's
    /// in flight for it, or @ca has as many as it may.
    fn claim(ca: DevIoRef<DevWriteRefKind>, bucket: Bpos, fastpath: bool, is_zone_reset: bool) -> Result<Self, NotAdded> {
        let fs = ca.fs();
        let dev_bucket = bucket_to_u64(bucket);
        let mut claimed = fs.discards.in_flight.lock();

        if claimed.contains(&dev_bucket) {
            return Err(NotAdded::Exists);
        }
        if !ca.discard_slot_get(fastpath) {
            return Err(NotAdded::Full(fs.err(Errcode::max_discards_in_flight)));
        }
        if claimed.push(dev_bucket).is_err() {
            ca.discard_slot_put();
            return Err(NotAdded::Full(fs.err(Errcode::ENOMEM_discard_claim)));
        }
        drop(claimed);
        Ok(Discard { ca, dev_bucket, is_zone_reset, status: Ok(()) })
    }
}

impl Drop for Discard {
    fn drop(&mut self) {
        self.ca.fs().discards.in_flight.lock().retain(|&mut b| b != self.dev_bucket);
    }
}

impl Gathered<Vec<Discard>> for DiscardBio {
    fn done(self: Pin<&mut Self>, status: Result<(), BlkStatus>) -> Discard {
        let mut d = self.project().discard.take().expect("a discard bio, with its discard");
        d.status = status;
        // while its io ref is ours: once put, it may be reaped
        d.ca.discard_slot_put();
        d
    }
}

impl Discard {
    /// Issue it, to be put to its worker's Discards by @done.
    fn submit(self, fs: &Fs, done: GatherRef<'_, Vec<Discard>, waiter::Sync>) {
        let ca = &self.ca;
        let sector = ca.bucket_to_sector(u64_to_bucket(self.dev_bucket).offset);
        let opf = if self.is_zone_reset { c::req_op_REQ_OP_ZONE_RESET } else { c::req_op_REQ_OP_DISCARD };
        let size = if self.is_zone_reset { 0 } else { ca.mi.get().bucket_size << 9 };
        // as C's GFP_NOIO: what this waits on mustn't be our own IO
        let _noio = MemallocFlags::noio();
        let mut bio = fs.discards.bioset
            .alloc::<BchError, _>(0, opf, |b| pin_init!(DiscardBio {
                discard: None,
                bio      <- b.init::<BchError, _>(),
            }? BchError))
            .expect("a discard bio: the mempool waits rather than fail");

        bio.bio_mut().set_size(size);
        bio.submit_gathered(self, sector, done);
    }
}

// ── A run of discards ────────────────────────────────────────────────────

impl<'a> Worker<'a> {
    fn new(g: Discards<'a>, s: &'a SeqLock<DiscardState>, fastpath: bool) -> Self {
        Worker { g, done: Vec::new(), s, fastpath }
    }

    fn count(&self, c: DiscardCount, bucket_size: u64) {
        self.s.write(|s| s.n[c] += bucket_size);
    }

    /// Counted, by why: one in flight for it, or none to be had.
    fn refused(&self, n: NotAdded, bucket_size: u64) -> Result<BucketOutcome, BchError> {
        match n {
            NotAdded::Exists => {
                self.count(DiscardCount::eexist, bucket_size);
                Ok(BucketOutcome::RetryLater)
            }
            NotAdded::Full(e) => {
                self.count(DiscardCount::eagain, bucket_size);
                Err(e)
            }
        }
    }

    /// Discard @bucket - or, on a device that doesn't discard, mark it free -
    /// unless something says not yet, which is counted.
    fn one_bucket(&self, t: &TransAttempt<'_, '_>, bucket: Bpos, bucket_size: u64) -> Result<BucketOutcome, BchError> {
        let fs = t.fs();

        if unlikely(dev_bucket_nouse(fs, bucket)) {
            return Ok(BucketOutcome::Done);
        }

        // Fast-path skip for zoned logical sub-bucket zones already known to
        // contain live sub-buckets: avoids touching Btree::alloc entirely.
        if !self.fastpath {
            let rcu = read_lock();
            if let Some(ca) = fs.dev_rcu(bucket.inode as u32, &rcu)
                && ca.is_swr_bucket(bucket.offset)
                && let Some(z) = ca.zoned().filter(|z| z.sub_buckets_per_zone > 1)
                && z.zone_discard_skip(z.bucket_to_zone(bucket.offset))
            {
                self.count(DiscardCount::zoned_partial, bucket_size);
                return Ok(BucketOutcome::Done);
            }
        }

        if let Err(n) = fs.discards.check(bucket, self.fastpath) {
            return self.refused(n, bucket_size);
        }

        let mut iter = BtreeIter::new(t, Btree::alloc, bucket, BtreeIterFlags::CACHED);
        let k = iter.peek_slot(t)?.expect("a slot always has a key");
        let a = t.alloc_to_v4_mut(k)?;
        let (seq_empty, data_type) = (a.v().journal_seq_empty, a.v().data_type());
        let (flushed, rewind_ondisk) = (fs.journal.lock.flushed_seq_ondisk.get(), fs.journal.lock.rewind_seq_ondisk.get());

        // Why not yet, if not: the count it goes in
        let skip = if self.fastpath && seq_empty != 0 {
            // Queued to the fast path, but emptied again since by a transaction
            // whose journal entry needs a flush (tracked by Btree::need_discard).
            self.count(DiscardCount::need_journal_commit, bucket_size);
            return Ok(BucketOutcome::Done);
        } else if seq_empty > flushed {
            Some(DiscardCount::need_journal_commit)
        } else if seq_empty >= rewind_ondisk {
            Some(DiscardCount::need_rewind_advance)
        } else if data_type != DataType::need_discard {
            // an expected race: the write buffer
            Some(DiscardCount::bad_data_type)
        } else if fs.bucket_is_open_safe(bucket.inode as u32, bucket.offset) {
            // checked having looked at the alloc key, and locked it
            Some(DiscardCount::open)
        } else {
            None
        };
        if let Some(c) = skip {
            self.count(c, bucket_size);
            if self.fastpath && matches!(c, DiscardCount::open) {
                let rcu = read_lock();
                if let Some(ca) = fs.dev_rcu(bucket.inode as u32, &rcu)
                    && ca.is_swr_bucket(bucket.offset)
                    && let Some(z) = ca.zoned().filter(|z| z.sub_buckets_per_zone > 1)
                {
                    let zone = z.bucket_to_zone(bucket.offset);
                    z.zone_set_discard_wait_close(zone);
                    if !fs.bucket_is_open_safe(bucket.inode as u32, bucket.offset) {
                        z.zone_clear_discard_wait_close(zone);
                        fs.discards.enqueue_zoned_recheck(bucket.inode as u32, zone);
                        fs.do_discards_async();
                    }
                    return Ok(BucketOutcome::Done);
                }
            }
            return Ok(BucketOutcome::RetryLater);
        }

        let Some(ca) = fs.dev_get_ioref::<DevWriteRefKind>(bucket.inode as u32) else {
            self.count(DiscardCount::not_rw, bucket_size);
            return Ok(BucketOutcome::RetryLater);
        };

        let is_swr = ca.is_swr_bucket(bucket.offset);
        let mut claim_bucket = bucket;
        let mut reset_zone_idx: Option<u64> = None;
        if is_swr {
            if fs.opts.nochanges.get() || ca.zoned_bucket_unwritable(bucket.offset) {
                return Ok(BucketOutcome::Done);
            }
            let (dirty, cached, stripe) = (a.v().dirty_sectors, a.v().cached_sectors, a.v().stripe_sectors);
            if dirty != 0 || cached != 0 || stripe != 0 {
                let b_off = bucket.offset;
                let zone_idx = ca.zoned().map_or(b_off, |z| z.bucket_to_zone(b_off));
                fs.event_inc(events::zoned_wp_mismatch);
                let mut msg = fs.log().msg();
                prt!(msg, "zoned: refusing REQ_OP_ZONE_RESET on dev {} zone {} (bucket {}) with live sectors \
                     (dirty={} cached={} stripe={})\n{}",
                     &*ca, zone_idx, b_off, dirty, cached, stripe,
                     a.as_sc().to_text(fs));
                fs.emergency_read_only(&mut msg);
                return fs.throw(Errcode::emergency_ro);
            }

            // Logical sub-bucket mode (`sub_buckets_per_zone > 1`): a physical
            // zone can ONLY be reset when EVERY sub-bucket in the zone is empty
            // (free, or need_discard past journal flush/rewind, 0 live sectors,
            // 0 open buckets).
            if let Some(z) = ca.zoned().filter(|z| z.sub_buckets_per_zone > 1) {
                let zone = z.bucket_to_zone(bucket.offset);
                let first_b = z.zone_first_bucket(zone);
                let end_b = (first_b + u64::from(z.sub_buckets_per_zone)).min(ca.mi.get().nbuckets);
                let dev_u32 = bucket.inode as u32;

                // Dekker store-then-scan: tentatively set ZONE_FLAG_DISCARD_SKIP
                // before reading sibling alloc keys so any concurrent commit
                // emptying the last live sub-bucket clears SKIP after our store.
                if !self.fastpath {
                    z.zone_set_discard_skip(zone);
                }

                let scan = (|| -> Result<(bool, bool, bool, bool), BchError> {
                    let mut has_live = false;
                    let mut has_unflushed = false;
                    let mut has_unrewound = false;
                    let mut has_open = false;

                    for sb in first_b..end_b {
                        if fs.bucket_is_open(dev_u32, sb) {
                            has_open = true;
                        }
                        if sb == bucket.offset {
                            continue;
                        }
                        let mut siter = BtreeIter::new(t, Btree::alloc, pos(bucket.inode, sb),
                                                       BtreeIterFlags::SLOTS | BtreeIterFlags::CACHED);
                        let Some(sk) = siter.peek_slot(t)? else { continue };
                        let sa = alloc_to_v4(sk);
                        if sa.dirty_sectors != 0 || sa.cached_sectors != 0 || sa.stripe_sectors != 0 {
                            has_live = true;
                            break;
                        }
                        match sa.data_type() {
                            DataType::free => {}
                            DataType::need_discard => {
                                if sa.journal_seq_empty > flushed {
                                    has_unflushed = true;
                                } else if sa.journal_seq_empty >= rewind_ondisk {
                                    has_unrewound = true;
                                }
                            }
                            _ => {
                                has_live = true;
                                break;
                            }
                        }
                    }
                    Ok((has_live, has_unflushed, has_unrewound, has_open))
                })();

                let (has_live, has_unflushed, has_unrewound, has_open) = match scan {
                    Ok(v) => v,
                    Err(e) => {
                        // Transaction restart or error: clear tentative SKIP so
                        // the retry does not skip this zone prematurely.
                        if !self.fastpath {
                            z.zone_clear_discard_skip(zone);
                        }
                        return Err(e);
                    }
                };

                if has_live {
                    self.count(DiscardCount::zoned_partial, bucket_size);
                    return Ok(BucketOutcome::Done);
                }

                // No live sub-buckets remain; clear SKIP so subsequent checks proceed.
                z.zone_clear_discard_skip(zone);

                if has_unflushed {
                    self.count(DiscardCount::need_journal_commit, bucket_size);
                    // Unflushed sibling has journal_seq_empty > flushed >= rewind_ondisk
                    // and will trigger this zone once flushed and rewound.
                    return Ok(BucketOutcome::Done);
                }
                if has_unrewound {
                    self.count(DiscardCount::need_rewind_advance, bucket_size);
                    // Unrewound sibling sits at >= rewind_ondisk in Btree::need_discard
                    // and will trigger this zone once rewind_seq_ondisk advances past it.
                    return Ok(BucketOutcome::Done);
                }

                if has_open || !ca.zoned_sub_try_start_reset(zone) {
                    // Dekker store-then-recheck so an open bucket or reset
                    // completing concurrently cannot miss waking us.
                    z.zone_set_discard_wait_close(zone);
                    let still_open = (first_b..end_b).any(|sb| fs.bucket_is_open(dev_u32, sb));
                    if still_open || !ca.zoned_sub_try_start_reset(zone) {
                        self.count(DiscardCount::open, bucket_size);
                        return Ok(BucketOutcome::Done);
                    }
                    z.zone_clear_discard_wait_close(zone);
                }
                claim_bucket = pos(bucket.inode, first_b);
                reset_zone_idx = Some(zone);
            }
        } else if !discard_opt_enabled(fs, &ca) ||
                  blkdev::max_discard_sectors(ca.bdev()) == 0 ||
                  fs.opts.nochanges.get() {
            return self.mark_free_key(t, &iter, a).map(|()| BucketOutcome::Done);
        }

        let issued = match self.g.try_get() {
            Ok(r) => Discard::claim(ca.clone(), claim_bucket, self.fastpath, is_swr).map(|d| (r, d)),
            Err(_) => Err(NotAdded::Full(fs.err(Errcode::ENOMEM_discard_scope))),
        };
        match issued {
            Ok((r, d)) => {
                t.unlock();
                d.submit(fs, r);
                self.count(DiscardCount::discarded, bucket_size);
                Ok(BucketOutcome::Done)
            }
            Err(n) => {
                if let Some(zone) = reset_zone_idx {
                    ca.zoned_sub_reset_done(zone, false);
                }
                self.refused(n, bucket_size)
            }
        }
    }

    /// Targeted discard check for a single zoned physical zone queued via
    /// `FsDiscards::zoned_recheck`, avoiding a full `Btree::need_discard` scan.
    fn recheck_zoned_zone(&self, t: &TransAttempt<'_, '_>, dev: u32, zone: u64) -> Result<(), BchError> {
        let fs = t.fs();
        let Some(ca) = fs.dev_get_ioref::<DevWriteRefKind>(dev) else {
            return Ok(());
        };
        let Some(z) = ca.zoned().filter(|z| z.sub_buckets_per_zone > 1) else {
            return Ok(());
        };
        if zone < u64::from(z.nr_conv_zones) || zone >= u64::from(z.nr_zones) {
            return Ok(());
        }
        z.zone_clear_discard_skip(zone);
        let first_b = z.zone_first_bucket(zone);
        let end_b = (first_b + u64::from(z.sub_buckets_per_zone)).min(ca.mi.get().nbuckets);
        let bucket_size = u64::from(ca.mi.get().bucket_size);

        for sb in first_b..end_b {
            let bpos = pos(u64::from(dev), sb);
            let mut iter = BtreeIter::new(t, Btree::alloc, bpos,
                                          BtreeIterFlags::SLOTS | BtreeIterFlags::CACHED);
            let Some(k) = iter.peek_slot(t)? else { continue };
            let a = alloc_to_v4(k);
            if a.data_type() == DataType::need_discard {
                let _ = self.one_bucket(t, bpos, bucket_size)?;
                return Ok(());
            }
            if a.dirty_sectors != 0 || a.cached_sectors != 0 || a.stripe_sectors != 0 ||
               a.data_type() != DataType::free {
                return Ok(());
            }
        }
        Ok(())
    }

    /// @a, its bucket discarded or on a device that doesn't discard, committed
    /// free - the one path a bucket takes to free from need_discard.
    fn mark_free_key<'b, 't>(&self, t: &TransAttempt<'b, 't>, iter: &BtreeIter<'b>, mut a: TransBkey<'b, 't, AllocV4>)
        -> Result<(), BchError>
    {
        let fs = t.fs();

        if a.v().data_type() != DataType::need_discard {
            let mut msg = fs.log().msg();
            prt!(msg, "Discarded bucket that is no longer BCH_DATA_need_discard!\n{}", a.as_sc().to_text(fs));
            fs.emergency_read_only(&mut msg);
            return fs.throw(Errcode::emergency_ro);
        }

        let orig = BkeyBuf::from_key(a.as_sc().into());

        let v = a.v_mut();
        // kept in step for downgrades: alloc_data_type() no longer reads it
        v.set_need_discard(false);
        v.journal_seq_nonempty = 0;
        v.journal_seq_empty = 0;
        v.set_data_type(DataType::free);

        t.update(iter, a, UpdateTriggerFlags::IS_DISCARD)?;
        t.commit(None, CommitOpts::new().watermark(Watermark::reclaim)
                 .flags(CommitFlags::NO_CHECK_RW | CommitFlags::NO_ENOSPC))?;

        let orig = BkeySC::from(&orig);
        if self.fastpath {
            fs.event_inc_trace(events::bucket_discard_fast, |out| prt!(out, "{}", orig.to_text(fs)));
        } else {
            fs.event_inc_trace(events::bucket_discard, |out| prt!(out, "{}", orig.to_text(fs)));
        }
        let bucket_size = dev_bucket_size(fs, iter.pos().inode);
        self.count(DiscardCount::committed, bucket_size);
        Ok(())
    }

    /// Mark free the buckets of @done's discards - each one's claim and io ref
    /// dropped once its bucket's marked.
    fn mark_free(&self, trans: &BtreeTrans<'_>, done: impl IntoIterator<Item = Discard>) -> Result<(), BchError> {
        let fs = trans.fs();
        let mut ret = Ok(());
        for d in done {
            let bucket = u64_to_bucket(d.dev_bucket);
            let zone_idx = d.ca.zoned().map_or(bucket.offset, |z| z.bucket_to_zone(bucket.offset));
            let sub_per_zone = d.ca.zoned_sub_per_zone();
            if d.is_zone_reset {
                if let Err(st) = d.status {
                    d.ca.zoned_quarantine_zone(zone_idx);
                    d.ca.zoned_sub_reset_done(zone_idx, false);
                    fs.event_inc(events::zoned_io_error);
                    let mut msg = fs.log().msg();
                    prt!(msg, "zoned: REQ_OP_ZONE_RESET failed on dev {} zone {} (status {:?}); \
                         quarantining zone and keeping need_discard\n",
                         &*d.ca, zone_idx, st);
                    fs.emergency_read_only(&mut msg);
                    continue;
                }
                fs.event_inc_trace(events::zoned_zone_reset, |out| {
                    prt!(out, "dev {} zone {}", &*d.ca, zone_idx);
                });
            }
            if d.is_zone_reset && sub_per_zone > 1 {
                let first_b = bucket.offset;
                let end_b = (first_b + u64::from(sub_per_zone)).min(d.ca.mi.get().nbuckets);
                for sb in first_b..end_b {
                    let sb_pos = pos(bucket.inode, sb);
                    ret = trans.lockrestart_do(|t| {
                        let mut iter = BtreeIter::new(t, Btree::alloc, sb_pos,
                                                      BtreeIterFlags::CACHED | BtreeIterFlags::INTENT);
                        let k = iter.peek_slot(t)?.expect("a slot always has a key");
                        if alloc_to_v4(k).data_type() != DataType::need_discard {
                            return Ok(());
                        }
                        let a = t.alloc_to_v4_mut(k)?;
                        self.mark_free_key(t, &iter, a)
                    }).and(ret);
                }
                d.ca.zoned_sub_reset_done(zone_idx, true);
            } else {
                ret = trans.lockrestart_do(|t| {
                    let mut iter = BtreeIter::new(t, Btree::alloc, bucket,
                                                  BtreeIterFlags::CACHED | BtreeIterFlags::INTENT);
                    let k = iter.peek_slot(t)?.expect("a slot always has a key");
                    let a = t.alloc_to_v4_mut(k)?;
                    self.mark_free_key(t, &iter, a)
                }).and(ret);
            }
        }
        ret
    }

    /// Mark free the buckets of the discards done so far. Without the memory
    /// to take them, they're left for finish().
    fn reap(&mut self, trans: &BtreeTrans<'_>) -> Result<(), BchError> {
        let mut done = core::mem::take(&mut self.done);
        let ret = match self.g.take(&mut done) {
            Ok(())  => self.mark_free(trans, done.drain(..)),
            Err(_)  => Ok(()),
        };
        self.done = done;
        ret
    }

    /// Wait out the discards in flight, and mark free the rest's buckets.
    fn finish(self, trans: &TransGuard<'_>) -> Result<(), BchError> {
        trans.unlock_long();
        self.mark_free(trans, self.g.wait_sync(Sleep::IDLE))
    }
}

// ── The discard worker ───────────────────────────────────────────────────

/// Free space short: release buckets for discard - advancing the journal's
/// rewind seq past them, from @start, where the discard walk stopped - by
/// each device's own shortfall, so one device's pile-up isn't masked by the
/// rest's room. And whether to flush the journal, or the write buffer, where
/// need_discard updates may still be: if the filesystem's short, or
/// @awaited. The figures, and how the walk went.
fn calculate_discard_sectors_to_release(trans: &TransGuard<'_>, s: &DiscardState, start: Bpos,
                                        awaited: bool)
    -> (DiscardRelease, Result<(), BchError>)
{
    let fs = trans.fs();
    let mut r = DiscardRelease { awaited, ..Default::default() };
    // sectors each device has left to release: a bucket counts against its
    // own device's, or a device with plenty pending would release them all
    let mut left: Vec<(u64, i64)> = Vec::new();

    {
        let rcu = read_lock();
        for ca in fs.rw_devs_rcu(&rcu) {
            let u = ca.usage_read_fast();
            let sectors = u64::from(ca.mi.get().bucket_size);
            let buckets = |t: DataType| u.buckets[t];

            let pending  = sectors * ca.discardable(&u);
            let free     = sectors * buckets(DataType::free);
            let reserve  = sectors * ca.buckets_reserved(Watermark::stripe);
            let target   = sectors * ca.discard_free_target();
            let capacity = sectors * ca.mi.get().nbuckets;
            let buffer   = capacity * u64::from(fs.opts.journal_rewind_discard_buffer_percent.get()) / 100;
            let buffer_clamped = (buffer as i64).min((free as i64 - target as i64).max(0));
            let release  = pending as i64 - buffer_clamped;

            r.pending_total  += pending;
            r.free           += free;
            r.reserve        += reserve;
            r.buffer         += buffer;
            r.buffer_clamped += buffer_clamped as u64;
            if release > 0 {
                r.release += release;
                if let Err(e) = left.push((ca.dev_idx.into(), release)) {
                    return (r, Err(e.into()));
                }
            }
        }
    }

    // u64s, wrapping as C's: a bucket retried after its device was at its
    // limit is seen once, but may be counted skipped twice
    let seen = s.n[DiscardCount::seen].wrapping_sub(s.n[DiscardCount::bad_data_type])
        .wrapping_sub(s.n[DiscardCount::not_rw]);
    let short = r.free < r.reserve * 2 || awaited;
    r.flush_wb = seen.wrapping_mul(2) <= r.pending_total && short;

    if r.release <= 0 {
        return (r, Ok(()));
    }

    let mut iter = BtreeIter::new(trans, Btree::need_discard, start, BtreeIterFlags::empty());
    let walked = iter.for_each(trans, |_, _, k| {
        let journal_seq = k.k.p.inode;
        let bucket = u64_to_bucket(k.k.p.offset);

        let Some((_, l)) = left.iter_mut().find(|(dev, l)| *dev == bucket.inode && *l > 0) else {
            return Ok(LoopFlow::Continue);
        };
        if fs.bucket_is_open_safe(bucket.inode as u32, bucket.offset) {
            return Ok(LoopFlow::Continue);
        }

        r.new_rewind_seq = r.new_rewind_seq.max(journal_seq + 1);

        *l -= dev_bucket_size(fs, bucket.inode) as i64;
        Ok(if left.iter().all(|&(_, l)| l <= 0) { LoopFlow::Break(()) } else { LoopFlow::Continue })
    });

    // do_discards() takes a bucket only below the rewind limit on disk
    r.flush_journal = short && r.new_rewind_seq > fs.journal.lock.rewind_seq_ondisk.get();
    (r, walked)
}

fn do_discards(fs: &Fs) {
    let d = &fs.discards;
    let trans = crate::btree_trans!(fs);
    let s = &d.s;
    let mut flushed_wb = 0;
    // for the run: a waiter that's still short after it asks again
    let awaited = d.awaited.swap(false, Ordering::Relaxed);

    let ret = loop {
        s.write(|s| *s = DiscardState::default());
        let mut last = None;

        stack_pin_init!(let g = Gather::new());
        let mut w = Worker::new(Scope::new(&g), s, false);

        // First process any zoned physical zones explicitly queued for
        // targeted re-check (e.g. after an open bucket/zone closed).
        let mut recheck_zones = Vec::new();
        {
            let mut q = d.zoned_recheck.lock();
            core::mem::swap(&mut *q, &mut recheck_zones);
        }
        let mut ret = Ok(());
        for (idx, &dev_zone) in recheck_zones.iter().enumerate() {
            let dev = (dev_zone >> 32) as u32;
            let zone = dev_zone & 0xFFFF_FFFF;
            ret = loop {
                match trans.lockrestart_do(|t| w.recheck_zoned_zone(t, dev, zone)) {
                    Err(e) if e.matches(Errcode::max_discards_in_flight) => {
                        let Some(ca) = fs.dev_get_ioref::<DevWriteRefKind>(dev) else {
                            break Ok(());
                        };
                        ca.discard_slot_wait(&trans, false);
                    }
                    r => break r,
                }
            };
            ret = w.reap(&trans).and(ret);
            if ret.is_err() {
                for &rem in &recheck_zones[idx..] {
                    d.enqueue_zoned_recheck((rem >> 32) as u32, rem & 0xFFFF_FFFF);
                }
                break;
            }
        }

        // Snapshot resume cursor and rewind limit before opening the iterator:
        // any key flushed into Btree::need_discard after this swap updates
        // `min_pending_seq_plus1` for the next pass.
        let pending_seq = d.take_pending_cursor();
        let start_seq = match pending_seq {
            Some(p) => d.cursor_seq.load(Ordering::Acquire).min(p),
            None    => d.cursor_seq.load(Ordering::Acquire),
        };
        let rewind_limit = fs.journal.lock.rewind_seq_ondisk.get();
        let mut first_retryable_seq: Option<u64> = None;

        // need_discard, by the journal seq each bucket was emptied at, from
        // start_seq up to the rewind limit on disk - flushed, and can no
        // longer be rewound past.
        if ret.is_ok() {
            let mut iter = BtreeIter::new(&trans, Btree::need_discard,
                                          pos(start_seq, 0), BtreeIterFlags::empty());
            ret = iter.for_each(&trans, |t, _, k| {
                let journal_seq = k.k.p.inode;
                let p = k.k.p;
                let bucket = u64_to_bucket(p.offset);
                let bucket_size = dev_bucket_size(fs, bucket.inode);

                if journal_seq >= rewind_limit {
                    return Ok(LoopFlow::Break(()));
                }

                if last != Some(p) {
                    s.write(|s| s.n[DiscardCount::seen] += bucket_size);
                }
                last = Some(p);

                // Refused for its device's limit: the bucket again, once there's
                // room - unless the device is going, when it's left
                let full = match w.one_bucket(t, bucket, bucket_size) {
                    Ok(BucketOutcome::Done) => false,
                    Ok(BucketOutcome::RetryLater) => {
                        first_retryable_seq = Some(first_retryable_seq.map_or(journal_seq, |x| x.min(journal_seq)));
                        false
                    }
                    Err(e) if e.matches(Errcode::max_discards_in_flight) => true,
                    // restarts too: this bucket again
                    Err(e) => return Err(e),
                };
                let ca = full.then(|| fs.dev_get_ioref::<DevWriteRefKind>(bucket.inode as u32)).flatten();

                // Reaped as we go: each holds its claim, and its io ref, till its
                // bucket's marked free
                t.ignore_restarts(|trans| {
                    if let Some(ca) = &ca {
                        ca.discard_slot_wait(trans, false);
                    }
                    w.reap(trans)
                })?;
                Ok(if ca.is_some() { LoopFlow::ContinueFrom(p) } else { LoopFlow::Continue })
            });
        }

        ret = w.finish(&trans).and(ret);

        if ret.is_ok() {
            let next_cursor = first_retryable_seq.unwrap_or(rewind_limit);
            d.cursor_seq.store(next_cursor, Ordering::Release);
        }

        // Start release walk directly at rewind_limit so we never re-scan old
        // pinned zoned sub-buckets (< rewind_limit) when `last` is None.
        let start = pos(rewind_limit, 0);
        let (r, walked) = calculate_discard_sectors_to_release(&trans, &s.read(), start, awaited);
        s.write(|s| s.r = r);
        if let Err(e) = ret.and(walked) {
            break Err(e);
        }

        let mut again = false;
        if r.flush_journal {
            trans.unlock_long();
            let ret = fs.time(TimeStat::blocked_discard_journal_flush)
                .time(|| fs.journal.rewind_to(r.new_rewind_seq));
            if let Err(e) = ret {
                break Err(e);
            }
            again = true;
        } else if r.new_rewind_seq != 0 {
            fs.journal_advance_rewind_seq(r.new_rewind_seq);
        }

        // need_discard may be empty while buckets are short: the alloc
        // trigger's updates to it go through the write buffer
        if r.flush_wb && flushed_wb < 2 {
            match trans.write_buffer_flush_sync() {
                Err(e) if !e.is_restart() => break Err(e),
                _ => {}
            }
            again = true;
            flushed_wb += 1;
        }

        fs.event_inc_trace(events::bucket_discard_worker, |out| {
            prt!(out, "ret 0\n");
            fs.discards_to_text(out);
        });

        if !again {
            break Ok(());
        }
    };

    if let Err(e) = &ret {
        fs.event_inc_trace(events::bucket_discard_worker, |out| {
            prt!(out, "ret {}\n", e);
            fs.discards_to_text(out);
        });
        if !e.matches(Errno::EROFS) {
            let _ = fs.log().err_fn(ret);
        }
    }
}

pub(crate) fn do_discards_work(d: &FsDiscards) {
    do_discards(d.container())
}

impl Fs {
    /// Kick the discard worker - unless the filesystem is going read-only;
    /// it takes its own write ref.
    pub fn do_discards_async(&self) {
        self.discards.work.queue(self.write_ref_wq());
    }

    /// A waiter on buckets waiting on discard: the worker kicked, its next run
    /// releasing them as if the filesystem were short.
    pub fn discards_await(&self) {
        self.discards.awaited.store(true, Ordering::Relaxed);
        self.do_discards_async();
    }

    /// Going read-only, with free space short on a device with buckets waiting
    /// for discard: discard them now, before the allocator stops.
    pub fn do_discards_going_ro(&self) {
        let must = self.rw_devs_rcu(&read_lock()).any(|ca| ca.discards_wanted(&ca.usage_read_fast()));
        if must {
            do_discards(self);
        }
    }
}

// ── Fast discards ────────────────────────────────────────────────────────

/// A device's fast discard work: its queued buckets, each discarded and
/// marked free once its discard completes.
pub(crate) fn do_discards_fast(ca: &Dev) {
    let fs = ca.fs();
    let s = SeqLock::new(DiscardState::default());
    let trans = crate::btree_trans!(fs);
    stack_pin_init!(let g = Gather::new());
    let mut w = Worker::new(Scope::new(&g), &s, true);

    let mut ret = Ok(());
    loop {
        // The lock dropped with the bucket popped - not held through the
        // loop, as a while let's would be: the alloc trigger takes it to
        // queue a bucket, in a commit holding btree locks this would wait on
        let Some(bucket) = ca.discard_fast.lock().pop() else { break };
        let bucket_pos = pos(ca.dev_idx.into(), bucket);
        ret = loop {
            match trans.lockrestart_do(|t| w.one_bucket(t, bucket_pos, ca.mi.get().bucket_size.into())) {
                Err(e) if e.matches(Errcode::max_discards_in_flight) => ca.discard_slot_wait(&trans, true),
                Ok(BucketOutcome::RetryLater) => {
                    if ca.zoned_sub_per_zone() <= 1 {
                        fs.discards.rewind_cursor(0);
                    }
                    break Ok(());
                }
                Ok(BucketOutcome::Done) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        ret = w.reap(&trans).and(ret);
        if ret.is_err() {
            break;
        }
    }
    ret = w.finish(&trans).and(ret);

    fs.event_inc_trace(events::bucket_discard_fast_worker, |out| {
        prt!(out, "dev {}: ret {}\n", ca,
             crate::errcode::display_or(ret.as_ref().err().copied(), "0"));
        out.tabstop_push(32);
        s.read().n.to_text(out);
    });
}

/// Queue @bucket of @ca for fast discard, and kick its work: the alloc
/// trigger's, for a bucket emptied by a transaction that needed no flush -
/// or the open bucket's close, if it was emptied while open.
pub(crate) fn fast_discard_bucket_add(ca: &Dev, bucket: u64) {
    if ca.discard_fast.lock().push(bucket).is_err() {
        ca.fs().discards.rewind_cursor(0);
        ca.fs().do_discards_async();
        return;
    }
    if dev_is_rw(ca) {
        ca.discard_fast_work.queue(ca.fs().write_ref_wq());
    }
}

/// As dev_get_ioref() has it for a write ref: work queued holding one is
/// for a device that's rw.
fn dev_is_rw(ca: &Dev) -> bool {
    ca.mi.get().state == MemberState::rw
}

// ── Invalidates ──────────────────────────────────────────────────────────

/// Drop @ca's pointers from what backpointer @bp points to - its data's lost,
/// recorded, if that leaves it unreadable.
fn invalidate_one_bp(t: &TransAttempt<'_, '_>, ca: &Dev, bp: BkeySC<'_, Backpointer>,
                     last_flushed: WbFlush<'_>) -> Result<(), BchError>
{
    let fs = t.fs();
    let mut iter = BtreeIter::uninit(t.trans());
    let Some((iter, k)) = backpointer_get_key(t, bp, &mut iter, BtreeIterFlags::INTENT, last_flushed)? else {
        return Ok(());
    };
    let Some(k) = k.arm::<Ptrs>() else { return Ok(()) };

    let mut n = t.bkey_make_mut_noupdate(k)?;
    n.drop_device_noerror(fs, ca.dev_idx.into());
    let mut n: TransBkey<'_, '_> = n.into();

    if !n.as_sc().can_read(fs) {
        n.set_error(fs, ErrorKeyReason::device_removed);
        damage::record_data_loss(t, bp.v().btree_id.get(), n.k().p, id::data_lost_device_removed)?;
    }
    t.update(iter, n, UpdateTriggerFlags::INTERNAL_SNAPSHOT_NODE)
}

/// Invalidate @bucket of generation @generation: drop @ca's pointers from what each
/// of its backpointers of that generation point to.
///
/// At the btree_copygc watermark: invalidating frees space and writes no
/// data - it only shrinks keys - so it mustn't wait behind a reserve for a
/// btree node. It's what copygc's btree node allocations get
/// (btree_update_set_watermark_hipri()), and no bucket reserve is below it.
pub(crate) fn invalidate_one_bucket_by_bps(trans: &BtreeTrans<'_>, ca: &Dev, bucket: Bpos, generation: u8,
                                           last_flushed: &mut WbMaybeFlush) -> Result<(), BchError>
{
    let res = DiskReservation::new(trans.fs());
    let bp_range = BackpointerPos::bucket_range(ca, bucket);

    BtreeIter::new(trans, Btree::backpointers, *bp_range.start(), BtreeIterFlags::empty())
        .for_each_max_commit(trans, *bp_range.end(), BtreeIterFlags::empty(), Some(&res),
                             CommitOpts::new().watermark(Watermark::btree_copygc).flags(CommitFlags::NO_ENOSPC),
                             |t, _, k| {
            let Some(bp) = k.arm::<Backpointer>() else { return Ok(()) };
            if bp.v().bucket_gen != generation {
                return Ok(());
            }
            invalidate_one_bp(t, ca, bp, last_flushed.borrow())
        })
}

/// Invalidate the bucket lru entry @lru_k is for, if it's still cached and
/// still due - and count it off @nr.
fn invalidate_one_bucket(t: &TransAttempt<'_, '_>, ca: &Dev, lru_k: BkeySC<'_>,
                         last_flushed: &mut WbMaybeFlush, nr: &mut i64) -> Result<(), BchError>
{
    let fs = t.fs();
    let lru_pos = lru_k.k.p;
    let bucket = u64_to_bucket(lru_pos.offset);

    if fs.dev_bucket_tryget_noerror(bucket).is_none() {
        if fsck_err!(t, lru_entry_to_invalid_bucket,
                     "lru key points to nonexistent device:bucket {}:{}", { bucket.inode }, { bucket.offset })? {
            return t.bit_mod_buffered(Btree::lru, lru_pos, false);
        }
        return Ok(());
    }

    if fs.bucket_is_open_safe(bucket.inode as u32, bucket.offset) {
        return Ok(());
    }

    let mut alloc_iter = BtreeIter::new(t, Btree::alloc, bucket, BtreeIterFlags::CACHED);
    let alloc_k = alloc_iter.peek_slot(t)?.expect("a slot always has a key");
    let a = alloc_to_v4(alloc_k);

    // A harmless race: the write buffer
    if LruPos::from_bpos(lru_pos).time != a.lru_idx_read() {
        return Ok(());
    }

    // lru_idx_read() is nonzero only for a cached bucket, and an lru entry's
    // validate refuses one at time 0
    assert_eq!(a.data_type(), DataType::cached, "a read lru entry for a bucket not cached");
    assert_eq!({ a.dirty_sectors }, 0, "a read lru entry for a bucket with dirty data");

    if a.cached_sectors == 0 {
        let _ = fs.log().err_msg(t.ignore_restarts(|trans| {
            check_one_bucket_backpointer_mismatch(trans, ca, bucket.offset, true, last_flushed.borrow())
        }), message!("checking backpointers of bucket {}:{}", { bucket.inode }, { bucket.offset }));
        return Ok(());
    }

    let orig = BkeyBuf::from_key(alloc_k);
    t.ignore_restarts(|trans| invalidate_one_bucket_by_bps(trans, ca, bucket, a.generation, last_flushed))?;

    let orig = BkeySC::from(&orig);
    fs.event_inc_trace(events::bucket_invalidate, |out| prt!(out, "{}", orig.to_text(fs)));
    *nr -= 1;
    Ok(())
}

/// A device's invalidate work: its read lru from the current time, wrapping
/// round once, its cached buckets invalidated until it isn't short.
pub(crate) fn do_invalidates_work(ca: &Dev) {
    let fs = ca.fs();
    let trans = crate::btree_trans!(fs);
    let ret = (|| -> Result<(), BchError> {
        let mut last_flushed = WbMaybeFlush::new();
        let _ = trans.write_buffer_tryflush();

        let mut nr = ca.should_invalidate_buckets(&ca.usage_read_fast()) as i64;
        let dev = u16::from(ca.dev_idx);
        let end = LruPos::new(dev, LRU_TIME_MAX, u64::MAX).to_bpos();
        let now = (fs.current_io_time(READ) + u64::from(u32::MAX)) & LRU_TIME_MAX;

        // from now, then round once from the start
        for start in [now, 0] {
            if nr == 0 {
                break;
            }
            BtreeIter::new(&trans, Btree::lru, LruPos::new(dev, start, 0).to_bpos(), BtreeIterFlags::empty())
                .for_each_max(&trans, end, |t, _, k| {
                    invalidate_one_bucket(t, ca, k, &mut last_flushed, &mut nr)?;
                    if nr == 0 {
                        nr = ca.should_invalidate_buckets(&ca.usage_read_fast()) as i64;
                        if nr == 0 {
                            return Ok(LoopFlow::Break(()));
                        }
                    }
                    last_flushed.inc();
                    Ok(LoopFlow::Continue)
                })?;
        }
        Ok(())
    })();
    let _ = fs.log().err_msg(ret, message!("invalidating buckets on {}", ca));
}

impl Dev {
    /// Kick its invalidate work - unless it isn't rw, or the filesystem is
    /// going read-only.
    pub fn do_invalidates(&self) {
        if dev_is_rw(self) {
            self.invalidate_work.queue(self.fs().write_ref_wq());
        }
    }
}

impl Fs {
    pub fn do_invalidates(&self) {
        for ca in self.members() {
            ca.do_invalidates();
        }
    }
}

/// Lock-free monotonic minimum encoder storing `seq + 1` (`0` = empty).
fn rewind_min_seq_plus1(slot: &AtomicU64, seq: u64) {
    let target = seq.saturating_add(1);
    let mut cur = slot.load(Ordering::Acquire);
    loop {
        if cur != 0 && cur <= target {
            return;
        }
        match slot.compare_exchange_weak(cur, target, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

fn take_min_seq_plus1(slot: &AtomicU64) -> Option<u64> {
    slot.swap(0, Ordering::AcqRel).checked_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discard_cursor_pending_min_handles_zero_and_monotonicity() {
        let slot = AtomicU64::new(0);
        assert_eq!(take_min_seq_plus1(&slot), None);

        rewind_min_seq_plus1(&slot, 500);
        rewind_min_seq_plus1(&slot, 800);
        rewind_min_seq_plus1(&slot, 300);
        assert_eq!(take_min_seq_plus1(&slot), Some(300));
        assert_eq!(take_min_seq_plus1(&slot), None);

        // seq = 0 must encode distinctly from empty (0)
        rewind_min_seq_plus1(&slot, 42);
        rewind_min_seq_plus1(&slot, 0);
        rewind_min_seq_plus1(&slot, 10);
        assert_eq!(take_min_seq_plus1(&slot), Some(0));
        assert_eq!(take_min_seq_plus1(&slot), None);
    }
}
