// SPDX-License-Identifier: GPL-2.0

//! A write's replicas, written: a clone of the write's bio for each of its
//! key's pointers, from the device's set, given to its IO and awaited - and
//! what failed returned.

use crate::btree::{bkey::prelude::*, bkey::{pos, BkeyI, BkeySC}};
use crate::c;
use crate::data::ptrs::IoFailures;
use crate::data::extents_format::ExtentPtr;
use crate::errcode::{status::BLK_STS_REMOVED, BchError};
use crate::init::dev::DevsMask;
use crate::sb::members_format::MEMBER_INVALID;
use crate::data::dev_bio::DevBio;
use crate::data::nocow_locking::NocowKind;
use crate::data::ptrs::Ptrs;
use crate::data_structures::array_vec::ArrayVec;
use crate::debug::trace::events;
use crate::format::{DataType, BKEY_PTRS_MAX};
use crate::fs::{Dev, Fs};
use crate::locking::MemallocFlags;
use crate::os::blkdev;
use crate::os::kernel::WRITE;
use core::sync::atomic::Ordering::Relaxed;
use crate::sb::members::{BlockDev, DevIoRef, IoRefIdx, DevReadRefKind};
use crate::os::bio::{BioBox, BioHead, BioOwner, BioRange, BioSet, Cloned, Data, HasBio, Remapped, SetAlloc, Submitted};
use crate::os::workqueue::Queue;
use crate::util::alloc::Vec;
use crate::util::rcu::read_lock;
use crate::util::task::{waiter, Resumable, Resume, ResumeAt};
use cstruct_macros::args_stored_once;

const PTRS: usize = BKEY_PTRS_MAX as usize;

/// @k's pointers, those to an invalid device aside: the devices its data is
/// written to. For nocow, bkey_get_dev_iorefs would have bailed if it hit an
/// invalid ptr, so its refs line up with these.
fn key_devs(fs: &Fs, k: &BkeyI) -> ArrayVec<ExtentPtr, PTRS> {
    let ptrs = BkeySC::from(k).arm::<Ptrs>().expect("writing a key with no pointers");
    ptrs.ptrs(fs).filter(|p| u32::from(p.dev()) != MEMBER_INVALID).copied().collect()
}

/// What writes' replicas came to, by device - one key's, or each extent's of a
/// data write's pass: the devices that failed, with their errors, and those a
/// nocow write left with writes to flush.
///
/// Failures past a key's pointers' worth aren't kept: a key's - a btree
/// node's - can't have more, nor a cow pass's, whose devices are its open
/// buckets'; a nocow pass's can, but it fails the whole write on any.
#[derive(Clone, Copy)]
pub struct AppendRemap {
    pub key_start:      u16,
    pub key_end:        u16,
    pub dev:            u8,
    pub planned_offset: u64,
    pub actual_sector:  u64,
}

#[derive(Default)]
pub struct ReplicaErrs {
    failed:        ArrayVec<(u8, c::blk_status_t), PTRS>,
    pub unflushed: DevsMask,
}

impl ReplicaErrs {
    pub fn failed(&self) -> impl Iterator<Item = (u8, c::blk_status_t)> + '_ {
        self.failed.iter().copied()
    }

    pub fn any_failed(&self) -> bool {
        !self.failed.is_empty()
    }

    pub fn failures(&self, fs: &Fs) -> IoFailures {
        let mut failed = IoFailures::default();
        for (dev, status) in self.failed() {
            failed.set_blk_status(fs, dev.into(), status);
        }
        failed
    }

    fn fail(&mut self, dev: u8, status: c::blk_status_t) {
        let _ = self.failed.try_push((dev, status));
    }
}

#[derive(Clone, Copy)]
struct AppendTrack {
    planned_offset: u64,
    sectors:        u32,
    key_start:      u16,
    key_end:        u16,
    is_append:      bool,
}

enum ReplicaTrack {
    None,
    Nocow { bucket: u64, unflushed: bool },
    Zoned(AppendTrack),
}

/// A replica in flight, and what its end does besides its DevBio's: a nocow
/// write's bucket to unlock, or a zoned SWR write's completion tracking.
struct Replica<'a> {
    io:    Submitted<DevBio<Cloned<'a>>, waiter::Async, SetAlloc<DevBio>>,
    dev:   u8,
    track: ReplicaTrack,
}

const IN_FLIGHT: usize = 2 * PTRS;

/// A write's replicas in flight, each a clone of what it writes - borrowed
/// for 'a - from its device's set, and what those done came to.
///
/// A write waits on a set only with nothing in flight: one that holds clones
/// takes the next only if the set has it now, and otherwise waits for those
/// it holds first. So no two writes wait for each other's clones.
pub(crate) struct InFlight<'a> {
    fs:      &'a Fs,
    /* the set a device's clones are from, and their priority */
    clones:  fn(&Dev) -> &BioSet<DevBio>,
    ioprio:  u16,
    bios:    ArrayVec<Replica<'a>, IN_FLIGHT>,
    errs:    ReplicaErrs,
    appends: Vec<AppendRemap>,
}

/// An io ref for each of a key's pointers, in order.
pub(crate) type IoRefs<R> = ArrayVec<DevIoRef<R>, PTRS>;

/// The io refs a write's replicas are submitted with, each of R's: a btree
/// node write's a read ref, a data write's or the journal's a write ref.
pub(crate) enum Refs<R: IoRefIdx> {
    /// Each device's, got for the write
    Get,
    /// The caller's
    Given(IoRefs<R>),
    /// A nocow write's: its buckets, locked, unlocked as each replica's done
    Nocow(IoRefs<R>),
}

impl<'a> InFlight<'a> {
    pub fn new(fs: &'a Fs) -> Self {
        Self::with(fs, |ca| &ca.write_clones, 0)
    }

    /// Its clones from the set @clones picks, at @ioprio: a journal write's.
    pub fn with(fs: &'a Fs, clones: fn(&Dev) -> &BioSet<DevBio>, ioprio: u16) -> Self {
        InFlight { fs, clones, ioprio, bios: ArrayVec::new(), errs: ReplicaErrs::default(), appends: Vec::new() }
    }

    /// @range of the bio @src is the head of - @k's data, with @opf - written
    /// to each device of @k's pointers, with @refs. What waiting it does - for
    /// its own clones, then a set - is resumed @at: not inline, as a set's wait
    /// may follow.
    pub async fn submit<R: IoRefIdx>(&mut self, src: &mut BioHead, range: BioRange<'a>, opf: u32, ty: DataType,
                                     k: &BkeyI, refs: Refs<R>, at: Resume<'_>)
    where
        DevIoRef<R>: Into<BlockDev>,
    {
        self.submit_tracked(src, range, opf, ty, k, refs, None, at).await;
    }

    pub async fn submit_tracked<R: IoRefIdx>(&mut self, src: &mut BioHead, range: BioRange<'a>, opf: u32, ty: DataType,
                                             k: &BkeyI, refs: Refs<R>, key_range: Option<(usize, usize)>, at: Resume<'_>)
    where
        DevIoRef<R>: Into<BlockDev>,
    {
        let fs = self.fs;
        let devs = key_devs(fs, k);
        assert!(!fs.opts().nochanges.get(), "writing with nochanges");
        assert!(!matches!(at.get(), ResumeAt::Inline), "a write's replicas submitted to resume inline, in an endio");
        assert!(!devs.is_empty(), "writing with no devices");

        let nocow = matches!(refs, Refs::Nocow(_));
        let mut given = match refs {
            Refs::Get => None,
            Refs::Given(cas) | Refs::Nocow(cas) => Some(cas.into_iter()),
        };
        let fua = opf & c::REQ_FUA != 0;
        let waiter = waiter::Async::current().await;
        let sectors = range.len() >> 9;

        for ptr in &devs {
            let ca = match &mut given {
                None      => fs.dev_get_ioref::<R>(ptr.dev().into()),
                Some(cas) => Some(cas.next().expect("a write's io refs, one per pointer")),
            };
            let Some(ca) = ca else {
                self.errs.fail(ptr.dev(), BLK_STS_REMOVED);
                continue;
            };
            ca.io_done_add(WRITE, ty, sectors.into());
            let bucket = ca.ptr_bucket(ptr);
            let nocow = nocow.then(|| (bucket, !fua));
            if !matches!(ty, DataType::btree | DataType::journal) && fs.opts().no_data_io.get() {
                if let Some((bucket, _)) = nocow {
                    fs.nocow_locks.unlock_bucket(pos(ptr.dev().into(), bucket), NocowKind::Update);
                }
                continue;
            }

            let mut bio_opf = opf;
            let mut submit_sector = ptr.offset();
            let mut is_ec_zoned = false;
            let mut ec_planned_rel = 0u32;
            let track = if let Some((bucket, unflushed)) = nocow {
                ReplicaTrack::Nocow { bucket, unflushed }
            } else if ty != DataType::journal && ca.is_swr_bucket(bucket) {
                if let Some(ob) = fs.open_bucket(ptr.dev().into(), bucket) {
                    ob.zoned_io_submitted.store(true, Relaxed);
                    is_ec_zoned = !ob.ec.load(Relaxed).is_null();
                }
                if is_ec_zoned {
                    // EC data blocks copy payload into stripe_buf at planned_offset.
                    // Wait for our exact offset turn so REQ_OP_WRITE enters the
                    // kernel's zone write plug FIFO in strict monotonic order,
                    // keeping disk layout byte-identical to stripe_buf.
                    ec_planned_rel = (ptr.offset() - ca.bucket_to_sector(bucket)) as u32;
                    if let Some(z) = ca.zoned() {
                        loop {
                            let cur = fs.open_bucket(ptr.dev().into(), bucket)
                                .map_or(u32::MAX, |ob| ob.zoned_ec_next_sector.load(core::sync::atomic::Ordering::Acquire));
                            if cur >= ec_planned_rel {
                                break;
                            }
                            let seen = z.open_zone_wait.snapshot();
                            let cur2 = fs.open_bucket(ptr.dev().into(), bucket)
                                .map_or(u32::MAX, |ob| ob.zoned_ec_next_sector.load(core::sync::atomic::Ordering::Acquire));
                            if cur2 >= ec_planned_rel {
                                break;
                            }
                            z.open_zone_wait.wait_async(seen, at).await;
                        }
                    }
                }
                // Non-EC zoned writes (user data and SWR btree nodes) use parallel
                // REQ_OP_ZONE_APPEND + offset remap. EC zoned data blocks use ordered
                // REQ_OP_WRITE at exact planned_offset.
                let max_append = blkdev::max_zone_append_sectors(ca.bdev());
                let use_append = !is_ec_zoned
                    && key_range.is_some()
                    && max_append != 0
                    && sectors <= max_append;
                let (ks, ke) = if use_append {
                    let op_mask = (1u32 << c::REQ_OP_BITS) - 1;
                    bio_opf = (opf & !op_mask) | c::req_op_REQ_OP_ZONE_APPEND;
                    submit_sector = ca.zoned_zone_start_sector(bucket);
                    key_range.unwrap()
                } else {
                    (0, 0)
                };
                ReplicaTrack::Zoned(AppendTrack {
                    planned_offset: ptr.offset(),
                    sectors,
                    key_start: ks as u16,
                    key_end: ke as u16,
                    is_append: use_append,
                })
            } else {
                ReplicaTrack::None
            };

            if self.bios.is_full() {
                self.drain(at).await;
            }
            let n = self.clone_of(&ca, src, range, bio_opf);
            let n = match n {
                Some(n) => n,
                None => {
                    self.drain(at).await;
                    self.clone_of(&ca, src, range, bio_opf).expect("a replica's clone, waited for with none held")
                }
            };
            let dev_idx = ptr.dev();
            let submitted = n.submit_owned(ca.clone().into(), submit_sector, waiter);
            if is_ec_zoned {
                if let Some(ob) = fs.open_bucket(dev_idx.into(), bucket) {
                    ob.zoned_ec_next_sector.store(ec_planned_rel + sectors, core::sync::atomic::Ordering::Release);
                    if let Some(z) = ca.zoned() {
                        z.open_zone_wait.wake();
                    }
                }
            }
            self.bios.push(Replica { io: submitted, dev: dev_idx, track });
        }
    }

    /// A clone of @src at @range for @ca - waited for if nothing's in flight,
    /// else only if its set has one now.
    fn clone_of(&self, ca: &Dev, src: &BioHead, range: BioRange<'a>, opf: u32)
        -> Option<BioBox<DevBio<Cloned<'a>>, SetAlloc<DevBio>>>
    {
        let _noio = MemallocFlags::noio();
        let _nowait = (!self.bios.is_empty()).then(MemallocFlags::noreclaim);
        let mut n = (self.clones)(ca)
            .alloc_as::<_, BchError, _>(0, opf, |b| DevBio::new(b.clone_of(src, range)))
            .ok()?;
        if self.ioprio != 0 {
            n.as_mut().bio_mut().set_ioprio(self.ioprio);
        }
        Some(n)
    }

    /// Every replica in flight done, and its end: resumed @at.
    async fn drain(&mut self, at: Resume<'_>) {
        let Self { fs, bios, errs, appends, .. } = self;
        for r in bios.drain(..) {
            let b = r.io.resume_on(at).await;
            let (actual_sector, err) = DevBio::finish_sector(b);
            if let Some((dev, status)) = err {
                if matches!(r.track, ReplicaTrack::Zoned(_)) {
                    fs.event_inc(events::zoned_io_error);
                }
                errs.fail(dev, status);
            } else if let ReplicaTrack::Zoned(track) = r.track {
                let geom = {
                    let rcu = read_lock();
                    fs.dev_rcu(r.dev.into(), &rcu).map(|ca| {
                        let b = ca.sector_to_bucket(track.planned_offset);
                        (b, ca.bucket_to_sector(b), u64::from(ca.zoned_bucket_cap(b)))
                    })
                };
                if let Some((bucket, zone_start, zone_cap)) = geom {
                    if track.is_append {
                        let valid_sector = actual_sector >= zone_start
                            && actual_sector.checked_add(u64::from(track.sectors))
                                .is_some_and(|end| end <= zone_start + zone_cap);
                        if !valid_sector {
                            fs.event_inc(events::zoned_wp_mismatch);
                            let mut msg = fs.log().msg();
                            crate::prt!(
                                msg,
                                "zoned: ZONE_APPEND returned out-of-bounds sector {} (len {}) for dev {} bucket {} [{}..{})\n",
                                actual_sector, track.sectors, r.dev, bucket, zone_start, zone_start + zone_cap);
                            fs.emergency_read_only(&mut msg);
                            errs.fail(r.dev, crate::c::BLK_STS_IOERR as u8);
                            continue;
                        }
                    }
                    if let Some(ob) = fs.open_bucket(r.dev.into(), bucket) {
                        ob.zoned_sectors_written.fetch_add(track.sectors, Relaxed);
                    }
                }
                if track.key_end > track.key_start {
                    fs.event_inc(events::zoned_zone_append);
                    fs.event_add(events::zoned_zone_append_sectors, u64::from(track.sectors));
                    if appends.push(AppendRemap {
                        key_start: track.key_start,
                        key_end: track.key_end,
                        dev: r.dev,
                        planned_offset: track.planned_offset,
                        actual_sector,
                    }).is_err() {
                        fs.event_inc(events::zoned_io_error);
                        errs.fail(r.dev, crate::c::BLK_STS_RESOURCE as u8);
                        continue;
                    }
                }
            }
            if let ReplicaTrack::Nocow { bucket, unflushed } = r.track {
                fs.nocow_locks.unlock_bucket(pos(r.dev.into(), bucket), NocowKind::Update);
                if unflushed {
                    errs.unflushed.set(r.dev.into(), true);
                }
            }
        }
    }

    /// Every replica done, resumed @at: what they came to.
    pub async fn wait(mut self, at: Resume<'_>) -> ReplicaErrs {
        self.drain(at).await;
        self.errs
    }

    /// Every replica done, resumed @at, plus any ZONE_APPEND sector remaps.
    pub async fn wait_with_appends(mut self, at: Resume<'_>) -> (ReplicaErrs, Vec<AppendRemap>) {
        self.drain(at).await;
        (self.errs, self.appends)
    }
}

/// @bio's buffer - an owner's write bio, remapped to it for the IO - written
/// to each device of @k's pointers: the replicas that failed, once all are
/// done, resumed @at.
#[args_stored_once]
pub async fn write_replicas<O: BioOwner<Owns = Data>>(fs: &Fs, bio: Remapped<'_, O, &[u8]>, ty: DataType,
                                                     k: &BkeyI, at: Resume<'_>) -> ReplicaErrs {
    /* the replicas' clones borrow the mapping, and are done with it here */
    let mut bio = bio;
    let (head, range) = bio.split();
    let opf = head.opf();
    let mut io = InFlight::new(fs);
    /*
     * XXX: btree writes should be using io_ref[WRITE], but we aren't retrying
     * failed btree writes yet (due to device removal/ro):
     */
    io.submit::<DevReadRefKind>(head, range, opf, ty, k, Refs::Get, Resume::queue(Queue::system_dfl())).await;
    io.wait(at).await
}

/// Like `write_replicas()`, but enables `REQ_OP_ZONE_APPEND` for SWR replicas
/// and returns any sector remaps so callers (such as SWR btree node initial
/// writes) can update their key pointers before making the node reachable.
#[args_stored_once]
pub async fn write_replicas_with_appends<O: BioOwner<Owns = Data>>(
    fs: &Fs, bio: Remapped<'_, O, &[u8]>, ty: DataType, k: &BkeyI, at: Resume<'_>,
) -> (ReplicaErrs, Vec<AppendRemap>) {
    let mut bio = bio;
    let (head, range) = bio.split();
    let opf = head.opf();
    let mut io = InFlight::new(fs);
    io.submit_tracked::<DevReadRefKind>(
        head, range, opf, ty, k, Refs::Get, Some((0, 1)), Resume::queue(Queue::system_dfl()),
    ).await;
    io.wait_with_appends(at).await
}
