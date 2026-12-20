// SPDX-License-Identifier: GPL-2.0

//! The block layer: a device opened by path, what it is, and bios submitted
//! to it.

use crate::c;
use crate::os::kernel::dev_from_kernel;
use crate::posix::dev::dev_t;
use crate::util::errno::{Errno, errptr_to_result, ret_to_result_void};
use crate::os::kobject::Kobject;
use crate::util::Printbuf;
use core::ffi::{c_void, CStr};
use core::ptr::NonNull;

pub type BlockDevice = c::block_device;

/// What open_by_path() opens: the device's file, closed - bdev_fput() - as it
/// drops.
pub struct BdevFile(NonNull<c::file>);

// a file, any thread's to use and close
unsafe impl Send for BdevFile {}
unsafe impl Sync for BdevFile {}

impl BdevFile {
    /// The device it has open, while it does.
    pub fn bdev(&self) -> &BlockDevice {
        unsafe { &*c::file_bdev(self.0.as_ptr()) }
    }
}

impl Drop for BdevFile {
    fn drop(&mut self) {
        unsafe { c::bdev_fput(self.0.as_ptr()) }
    }
}

/// What a device's exclusive holder is to the block layer, which calls it as
/// the device goes away, or to sync: get(), under bd_holder_lock - which keeps
/// the holder live - for what outlives the lock, then the call with that, the
/// lock dropped. holder_ops::<Self>() are its blk_holder_ops.
pub trait HolderOps: Sized {
    type Ref;

    fn get(&self) -> Option<Self::Ref>;
    fn mark_dead(r: Self::Ref, bdev: &BlockDevice, surprise: bool);
    fn sync(r: Self::Ref);
}

/// The blk_holder_ops of a device opened with an @H as its holder.
pub const fn holder_ops<H: HolderOps>() -> c::blk_holder_ops {
    c::blk_holder_ops {
        mark_dead: Some(holder_mark_dead::<H>),
        sync:      Some(holder_sync::<H>),
        ..::pin_init::zeroed()
    }
}

/// # Safety
/// @bdev's holder is an @H, and bd_holder_lock is held: this drops it.
unsafe fn holder_get<H: HolderOps>(bdev: *mut BlockDevice) -> Option<H::Ref> {
    let r = unsafe { (*(*bdev).bd_holder.cast::<H>()).get() };
    unsafe { c::mutex_unlock((&raw mut (*bdev).bd_holder_lock).cast()) };
    r
}

unsafe extern "C" fn holder_mark_dead<H: HolderOps>(bdev: *mut BlockDevice, surprise: bool) {
    if let Some(r) = unsafe { holder_get::<H>(bdev) } {
        H::mark_dead(r, unsafe { &*bdev }, surprise)
    }
}

unsafe extern "C" fn holder_sync<H: HolderOps>(bdev: *mut BlockDevice) {
    if let Some(r) = unsafe { holder_get::<H>(bdev) } {
        H::sync(r)
    }
}

/// @path opened, as @mode says: bdev_file_open_by_path(). @holder, if
/// BLK_OPEN_EXCL, is the exclusive claim, and @ops the block layer's calls
/// into it - the device going away, a sync.
pub fn open_by_path(path: &CStr, mode: c::blk_mode_t, holder: *const c_void,
                    ops: *const c::blk_holder_ops) -> Result<BdevFile, Errno> {
    let f = unsafe { c::bdev_file_open_by_path(path.as_ptr().cast(), mode, holder.cast_mut(), ops) };
    errptr_to_result(NonNull::new(f).expect("bdev_file_open_by_path(): an ERR_PTR, not NULL")).map(BdevFile)
}

/// The device @bio is for, if it's set: bio_set_dev()'s.
///
/// # Safety
/// @bio's device, if set, is open.
pub unsafe fn bio_bdev<'a>(bio: &c::bio) -> Option<&'a BlockDevice> {
    unsafe { bio.bi_bdev.as_ref() }
}

/// Its number, major and minor.
pub fn dev(bdev: &BlockDevice) -> dev_t {
    dev_from_kernel(bdev.bd_dev)
}

/// Its name, its sysfs directory's: its disk's and partition's - sda1,
/// nvme0n1p1 - as add_partition() names it.
impl crate::util::ToText for BlockDevice {
    fn to_text(&self, out: &mut Printbuf) {
        out.write_bytes(unsafe { CStr::from_ptr(self.bd_device.kobj.name.cast()) }.to_bytes());
    }
}

/// Its sysfs directory's kobject.
pub fn kobj(bdev: &BlockDevice) -> &Kobject {
    unsafe { Kobject::from_raw((&raw const bdev.bd_device.kobj).cast_mut()) }
}

/// @path's device, by number: lookup_bdev() - no IO, nothing claimed.
pub fn lookup(path: &CStr) -> Result<dev_t, Errno> {
    let mut dev = 0;
    ret_to_result_void(unsafe { c::lookup_bdev(path.as_ptr().cast(), &mut dev) })?;
    Ok(dev_from_kernel(dev))
}

/// The device's size, in 512 byte sectors: get_capacity() of its disk.
pub fn capacity(bdev: &BlockDevice) -> u64 {
    // an open block device has a disk, and its disk a part0 - itself
    unsafe { (*(*bdev.bd_disk).part0).bd_nr_sectors as u64 }
}

/// The smallest IO @bdev takes: bdev_logical_block_size().
pub fn logical_block_size(bdev: &BlockDevice) -> u32 {
    unsafe { (*bdev.bd_queue).limits.logical_block_size }
}

/// The most @bdev discards at once, in sectors - 0 if it doesn't:
/// bdev_max_discard_sectors().
pub fn max_discard_sectors(bdev: &BlockDevice) -> u32 {
    unsafe { (*bdev.bd_queue).limits.max_discard_sectors }
}

/// Discard @nr_sectors from @sector on @bdev, and wait for it:
/// blkdev_issue_discard().
pub fn issue_discard(bdev: &BlockDevice, sector: u64, nr_sectors: u64, gfp: crate::util::alloc::Flags)
    -> Result<(), Errno>
{
    ret_to_result_void(unsafe {
        c::blkdev_issue_discard(core::ptr::from_ref(bdev).cast_mut(), sector as _, nr_sectors as _, gfp.raw())
    })
}

/// Whether @bdev is a spinning disk: bdev_rot().
pub fn rotational(bdev: &BlockDevice) -> bool {
    unsafe { c::bch2_bdev_rot(core::ptr::from_ref(bdev).cast_mut()) }
}

pub fn is_zoned(bdev: &BlockDevice) -> bool {
    unsafe { c::bch2_bdev_is_zoned(core::ptr::from_ref(bdev).cast_mut()) }
}

pub fn zone_sectors(bdev: &BlockDevice) -> u64 {
    unsafe { c::bch2_bdev_zone_sectors(core::ptr::from_ref(bdev).cast_mut()) }
}

pub fn nr_zones(bdev: &BlockDevice) -> u32 {
    unsafe { c::bch2_bdev_nr_zones(core::ptr::from_ref(bdev).cast_mut()) }
}

pub fn max_open_zones(bdev: &BlockDevice) -> u32 {
    unsafe { c::bch2_bdev_max_open_zones(core::ptr::from_ref(bdev).cast_mut()) }
}

pub fn max_active_zones(bdev: &BlockDevice) -> u32 {
    unsafe { c::bch2_bdev_max_active_zones(core::ptr::from_ref(bdev).cast_mut()) }
}

pub fn max_zone_append_sectors(bdev: &BlockDevice) -> u32 {
    unsafe { c::bch2_bdev_max_zone_append_sectors(core::ptr::from_ref(bdev).cast_mut()) }
}

pub fn bvec_zone_append_max_bytes(bdev: &BlockDevice, range: crate::os::bio::BioRange<'_>, max_bytes: u32) -> u32 {
    let (vecs, iter) = range.raw_vecs_iter();
    let vcnt = vecs.len().min(u16::MAX as usize) as u16;
    unsafe {
        c::bch2_bvec_zone_append_max_bytes(
            core::ptr::from_ref(bdev).cast_mut(),
            vecs.as_ptr().cast(),
            vcnt,
            iter,
            max_bytes,
        )
    }
}

pub fn report_zones<F>(bdev: &BlockDevice, sector: u64, nr_zones: u32, mut cb: F) -> Result<u32, Errno>
where
    F: FnMut(crate::os::zoned::ZoneInfo, u32) -> Result<(), Errno>,
{
    unsafe extern "C" fn trampoline<F>(
        start: u64, len: u64, capacity: u64, wp: u64,
        zone_type: u8, cond: u8, idx: u32, data: *mut c_void,
    ) -> core::ffi::c_int
    where
        F: FnMut(crate::os::zoned::ZoneInfo, u32) -> Result<(), Errno>,
    {
        let cb = unsafe { &mut *data.cast::<F>() };
        let info = crate::os::zoned::ZoneInfo {
            start,
            len,
            capacity,
            wp,
            zone_type: crate::os::zoned::ZoneType::from_u8(zone_type),
            cond: crate::os::zoned::ZoneCond::from_u8(cond),
        };
        match cb(info, idx) {
            Ok(()) => 0,
            Err(e) => e.to_errno(),
        }
    }

    let ret = unsafe {
        c::bch2_blkdev_report_zones(
            core::ptr::from_ref(bdev).cast_mut(),
            sector,
            nr_zones,
            Some(trampoline::<F>),
            core::ptr::from_mut(&mut cb).cast(),
        )
    };
    if ret < 0 {
        Err(Errno::from_ret(ret as i64).unwrap_or(Errno::EIO))
    } else {
        Ok(ret as u32)
    }
}

pub fn zone_mgmt(bdev: &BlockDevice, op: crate::os::zoned::ZoneMgmtOp, sector: u64, nr_sectors: u64)
    -> Result<(), Errno>
{
    use crate::os::zoned::ZoneMgmtOp;
    let req_op = match op {
        ZoneMgmtOp::Reset  => c::req_op_REQ_OP_ZONE_RESET,
        ZoneMgmtOp::Finish => c::req_op_REQ_OP_ZONE_FINISH,
        ZoneMgmtOp::Open   => c::req_op_REQ_OP_ZONE_OPEN,
        ZoneMgmtOp::Close  => c::req_op_REQ_OP_ZONE_CLOSE,
    };
    ret_to_result_void(unsafe {
        c::bch2_blkdev_zone_mgmt(core::ptr::from_ref(bdev).cast_mut(), req_op, sector, nr_sectors)
    })
}

pub fn zone_zero_pad(bdev: &BlockDevice, sector: u64, nr_sectors: u64) -> Result<(), Errno> {
    ret_to_result_void(unsafe {
        c::bch2_blkdev_zero_pad(core::ptr::from_ref(bdev).cast_mut(), sector, nr_sectors)
    })
}

/// Its page cache dropped: invalidate_bdev().
pub fn invalidate(bdev: &BlockDevice) {
    unsafe { c::invalidate_bdev(core::ptr::from_ref(bdev).cast_mut()) }
}

/// @bio for @bdev: bio_set_dev(), its blkg associated.
pub fn bio_set_dev(bio: &mut c::bio, bdev: *mut BlockDevice) {
    unsafe { c::bio_set_dev(bio, bdev) }
}

/// submit_bio(): its bi_end_io is called when it's done.
///
/// # Safety
/// @bio is ours, ready, and nothing touches it till its endio.
pub unsafe fn submit_bio(bio: *mut c::bio) {
    unsafe { c::submit_bio(bio) }
}

/// @f with the block layer's plug held: the bios it submits held back to be
/// merged, then issued together - blk_start_plug() and blk_finish_plug(). The
/// plug's the task's, so it can't move while it's held.
pub fn plugged<R>(f: impl FnOnce() -> R) -> R {
    let mut plug = core::mem::MaybeUninit::<c::blk_plug>::uninit();
    unsafe { c::blk_start_plug(plug.as_mut_ptr()) };
    let ret = f();
    unsafe { c::blk_finish_plug(plug.as_mut_ptr()) };
    ret
}
