// SPDX-License-Identifier: GPL-2.0

//! A file's own ioctls that need only the filesystem. vfs/ioctl.rs's
//! dispatch answers them here, with what each needs of the file - its inode
//! number, whether it's a directory - and keeps the VFS's checks of
//! ownership and permission, which come in as arguments or a callback.

use core::mem::{offset_of, size_of};
use core::ops::{ControlFlow, Range};
use crate::alloc::{accounting, capacity::DiskReservation, disk_groups_format};
use crate::{message, btree_trans};
use crate::btree::bkey::prelude::*;
use crate::btree::bkey::{self, AnyVal, BkeySC};
use crate::btree::iter::{BtreeIter, BtreeIterFlags, BtreeTrans, CommitFlags, TransAttempt, UpdateTriggerFlags};
use crate::os::kernel::FSLABEL_MAX;
use crate::bcachefs_ioctl::{IoctlExtentDiff, IoctlExtentDiffRange, IoctlGetDamage,
    IoctlJournalChanges, IoctlReaddirFlags, IoctlSnapshotNode, IoctlSnapshotNodeV2,
    IoctlSnapshotTreeQuery, IoctlSnapshotTreeQueryV2, IoctlSubvolDiff, IoctlSubvolDiffEntryHead,
    IoctlSubvolReaddir, IoctlSubvolToPath, IoctlUnpoison, ExtentDiffFlags, JournalChangesFlags,
    ReaddirFlags, SubvolDiffFlags, IoctlReaddirEntryHead, IoctlSubvolDirentHead,
    JOURNAL_CHANGES_OUT_MORE, JOURNAL_CHANGES_OUT_TRUNCATED_PATHS,
    SUBVOL_DIFF_CHANGE_CREATED, SUBVOL_DIFF_CHANGE_DELETED, SUBVOL_DIFF_CHANGE_DIR_HINT,
    SUBVOL_DIFF_CHANGE_META_CHANGED, SUBVOL_DIFF_CHANGE_MODIFIED, SUBVOL_DIFF_CHANGE_RENAMED,
    EXTENT_DIFF_KIND_DATA, EXTENT_DIFF_KIND_DELALLOC, EXTENT_DIFF_KIND_HOLE,
    EXTENT_DIFF_KIND_INLINE};
use crate::data_structures::sort::heapsort_by;
use crate::data::extents_format::{ExtentFlagsEntry, ExtentFlags};
use crate::data::inline_data::Inline;
use crate::data::reconcile::trigger::SetNeedsReconcileCtx;
use crate::data::reflink_format::ReflinkP;
use crate::opts::IoOpts;
use crate::posix::dirent_format::{DType, Dirent as DirentRaw, DirentTarget, RawNames};
use crate::posix::inode::{self, InodeUnpacked, Inodes};
use crate::posix::inode_format::InodeFlags;
use crate::posix::str_hash;
use crate::snapshots::format::{SnapshotState, SnapshotTree, Subvolume, SubvolumeState};
use crate::snapshots::subvolume::SubvolInum;
use crate::data::ptrs::{BkeyVPtrs, PtrsMut};
use crate::data::reconcile::needs_reconcile::update_reconcile_opts;
use crate::posix::dirent::{self, Dirent};
use crate::errcode::{Errcode, BchError, Found};
use crate::util::errno::Errno;
use crate::fs::{Fs, FsFlag};
use crate::init::damage;
use crate::journal::read::{entry_btree_id, entry_type, journal_scan_seq_range};
use crate::posix::inode_opts::get_io_opts;
use crate::posix::namei;
use crate::snapshots::{snapshot, subvolume};
use crate::util::{Printbuf, alloc::Vec, os_str::{OsStr, OsStrExt},
    vstructs::{cast_plain, plain_bytes, Head, Plain, SelfSized, Unvalidated}};
use crate::os::{ioctl::{UserArg, UserVstruct}, kernel::{capable, Capability}};
use kernel::uaccess::{UserPtr, UserSlice};
use crate::format::{Bkey, Bpos, Btree, BkeyType, JsetEntry, JsetEntryType, MetadataVersion, Val};

/// FS_IOC_GETFSLABEL's: the label, without its NUL - and if it fills its
/// field, without its last byte, as C had it.
pub fn get_label(fs: &Fs, user: UserArg<[u8; FSLABEL_MAX]>) -> Result<(), BchError> {
    const LABEL_SIZE: usize = disk_groups_format::LABEL_SIZE as usize;
    const { assert!(LABEL_SIZE < FSLABEL_MAX) };

    let label = fs.sb_lock().sb().label;
    let mut len = label.iter().position(|&b| b == 0).unwrap_or(LABEL_SIZE);
    if len == LABEL_SIZE {
        len -= 1;
        fs.log().warn(message!("label is too long, return the first {len} bytes"));
    }
    user.bytes_at(0, len).writer().write_slice(&label[..len])?;
    Ok(())
}

/*
 * Readdir-style replies - readdir_flags', the subvolume list's: records of a
 * header, a NUL-terminated name and zeroes to a multiple of 8, the header's
 * reclen their size, appended to the caller's buffer while they fit.
 *
 * Userspace is written with no btree locks held: a fault on the buffer - an
 * mmap of a file here - goes through our read path, which takes them. An
 * entry is built in memory, from the key, and the transaction unlocked to
 * copy it out - the key's last use: the walks relock, or begin anew, at
 * their next key.
 */

/// The caller's buffer, @used bytes of it filled, and whether an entry
/// didn't fit; @rec, an entry on its way.
struct Entries {
    buf:  u64,
    size: u32,
    used: u32,
    full: bool,
    rec:  Vec<u8>,
}

impl Entries {
    fn new(buf: u64, size: u32) -> Self {
        Entries { buf, size, used: 0, full: false, rec: Vec::new() }
    }

    /// Append an entry, @name after the header @hdr makes for its reclen, if
    /// it fits. Unlocks @t.
    fn emit<H: Plain>(&mut self, t: &TransAttempt<'_, '_>, name: &[u8], hdr: impl FnOnce(u32) -> H)
        -> Result<bool, BchError>
    {
        let hdr_bytes = size_of::<H>();
        let reclen = (hdr_bytes + name.len() + 1).next_multiple_of(8);
        if self.used as usize + reclen > self.size as usize {
            self.full = true;
            return Ok(false);
        }

        self.rec.clear();
        self.rec.extend_from_slice(plain_bytes(&hdr(reclen as u32)))?;
        self.rec.extend_from_slice(name)?;
        self.rec.extend_from_slice(&[0; 8][..reclen - hdr_bytes - name.len()])?;

        t.unlock();
        let at = UserPtr::from_addr((self.buf as usize).wrapping_add(self.used as usize));
        UserSlice::new(at, reclen).writer().write_slice(&self.rec)?;
        self.used += reclen as u32;
        Ok(true)
    }

    /// ERANGE if the next entry wouldn't fit even an empty buffer.
    fn check_room(&self) -> Result<(), BchError> {
        if self.full && self.used == 0 { Err(Errcode::ERANGE_readdir_flags_buf.into()) } else { Ok(()) }
    }
}

/* A file's damage, and readdir_flags */

/// BCHFS_IOC_GET_DAMAGE's: inode @inum's damage, as its subvolume sees it.
/// The count is the true one, however few entries the caller had room for.
pub fn get_damage(fs: &Fs, inum: SubvolInum, user: UserVstruct<IoctlGetDamage>)
    -> Result<(), BchError>
{
    let mut arg = user.head()?;
    if arg.pad != 0 {
        return fs.throw(Errcode::EINVAL_get_damage_pad);
    }

    let errors = {
        let trans = btree_trans!(fs);
        trans.lockrestart_do(|t| {
            let snapshot = subvolume::lookup_live(t, inum.subvol)?.snapshot();
            damage::accumulate(t, inum.inum, snapshot)
        })?
    };

    let entries = user.tail(&arg);
    for (i, e) in errors.iter().take(entries.len()).enumerate() {
        entries.set(i, &e.into())?;
    }
    arg.nr_entries = errors.len() as u32;
    Ok(user.set_head(&arg)?)
}

/*
 * BCHFS_IOC_READDIR_FLAGS lists a directory's entries that pass its filter
 * into the caller's buffer, as IoctlReaddirEntry records, and returns
 * a cursor, pos, to resume from: a full buffer ends the call, not the
 * listing - unless the next entry wouldn't fit even an empty one, which is
 * ERANGE: a recursive listing's names are paths, of any length.
 *
 * Unrecursive, it's readdir with a filter, and the cursor is a dirent's
 * offset. Recursive, it doesn't walk the tree: it iterates its filter's
 * candidates - the damage btree's keys, per subvolume under the directory,
 * or the subvolumes - and qualifies each: is it under the directory, what's
 * its path from it, and may the caller see it - the permissions a walk down
 * to it would have checked, which are the VFS's, and so a callback. A
 * candidate that doesn't qualify, as one racing a rename might not, is
 * skipped. The cursor is the candidate's position in its btree.
 *
 * Damage is listed per subvolume, through its snapshot: a whiteout is damage
 * cleared there, hiding older versions. Once an inum is emitted the cursor
 * skips its other versions - a buffer that filled between two would emit it
 * twice. The cursor's subvolume is pos[1]'s high half.
 */

/// Whether @flags' filter keeps dirent @d, in @dir - whose snapshot is @view
/// - pointing at @target.
fn readdir_filter(t: &TransAttempt<'_, '_>, flags: ReaddirFlags, dir: SubvolInum, view: u32,
                  d: Dirent<'_>, target: SubvolInum) -> Result<bool, BchError> {
    let filter = flags - ReaddirFlags::RECURSIVE;
    if filter.is_empty() {
        Ok(true)
    } else if filter == ReaddirFlags::DAMAGED {
        // a subvolume's root is in its own snapshot
        let snapshot = if target.subvol != dir.subvol {
            subvolume::lookup_live(t, target.subvol)?.snapshot()
        } else {
            view
        };
        damage::inode_has_damage(t, target.inum, snapshot)
    } else if filter == ReaddirFlags::SUBVOLUMES_ONLY {
        Ok(d.d_type() == DType::subvol)
    } else {
        t.fs().throw(Errcode::EINVAL_readdir_filter_flags)
    }
}

fn readdir_plain(fs: &Fs, dir: SubvolInum, flags: ReaddirFlags, out: &mut Entries, pos: u64)
    -> Result<u64, BchError>
{
    let trans = btree_trans!(fs);
    let view = trans.lockrestart_do(|t| subvolume::lookup_live(t, dir.subvol).map(|s| s.snapshot()))?;

    let mut cursor = pos;
    let mut iter = BtreeIter::new(&trans, Btree::dirents, bkey::pos(dir.inum, pos),
                                  BtreeIterFlags::empty());
    subvolume::for_each_in_subvolume_max_in_trans(&trans, &mut iter, bkey::pos(dir.inum, u64::MAX),
                                                  dir.subvol, BtreeIterFlags::empty(), |t, _, k| {
        let Some(d) = Dirent::new(k) else { return Ok(ControlFlow::Continue(())) };
        let Some(target) = dirent::read_target(t, dir, d)? else { return Ok(ControlFlow::Continue(())) };
        let next = k.k.p.offset + 1;

        if readdir_filter(t, flags, dir, view, d, target)? &&
           !out.emit(t, d.name().as_bytes(), |reclen| IoctlReaddirEntryHead {
               reclen, d_type: d.d_type().0, inum: target.inum, ..Default::default()
           })? {
            return Ok(ControlFlow::Break(()));
        }
        cursor = next;
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(cursor)
}

struct Recursive<V> {
    dir:     SubvolInum,
    path:    Printbuf,
    visible: V,
    out:     Entries,
}

enum Emitted {
    Yes,
    Skipped,
    Full,
}

impl<V> Recursive<V>
where
    V: FnMut(&TransAttempt<'_, '_>, SubvolInum, &mut Printbuf) -> Result<Option<DType>, BchError>,
{
    fn emit(&mut self, t: &TransAttempt<'_, '_>, n: SubvolInum) -> Result<Emitted, BchError> {
        self.path.reset();
        let Some(d_type) = (self.visible)(t, n, &mut self.path)? else {
            return Ok(Emitted::Skipped);
        };

        let hdr = |reclen| IoctlReaddirEntryHead { reclen, d_type: d_type.0, inum: n.inum, ..Default::default() };
        Ok(if self.out.emit(t, self.path.as_bytes(), hdr)? { Emitted::Yes } else { Emitted::Full })
    }

    fn damaged(&mut self, fs: &Fs, pos: [u64; 2]) -> Result<[u64; 2], BchError> {
        let trans = btree_trans!(fs);
        trans.lockrestart_do(|t| subvolume::lookup_live(t, self.dir.subvol).map(drop))?;

        let mut subvol = (pos[1] >> 32) as u32;
        let mut from = bkey::spos(0, pos[0], pos[1] as u32);

        while let Some((s, sv)) = self.next_damaged_subvol(&trans, subvol)? {
            if s != subvol {
                (subvol, from) = (s, bkey::POS_MIN);
            }
            if let ControlFlow::Break(at) = self.damaged_in(&trans, s, sv.snapshot(), from)? {
                from = at;
                break;
            }
            let Some(next) = s.checked_add(1) else { break };
            (subvol, from) = (next, bkey::POS_MIN);
        }
        Ok([from.offset, (subvol as u64) << 32 | from.snapshot as u64])
    }

    fn next_damaged_subvol(&mut self, trans: &BtreeTrans<'_>, from: u32) -> Result<Option<(u32, Subvolume)>, BchError> {
        let mut iter = BtreeIter::new(trans, Btree::subvolumes, bkey::pos(0, from as u64),
                                      BtreeIterFlags::PREFETCH);
        iter.for_each(trans, |t, _, k| {
            let subvol = k.k.p.offset as u32;
            let Some(s) = subvolume::val(k).filter(|s| s.state_compat() == SubvolumeState::live) else {
                return Ok(ControlFlow::Continue(()));
            };

            self.path.reset();
            let root = SubvolInum { subvol, inum: s.inode.get() };
            Ok(if subvol == self.dir.subvol || (self.visible)(t, root, &mut self.path)?.is_some() {
                ControlFlow::Break(Some((subvol, s)))
            } else {
                ControlFlow::Continue(())
            })
        })
    }

    fn damaged_in(&mut self, trans: &BtreeTrans<'_>, subvol: u32, view: u32, from: Bpos)
        -> Result<ControlFlow<Bpos>, BchError>
    {
        let mut cursor = from;
        let mut last_handled = 0;
        let mut iter = BtreeIter::new(trans, Btree::damage, cursor,
                                      BtreeIterFlags::PREFETCH | BtreeIterFlags::ALL_SNAPSHOTS);
        let full_at = iter.for_each(trans, |t, _, k| {
            let (p, inum) = (k.k.p, k.k.p.offset);

            if inum != last_handled && snapshot::is_ancestor(t, view, p.snapshot) {
                if !k.is::<crate::init::damage_format::Damage>() {
                    last_handled = inum;
                } else {
                    match self.emit(t, SubvolInum { subvol, inum })? {
                        Emitted::Full    => return Ok(ControlFlow::Break(Some(cursor))),
                        Emitted::Yes     => last_handled = inum,
                        Emitted::Skipped => {}
                    }
                }
            }

            cursor = if inum == last_handled {
                bkey::spos(0, inum, u32::MAX).successor()
            } else {
                p.successor()
            };
            Ok(ControlFlow::Continue(()))
        })?;
        Ok(full_at.map_or(ControlFlow::Continue(()), ControlFlow::Break))
    }

    /// Subvolumes: the live ones - an unlinked or deleted subvolume has no
    /// dirent, so no path - by their roots.
    fn subvols(&mut self, fs: &Fs, pos: u64) -> Result<u64, BchError> {
        let trans = btree_trans!(fs);
        let mut cursor = pos;
        let mut iter = BtreeIter::new(&trans, Btree::subvolumes, bkey::pos(0, pos),
                                      BtreeIterFlags::PREFETCH);
        iter.for_each(&trans, |t, _, k| {
            let subvol = k.k.p.offset;

            if let Some(s) = subvolume::val(k) {
                if s.state_compat() == SubvolumeState::live {
                    let n = SubvolInum { subvol: subvol as u32, inum: s.inode.get() };
                    if let Emitted::Full = self.emit(t, n)? {
                        return Ok(ControlFlow::Break(()));
                    }
                }
            }
            cursor = subvol + 1;
            Ok(ControlFlow::Continue(()))
        })?;
        Ok(cursor)
    }
}

/// BCHFS_IOC_READDIR_FLAGS's: see above. @visible gives an entry a recursive
/// listing found its path from @dir and its d_type, if the caller may see it.
pub fn readdir_flags<V>(fs: &Fs, dir: SubvolInum, is_dir: bool, visible: V,
                        user: UserArg<IoctlReaddirFlags>) -> Result<(), BchError>
where
    V: FnMut(&TransAttempt<'_, '_>, SubvolInum, &mut Printbuf) -> Result<Option<DType>, BchError>,
{
    let arg = user.read()?;
    let Some(flags) = arg.flags.known().filter(|_| arg.pad == 0 && arg.used == 0) else {
        return fs.throw(Errcode::EINVAL_readdir_flags_args);
    };
    if !is_dir {
        return fs.throw(Errcode::ENOTDIR_readdir_flags);
    }

    type Q = IoctlReaddirFlags;
    let mut out = Entries::new(arg.buf, arg.buf_size);

    // only what the call moved: an unrecursive cursor is one word
    if !flags.contains(ReaddirFlags::RECURSIVE) {
        let pos = readdir_plain(fs, dir, flags, &mut out, arg.pos[0])?;
        out.check_room()?;
        user.write_at(offset_of!(Q, pos), &pos)?;
        return Ok(user.write_at(offset_of!(Q, used), &out.used)?);
    }

    let mut r = Recursive { dir, path: Printbuf::new(), visible, out };
    let filter = flags - ReaddirFlags::RECURSIVE;
    let pos = if filter == ReaddirFlags::DAMAGED {
        r.damaged(fs, arg.pos)?
    } else if filter == ReaddirFlags::SUBVOLUMES_ONLY {
        [r.subvols(fs, arg.pos[0])?, 0]
    } else {
        // unfiltered: an honest tree walk, not yet
        return fs.throw(Errcode::EOPNOTSUPP_readdir_flags_unfiltered);
    };
    r.out.check_room()?;
    user.write_at(offset_of!(Q, pos), &pos)?;
    Ok(user.write_at(offset_of!(Q, used), &r.out.used)?)
}

/*
 * A file's subvolumes and snapshots: the subvolumes under the file's, a
 * subvolume's path, and the file's snapshot tree - or any, for an admin.
 * Paths come back relative, with no leading '/'.
 */

/// BCH_IOCTL_SUBVOLUME_LIST's: the subvolumes whose parent is @parent, the
/// file's, by their paths from its root, as IoctlSubvolDirent entries -
/// those @visible says the caller may reach. The cursor is a subvolume id. ERANGE if the next entry wouldn't fit even an
/// empty buffer: a path's length has no limit.
pub fn subvolume_list<V>(fs: &Fs, parent: u32, mut visible: V,
                         user: UserArg<IoctlSubvolReaddir>) -> Result<(), BchError>
where
    V: FnMut(&TransAttempt<'_, '_>, SubvolInum, &mut Printbuf) -> Result<bool, BchError>,
{
    type Q = IoctlSubvolReaddir;
    let arg = user.read()?;
    if arg.pad != 0 {
        return fs.throw(Errcode::EINVAL_subvol_readdir_pad);
    }

    let mut out = Entries::new(arg.buf, arg.buf_size);
    let mut cursor = arg.pos;
    {
        let trans = btree_trans!(fs);
        let mut path = Printbuf::new();
        let mut iter = BtreeIter::new(&trans, Btree::subvolume_children,
                                      bkey::pos(parent.into(), arg.pos.into()), BtreeIterFlags::PREFETCH);
        iter.for_each(&trans, |t, _, k| {
            if k.k.p.inode != u64::from(parent) {
                return Ok(ControlFlow::Break(()));
            }
            let child = k.k.p.offset as u32;
            let s = subvolume::lookup_not_deleted(t, child)?;
            let root = SubvolInum { subvol: child.into(), inum: s.inode.get() };

            path.reset();
            if visible(t, root, &mut path)? {
                let otime = fs.time_to_timespec(s.otime.lo.get() as i64);
                let hdr = |reclen| IoctlSubvolDirentHead {
                    reclen,
                    subvolid:        child,
                    flags:           s.flags.into_bits().get(),
                    snapshot_parent: s.creation_parent.get(),
                    otime_sec:       otime.tv_sec as u64,
                    otime_nsec:      otime.tv_nsec as u32,
                    ..Default::default()
                };
                if !out.emit(t, path.as_bytes(), hdr)? {
                    return Ok(ControlFlow::Break(()));
                }
            }
            cursor = child.wrapping_add(1);
            Ok(ControlFlow::Continue(()))
        })?;
    }

    out.check_room()?;
    user.write_at(offset_of!(Q, pos), &cursor)?;
    Ok(user.write_at(offset_of!(Q, used), &out.used)?)
}

/// BCH_IOCTL_SUBVOLUME_TO_PATH's: subvolume @subvolid's path from the
/// filesystem's root, with its NUL; ERANGE if the buffer won't hold it.
/// EACCES unless @visible says the caller could walk to the subvolume's root,
/// and so learn its path that way.
pub fn subvolume_to_path<V>(fs: &Fs, mut visible: V, user: UserArg<IoctlSubvolToPath>)
    -> Result<(), BchError>
where
    V: FnMut(&TransAttempt<'_, '_>, SubvolInum, &mut Printbuf) -> Result<bool, BchError>,
{
    let arg = user.read()?;
    if arg.buf_size == 0 {
        return fs.throw(Errcode::EINVAL_subvol_to_path_no_buf);
    }

    let mut path = Printbuf::new();
    {
        let trans = btree_trans!(fs);
        trans.lockrestart_do(|t| {
            path.reset();
            let s = subvolume::find_not_deleted(t, arg.subvolid)?;
            let root = SubvolInum { subvol: arg.subvolid.into(), inum: s.inode.get() };
            if !visible(t, root, &mut path)? {
                return fs.throw(Errcode::EACCES_subvol_to_path);
            }
            Ok(())
        })?;
    }

    let p = path.as_bytes();
    if p.len() + 1 > arg.buf_size as usize {
        return fs.throw(Errcode::ERANGE_subvol_to_path_buf);
    }
    let mut w = UserSlice::new(UserPtr::from_addr(arg.buf as usize), p.len() + 1).writer();
    w.write_slice(p)?;
    w.write_slice(&[0])?;
    Ok(())
}

/// What a snapshot tree query answers besides its nodes: the tree, and how
/// many nodes it has and were returned.
struct SnapshotTreeReply {
    tree:  SnapshotTree,
    nr:    u32,
    total: u32,
}

/*
 * BCH_IOCTL_SNAPSHOT_TREE and _v2: the nodes of snapshot tree @tree_id - 0
 * for the tree of @subvol, the file's; another is an admin's to ask - that
 * aren't deleted, each with its accounting summed over the snapshotted
 * btrees - memory's, current without a write buffer flush. @size of them
 * are returned, @node_size bytes of each, at nodes(i): a v1 node is a
 * prefix of a v2's. ERANGE if there were more, the reply written
 * regardless.
 */
fn snapshot_tree(fs: &Fs, subvol: u32, tree_id: u32, size: u32, node_size: usize,
                 nodes: impl Fn(u32) -> UserSlice,
                 put: impl FnOnce(&SnapshotTreeReply) -> Result<(), BchError>) -> Result<(), BchError> {
    if tree_id != 0 && !capable(Capability::SysAdmin) {
        return fs.throw(Errcode::EPERM_non_admin);
    }

    let (tree_id, tree) = {
        let trans = btree_trans!(fs);
        trans.lockrestart_do(|t| {
            let tree_id = if tree_id != 0 {
                tree_id
            } else {
                match fs.snapshots.tree(subvolume::find_not_deleted(t, subvol)?.snapshot.get()) {
                    0  => return fs.throw(Errcode::ENOENT_snapshot_tree_of_subvol),
                    id => id,
                }
            };
            Ok((tree_id, snapshot::tree_lookup(t, tree_id)?))
        })?
    };

    let mut r = SnapshotTreeReply { tree, nr: 0, total: 0 };
    {
        let trans = btree_trans!(fs);
        let mut iter = BtreeIter::new(&trans, Btree::snapshots, bkey::POS_MIN,
                                      BtreeIterFlags::PREFETCH);
        iter.for_each(&trans, |t, _, k| {
            let Some(s) = snapshot::val(k) else { return Ok(()) };
            if s.tree() != tree_id || s.state_compat() == SnapshotState::deleted {
                return Ok(());
            }

            let id = k.k.p.offset as u32;
            let mut node = IoctlSnapshotNodeV2 {
                id,
                parent:   s.parent(),
                children: s.children(),
                subvol:   s.subvol(),
                flags:    s.flags.into_bits().get(),
                ..Default::default()
            };
            // summed as C did, wrapping: a corrupt counter is a wrong answer, not a panic
            for (_, v) in accounting::snapshot_btrees(fs, id) {
                node.nr_keys   = node.nr_keys.wrapping_add(v.keys.0 as u64);
                node.key_bytes = node.key_bytes.wrapping_add(v.key_bytes.0 as u64);
                node.sectors   = node.sectors.wrapping_add(v.sectors.0 as u64);
            }

            r.total += 1;
            if r.nr < size {
                t.unlock();
                nodes(r.nr).writer().write_slice(&plain_bytes(&node)[..node_size])?;
                r.nr += 1;
            }
            Ok(())
        })?;
    }

    put(&r)?;
    if size != 0 && size < r.total {
        return fs.throw(Errcode::ERANGE_snapshot_tree_buf);
    }
    Ok(())
}

/// BCH_IOCTL_SNAPSHOT_TREE's: see snapshot_tree().
pub fn snapshot_tree_v1(fs: &Fs, subvol: u32, user: UserArg<IoctlSnapshotTreeQuery>)
    -> Result<(), BchError>
{
    type Q = IoctlSnapshotTreeQuery;
    const NODE: usize = size_of::<IoctlSnapshotNode>();

    let arg = user.read()?;
    if arg.pad != 0 {
        return fs.throw(Errcode::EINVAL_snapshot_tree_query_pad);
    }

    snapshot_tree(fs, subvol, arg.tree_id, arg.nr, NODE,
        |i| user.bytes_at(offset_of!(Q, nodes) + i as usize * NODE, NODE),
        |r| {
            user.write_at(offset_of!(Q, master_subvol), &r.tree.master_subvol.get())?;
            user.write_at(offset_of!(Q, root_snapshot), &r.tree.root_snapshot.get())?;
            user.write_at(offset_of!(Q, nr), &r.nr)?;
            Ok(user.write_at(offset_of!(Q, total), &r.total)?)
        })
}

/// BCH_IOCTL_SNAPSHOT_TREE_v2's: see snapshot_tree().
/// The node size is negotiated: the smaller of the caller's and ours, and
/// ours returned first.
pub fn snapshot_tree_v2(fs: &Fs, subvol: u32, user: UserArg<IoctlSnapshotTreeQueryV2>)
    -> Result<(), BchError>
{
    type Q = IoctlSnapshotTreeQueryV2;
    const NODE: usize = size_of::<IoctlSnapshotNodeV2>();

    let arg = user.read()?;
    // a caller that doesn't say its node size can't be given nodes: we'd
    // have to guess its stride
    if arg.node_size == 0 {
        return fs.throw(Errcode::EINVAL_snapshot_tree_query_pad);
    }
    let node_size = (arg.node_size as usize).min(NODE);
    user.write_at(offset_of!(Q, node_size), &(NODE as u32))?;

    snapshot_tree(fs, subvol, arg.tree_id, arg.nr, node_size,
        |i| user.bytes_at(offset_of!(Q, nodes) + i as usize * node_size, node_size),
        |r| {
            user.write_at(offset_of!(Q, master_subvol), &r.tree.master_subvol.get())?;
            user.write_at(offset_of!(Q, root_snapshot), &r.tree.root_snapshot.get())?;
            user.write_at(offset_of!(Q, nr), &r.nr)?;
            Ok(user.write_at(offset_of!(Q, total), &r.total)?)
        })
}

/*
 * A file's reflinked data, and its poisoned extents: walks over the file's
 * extents, in its subvolume's snapshot, that update keys and commit each.
 *
 * Each commit has a disk reservation, released before the next key so it
 * can't accumulate across the range: what a commit allocates isn't new
 * data, but the reconcile trigger may pad a key with invalid-device
 * pointers - raising its replica count, or restoring its accounted
 * durability - and charges extra_disk_res for them.
 *
 * A reflink_p's options are its file's, and with may_update_options set
 * they're propagated to the indirect extents it points at: a loop over the
 * reflink btree of its own, run with ignore_restarts() once the reflink_p's
 * key is done.
 */

/// Bring the indirect extents in @range of the reflink btree in line with
/// @opts: their reconcile state, each commit its own.
fn propagate_to_reflink_v(fs: &Fs, trans: &BtreeTrans<'_>, opts: &IoOpts, range: Range<u64>)
    -> Result<(), BchError>
{
    let res = DiskReservation::new(fs);
    let flags = BtreeIterFlags::INTENT | BtreeIterFlags::NOT_EXTENTS;
    let mut iter = BtreeIter::new(trans, Btree::reflink, bkey::pos(0, range.start), flags);
    iter.for_each_max_commit(trans, bkey::SPOS_MAX, flags, Some(&res), CommitFlags::NO_ENOSPC, |t, iter, k| {
        res.put();
        if k.k.start_pos() >= bkey::pos(0, range.end) {
            return Err(Errcode::fc_break.into());
        }
        update_reconcile_opts(t, None, opts, iter, 0, k,
                              SetNeedsReconcileCtx::SET_NEEDS_RECONCILE_opt_change)
    })
}

/// BCHFS_IOC_SET_REFLINK_P_MAY_UPDATE_OPTS's: set may_update_options on
/// @inum's reflink_ps, an admin's to do, and propagate their options.
pub fn reflink_p_set_may_update_opts(fs: &Fs, inum: SubvolInum) -> Result<(), BchError> {
    if !capable(Capability::SysAdmin) {
        return fs.throw(Errcode::EPERM_non_admin);
    }
    fs.request_incompat_feature(MetadataVersion::reflink_p_may_update_opts)?;

    let trans = btree_trans!(fs);
    let res = DiskReservation::new(fs);
    let flags = BtreeIterFlags::INTENT | BtreeIterFlags::TRIM;
    let mut iter = BtreeIter::new(&trans, Btree::extents, bkey::pos(inum.inum, 0), flags);
    subvolume::for_each_in_subvolume_max_in_trans(&trans, &mut iter, bkey::pos(inum.inum, u64::MAX),
                                                  inum.subvol, flags, |t, iter, k| {
        res.put();
        let Some(p) = k.arm::<ReflinkP>() else { return Ok(()) };
        if p.v().may_update_options() {
            return Ok(());
        }

        // before the commit: it's the key's last use
        let (opts, range) = (get_io_opts(t, None, k)?, p.refd());

        t.bkey_make_mut(iter, p, UpdateTriggerFlags::empty(),
                        |n| Ok(n.v_mut().set_may_update_options(true)))?;
        t.commit(Some(&res), CommitFlags::NO_ENOSPC)?;

        t.ignore_restarts(|trans| propagate_to_reflink_v(fs, trans, &opts, range))
    })
}

/// BCHFS_IOC_PROPAGATE_REFLINK_P_OPTS's: propagate the options of @inum's
/// reflink_ps - all of them, which may update. A reflink_p that may not is
/// skipped for an admin, and an error otherwise.
pub fn reflink_p_propagate_opts(fs: &Fs, inum: SubvolInum) -> Result<(), BchError> {
    let trans = btree_trans!(fs);
    let flags = BtreeIterFlags::TRIM;
    let mut iter = BtreeIter::new(&trans, Btree::extents, bkey::pos(inum.inum, 0), flags);
    subvolume::for_each_in_subvolume_max_in_trans(&trans, &mut iter, bkey::pos(inum.inum, u64::MAX),
                                                  inum.subvol, flags, |t, _, k| {
        let Some(p) = k.arm::<ReflinkP>() else { return Ok(()) };
        if !p.v().may_update_options() {
            return if capable(Capability::SysAdmin) {
                Ok(())
            } else {
                fs.throw(Errcode::reflink_p_may_update_options_unset)
            };
        }

        let (opts, range) = (get_io_opts(t, None, k)?, p.refd());
        t.ignore_restarts(|trans| propagate_to_reflink_v(fs, trans, &opts, range))
    })
}

/// Clear @k's poison flag, if it's poisoned: an update at @iter.
fn unpoison_extent(t: &TransAttempt<'_, '_>, iter: &BtreeIter<'_>, k: BkeySC<'_>) -> Result<(), BchError> {
    let fs = t.fs();
    let Some(k) = k.arm::<PtrsMut>() else { return Ok(()) };
    let flags = k.extent_flags(fs);
    if !flags.contains(ExtentFlags::poisoned) {
        return Ok(());
    }
    fs.request_incompat_feature(MetadataVersion::extent_flags)?;

    // room for a flags entry, if it has none
    let room = (usize::from(k.k.u64s) + size_of::<ExtentFlagsEntry>() / size_of::<u64>()) * size_of::<u64>();
    let mut n = t.bkey_reassemble_room(k, room)?;
    n.extent_flags_set(fs, flags - ExtentFlags::poisoned).expect("room for a flags entry: reassembled with it");
    t.update(iter, n, UpdateTriggerFlags::empty())
}

/// unpoison_extent() each indirect extent reflink_p @p maps.
fn unpoison_reflink(t: &TransAttempt<'_, '_>, p: BkeySC<'_, ReflinkP>) -> Result<(), BchError> {
    let live = p.live();
    let mut iter = BtreeIter::new(t, Btree::reflink, bkey::pos(0, live.start), BtreeIterFlags::INTENT);
    iter.for_each_norestart(t, |iter, k| {
        if k.k.start_pos() >= bkey::pos(0, live.end) {
            return Ok(ControlFlow::Break(()));
        }
        unpoison_extent(t, iter, k)?;
        Ok(ControlFlow::Continue(()))
    })
}

/// BCHFS_IOC_UNPOISON's: clear the poison flag on @inum's extents in a
/// range, and the indirect extents its reflink_ps there map. @owner, whether
/// the caller owns the file - the VFS's to say - is asked once the
/// argument's checked. no_enospc: it's a recovery path, and a full
/// filesystem mustn't be why the owner can't get at data that's still
/// there.
pub fn unpoison(fs: &Fs, inum: SubvolInum, owner: impl FnOnce() -> bool, arg: IoctlUnpoison)
    -> Result<(), BchError>
{
    if arg.flags != 0 || arg.pad != 0 {
        return fs.throw(Errcode::EINVAL_unpoison_args);
    }
    if arg.len == 0 {
        return Ok(());
    }
    if !owner() {
        return fs.throw(Errcode::EPERM_non_admin_or_owner);
    }

    let start = bkey::pos(inum.inum, arg.offset >> 9);
    let end   = bkey::pos(inum.inum, arg.offset.wrapping_add(arg.len) >> 9);

    let trans = btree_trans!(fs);
    let res = DiskReservation::new(fs);
    let mut iter = BtreeIter::new(&trans, Btree::extents, start, BtreeIterFlags::INTENT);
    subvolume::for_each_in_subvolume_max_in_trans(&trans, &mut iter, end, inum.subvol,
                                                  BtreeIterFlags::INTENT, |t, iter, k| {
        res.put();
        match k.arm::<ReflinkP>() {
            Some(p) => unpoison_reflink(t, p)?,
            None    => unpoison_extent(t, iter, k)?,
        }
        t.commit(Some(&res), CommitFlags::NO_ENOSPC)
    })
}

/*
 * BCHFS_IOC_SUBVOL_DIFF and BCHFS_IOC_EXTENT_DIFF:
 * Non-privileged incremental change enumeration for sync engines (zero on-disk
 * format changes).
 */

fn inode_mtime_ns(fs: &Fs, bi: &InodeUnpacked) -> i64 {
    let ts = fs.time_to_timespec(bi.bi_mtime as i64);
    (ts.tv_sec as i64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as i64)
}

fn verify_old_snapshot<A>(
    t: &TransAttempt<'_, '_>,
    cur_snap: u32,
    old_subvol: u32,
    check_access: &mut A,
) -> Result<(u32, u64), BchError>
where
    A: FnMut(&TransAttempt<'_, '_>, SubvolInum) -> Result<(), BchError>,
{
    let fs = t.fs();
    let Some(old_sv) = subvolume::find_live(t, old_subvol).found()? else {
        return Err(Errno::ENOENT.into());
    };
    let old_snap = old_sv.snapshot();
    if fs.snapshots.tree(cur_snap) != fs.snapshots.tree(old_snap) {
        return Err(Errno::EINVAL.into());
    }
    let old_root = SubvolInum { subvol: old_subvol, inum: old_sv.inode.get() };
    check_access(t, old_root)?;
    Ok((old_snap, old_sv.inode.get()))
}

enum SubvolDiffStep {
    Done,
    Yield(u64),
    Found {
        inum:    u64,
        cur_bi:  Option<InodeUnpacked>,
        old_bi:  Option<InodeUnpacked>,
    },
}

/// BCHFS_IOC_SUBVOL_DIFF: enumerate modified / created / deleted / renamed
/// entries under @dir since @since_journal_seq and/or relative to
/// @old_snapshot_subvol.
///
/// @visible resolves an entry's relative path from @root_dir if the caller may
/// traverse to it (@opened = true when @root_dir is the opened dirfd).
pub fn subvol_diff<V, A>(
    fs: &Fs,
    dir: SubvolInum,
    is_dir: bool,
    mut visible: V,
    mut check_old_access: A,
    user: UserArg<IoctlSubvolDiff>,
) -> Result<(), BchError>
where
    V: FnMut(&TransAttempt<'_, '_>, SubvolInum, SubvolInum, bool, &mut Printbuf)
        -> Result<Option<DType>, BchError>,
    A: FnMut(&TransAttempt<'_, '_>, SubvolInum) -> Result<(), BchError>,
{
    type Q = IoctlSubvolDiff;
    if !is_dir {
        return Err(Errno::ENOTDIR.into());
    }

    let arg = user.read()?;
    let Some(flags) = arg.flags.known().filter(|_| arg.used == 0 && (arg.buf != 0 || arg.buf_size == 0)) else {
        return Err(Errno::EINVAL.into());
    };

    let raw_seq = fs.journal_cur_seq();
    let flushed_seq = fs.journal.lock.flushed_seq_ondisk.get();
    let cur_journal_seq = if flushed_seq >= raw_seq {
        raw_seq
    } else {
        raw_seq.saturating_sub(1)
    };
    let trans = btree_trans!(fs);
    let (cur_snap, old_snap) = trans.lockrestart_do(|t| {
        let cur_snap = subvolume::lookup_live(t, dir.subvol)?.snapshot();
        let old_snap = if arg.old_snapshot_subvol != 0 {
            let (s, _) = verify_old_snapshot(t, cur_snap, arg.old_snapshot_subvol, &mut check_old_access)?;
            Some(s)
        } else {
            None
        };
        Ok((cur_snap, old_snap))
    })?;

    let old_dir = SubvolInum { subvol: arg.old_snapshot_subvol, inum: dir.inum };
    let mut out = Entries::new(arg.buf, arg.buf_size);
    let mut path = Printbuf::new();
    let mut cursor = arg.cursor_inum;

    const BATCH_INODES: usize = 4096;

    'outer: loop {
        let step = trans.lockrestart_do(|t| -> Result<SubvolDiffStep, BchError> {
            let mut iter = BtreeIter::new(t, Btree::inodes, bkey::spos(0, cursor, 0),
                                          BtreeIterFlags::PREFETCH | BtreeIterFlags::ALL_SNAPSHOTS);
            let mut cur_inum: Option<u64> = None;
            // (snapshot_id, unpacked_if_inode)
            let mut cur_vis: Option<(u32, Option<InodeUnpacked>)> = None;
            let mut old_vis: Option<(u32, Option<InodeUnpacked>)> = None;
            let mut inodes_seen: usize = 0;

            let finish_inum = |inum: u64,
                               cur_vis: Option<(u32, Option<InodeUnpacked>)>,
                               old_vis: Option<(u32, Option<InodeUnpacked>)>| -> Option<SubvolDiffStep> {
                match old_snap {
                    None => {
                        let (_, Some(bi)) = cur_vis? else { return None };
                        if bi.flag(InodeFlags::unlinked) {
                            return None;
                        }
                        if arg.since_journal_seq != 0 && bi.bi_journal_seq <= arg.since_journal_seq {
                            return None;
                        }
                        if flags.contains(SubvolDiffFlags::REGULAR_ONLY) && !bi.bi_mode.is_reg() {
                            return None;
                        }
                        Some(SubvolDiffStep::Found { inum, cur_bi: Some(bi), old_bi: None })
                    }
                    Some(_) => {
                        // Fast skip: both snapshots resolve to the exact same key!
                        if cur_vis.as_ref().map(|x| x.0) == old_vis.as_ref().map(|x| x.0) {
                            return None;
                        }
                        let cur_bi = cur_vis.and_then(|(_, bi)| bi).filter(|bi| !bi.flag(InodeFlags::unlinked));
                        let old_bi = old_vis.and_then(|(_, bi)| bi).filter(|bi| !bi.flag(InodeFlags::unlinked));
                        if cur_bi.is_none() && old_bi.is_none() {
                            return None;
                        }
                        Some(SubvolDiffStep::Found { inum, cur_bi, old_bi })
                    }
                }
            };

            let mut result = SubvolDiffStep::Done;
            iter.for_each_norestart(t, |_, k| {
                let inum = k.k.p.offset;
                if let Some(prev) = cur_inum {
                    if inum != prev {
                        if let Some(found) = finish_inum(prev, cur_vis.take(), old_vis.take()) {
                            result = found;
                            return Ok(ControlFlow::Break(()));
                        }
                        inodes_seen += 1;
                        if inodes_seen >= BATCH_INODES {
                            result = SubvolDiffStep::Yield(inum);
                            return Ok(ControlFlow::Break(()));
                        }
                        cur_inum = Some(inum);
                    }
                } else {
                    cur_inum = Some(inum);
                }

                let snap = k.k.p.snapshot;
                let need_cur = cur_vis.is_none() && snapshot::is_ancestor(t, cur_snap, snap);
                let need_old = old_snap.is_some_and(|os| old_vis.is_none() && snapshot::is_ancestor(t, os, snap));

                if need_cur || need_old {
                    // Only unpack when snapshots actually diverge or in journal_seq mode!
                    let unpacked = if need_cur && need_old {
                        // Exact same snapshot key is visible in both: skip unpack completely!
                        None
                    } else if let Some(ik) = k.arm::<Inodes>() {
                        Some(inode::unpack(fs, ik))
                    } else {
                        None
                    };
                    if need_cur {
                        cur_vis = Some((snap, unpacked));
                    }
                    if need_old {
                        old_vis = Some((snap, unpacked));
                    }
                }
                Ok(ControlFlow::Continue(()))
            })?;

            if matches!(result, SubvolDiffStep::Done) {
                if let Some(prev) = cur_inum {
                    if let Some(found) = finish_inum(prev, cur_vis.take(), old_vis.take()) {
                        result = found;
                    }
                }
            }
            Ok(result)
        })?;

        match step {
            SubvolDiffStep::Done => break 'outer,
            SubvolDiffStep::Yield(next_inum) => {
                cursor = next_inum;
                continue 'outer;
            }
            SubvolDiffStep::Found { inum, cur_bi, old_bi } => {
                let mut emitted_full = false;
                trans.lockrestart_do(|t| -> Result<(), BchError> {
                    path.reset();
                    let emit_entry = |t: &TransAttempt<'_, '_>,
                                      out: &mut Entries,
                                      path_bytes: &[u8],
                                      change_mask: u32,
                                      bi: &InodeUnpacked,
                                      d_type: DType| -> Result<bool, BchError> {
                        let mtime_ns = inode_mtime_ns(fs, bi);
                        out.emit(t, path_bytes, |reclen| IoctlSubvolDiffEntryHead {
                            reclen,
                            change_mask,
                            inum,
                            bi_journal_seq: bi.bi_journal_seq,
                            bi_version:     bi.bi_version,
                            bi_size:        bi.bi_size,
                            bi_mtime_ns:    mtime_ns,
                            bi_mode:        u32::from(bi.bi_mode.0),
                            d_type:         d_type.0,
                            ..Default::default()
                        })
                    };

                    match (old_snap, cur_bi, old_bi) {
                        (None, Some(bi), _) => {
                            if let Some(dt) = visible(t, SubvolInum { subvol: dir.subvol, inum }, dir, true, &mut path)? {
                                if !emit_entry(t, &mut out, path.as_bytes(), SUBVOL_DIFF_CHANGE_MODIFIED, &bi, dt)? {
                                    emitted_full = true;
                                }
                            }
                        }
                        (Some(_), Some(c), None) => {
                            if (arg.since_journal_seq == 0 || c.bi_journal_seq > arg.since_journal_seq) &&
                               (!flags.contains(SubvolDiffFlags::REGULAR_ONLY) || c.bi_mode.is_reg())
                            {
                                if let Some(dt) = visible(t, SubvolInum { subvol: dir.subvol, inum }, dir, true, &mut path)? {
                                    if !emit_entry(t, &mut out, path.as_bytes(), SUBVOL_DIFF_CHANGE_CREATED, &c, dt)? {
                                        emitted_full = true;
                                    }
                                }
                            }
                        }
                        (Some(_), None, Some(o)) => {
                            if flags.contains(SubvolDiffFlags::INCLUDE_DELETED) &&
                               (!flags.contains(SubvolDiffFlags::REGULAR_ONLY) || o.bi_mode.is_reg())
                            {
                                if let Some(dt) = visible(t, SubvolInum { subvol: arg.old_snapshot_subvol, inum }, old_dir, false, &mut path)? {
                                    if !emit_entry(t, &mut out, path.as_bytes(), SUBVOL_DIFF_CHANGE_DELETED, &o, dt)? {
                                        emitted_full = true;
                                    }
                                }
                            }
                        }
                        (Some(_), Some(c), Some(o)) => {
                            if let Some(dt) = visible(t, SubvolInum { subvol: dir.subvol, inum }, dir, true, &mut path)? {
                                if (arg.since_journal_seq == 0 || c.bi_journal_seq > arg.since_journal_seq) &&
                                   (!flags.contains(SubvolDiffFlags::REGULAR_ONLY) || c.bi_mode.is_reg())
                                {
                                    let mut mask = 0u32;
                                    if c.bi_dir != o.bi_dir || c.bi_dir_offset != o.bi_dir_offset {
                                        let mut old_path = Printbuf::new();
                                        if visible(t, SubvolInum { subvol: arg.old_snapshot_subvol, inum }, old_dir, false, &mut old_path)?.is_some() {
                                            mask |= SUBVOL_DIFF_CHANGE_RENAMED;
                                        } else {
                                            mask |= SUBVOL_DIFF_CHANGE_CREATED;
                                        }
                                    }
                                    if c.bi_size != o.bi_size || c.bi_sectors != o.bi_sectors ||
                                       c.bi_mtime != o.bi_mtime || c.bi_version != o.bi_version {
                                        mask |= SUBVOL_DIFF_CHANGE_MODIFIED;
                                    }
                                    if c.bi_mode != o.bi_mode || c.bi_uid != o.bi_uid ||
                                       c.bi_gid != o.bi_gid || c.bi_ctime != o.bi_ctime ||
                                       c.flags() != o.flags() {
                                        mask |= SUBVOL_DIFF_CHANGE_META_CHANGED;
                                    }
                                    if mask == 0 {
                                        mask = SUBVOL_DIFF_CHANGE_META_CHANGED;
                                    }
                                    if !emit_entry(t, &mut out, path.as_bytes(), mask, &c, dt)? {
                                        emitted_full = true;
                                    }
                                }
                            } else if flags.contains(SubvolDiffFlags::INCLUDE_DELETED) &&
                                      (c.bi_dir != o.bi_dir || c.bi_dir_offset != o.bi_dir_offset) &&
                                      (!flags.contains(SubvolDiffFlags::REGULAR_ONLY) || o.bi_mode.is_reg())
                            {
                                path.reset();
                                if let Some(dt) = visible(t, SubvolInum { subvol: arg.old_snapshot_subvol, inum }, old_dir, false, &mut path)? {
                                    if !emit_entry(t, &mut out, path.as_bytes(), SUBVOL_DIFF_CHANGE_DELETED, &o, dt)? {
                                        emitted_full = true;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    Ok(())
                })?;

                if emitted_full {
                    cursor = inum;
                    break 'outer;
                }
                if inum == u64::MAX {
                    cursor = u64::MAX;
                    break 'outer;
                }
                cursor = inum + 1;
            }
        }
    }

    out.check_room()?;
    user.write_at(offset_of!(Q, cursor_inum), &cursor)?;
    user.write_at(offset_of!(Q, cur_journal_seq), &cur_journal_seq)?;
    Ok(user.write_at(offset_of!(Q, used), &out.used)?)
}

/// Output writer for fixed-size IoctlExtentDiffRange elements, with optional
/// coalescing of contiguous ranges of identical kind.
struct ExtentRanges {
    buf:      u64,
    size:     u32,
    used:     u32,
    full:     bool,
    coalesce: bool,
    pending:  Option<IoctlExtentDiffRange>,
}

impl ExtentRanges {
    fn new(buf: u64, size: u32, coalesce: bool) -> Self {
        Self { buf, size, used: 0, full: false, coalesce, pending: None }
    }

    fn write_one(&mut self, r: &IoctlExtentDiffRange) -> Result<bool, BchError> {
        let elem = size_of::<IoctlExtentDiffRange>();
        if self.used as usize + elem > self.size as usize {
            self.full = true;
            return Ok(false);
        }
        let at = UserPtr::from_addr((self.buf as usize).wrapping_add(self.used as usize));
        UserSlice::new(at, elem).writer().write_slice(plain_bytes(r))?;
        self.used += elem as u32;
        Ok(true)
    }

    /// Push a range (must be called with btree transaction unlocked).
    /// Returns Ok(false) if buffer is full (the range was NOT consumed).
    fn push(&mut self, r: IoctlExtentDiffRange) -> Result<bool, BchError> {
        if self.coalesce {
            if let Some(ref mut p) = self.pending {
                if p.kind == r.kind && p.offset.checked_add(p.len) == Some(r.offset) {
                    p.len = p.len.saturating_add(r.len);
                    if (r.bversion_hi, r.bversion_lo) > (p.bversion_hi, p.bversion_lo) {
                        p.bversion_hi = r.bversion_hi;
                        p.bversion_lo = r.bversion_lo;
                    }
                    p.csum_type = 0;
                    p.csum_lo = 0;
                    p.csum_hi = 0;
                    return Ok(true);
                }
                let to_write = *p;
                if !self.write_one(&to_write)? {
                    return Ok(false);
                }
            }
            self.pending = Some(r);
            return Ok(true);
        }
        self.write_one(&r)
    }

    fn flush(&mut self) -> Result<bool, BchError> {
        if let Some(p) = self.pending {
            if !self.write_one(&p)? {
                return Ok(false);
            }
            self.pending = None;
        }
        Ok(true)
    }

    fn check_room(&self) -> Result<(), BchError> {
        if self.full && self.used == 0 {
            Err(Errno::ERANGE.into())
        } else {
            Ok(())
        }
    }
}

fn extent_range_from_key(
    fs: &Fs,
    k: BkeySC<'_>,
    seg_start: u64,
    seg_end: u64,
    include_csum: bool,
) -> IoctlExtentDiffRange {
    let kind = if k.is::<Inline>() {
        EXTENT_DIFF_KIND_INLINE
    } else {
        EXTENT_DIFF_KIND_DATA
    };
    let (mut csum_type, mut csum_lo, mut csum_hi) = (0u8, 0u64, 0u64);
    if include_csum {
        if let Some(p) = k.arm::<PtrsMut>() {
            if let Some(d) = p.ptrs_decoded(fs).next() {
                csum_type = d.p.crc.csum_type.get().0 as u8;
                csum_lo = d.p.crc.csum.lo.get();
                csum_hi = d.p.crc.csum.hi.get();
            }
        }
    }
    IoctlExtentDiffRange {
        offset:      seg_start << 9,
        len:         (seg_end - seg_start) << 9,
        bversion_lo: k.k.bversion.lo,
        bversion_hi: k.k.bversion.hi,
        kind,
        csum_type,
        pad:         0,
        csum_lo,
        csum_hi,
    }
}

/// BCHFS_IOC_EXTENT_DIFF: return changed byte ranges of regular file @inum
/// relative to @old_snapshot_subvol or @since_bversion.
pub fn extent_diff<D, A>(
    fs: &Fs,
    inum: SubvolInum,
    mut pagecache_dirty: D,
    mut check_old_access: A,
    user: UserArg<IoctlExtentDiff>,
) -> Result<(), BchError>
where
    D: FnMut(&TransAttempt<'_, '_>, u64, u64) -> Result<Range<u64>, BchError>,
    A: FnMut(&TransAttempt<'_, '_>, SubvolInum) -> Result<(), BchError>,
{
    type Q = IoctlExtentDiff;
    let arg = user.read()?;
    let Some(flags) = arg.flags.known().filter(|_| {
        arg.used == 0 && arg.start_offset <= arg.end_offset && (arg.buf != 0 || arg.buf_size == 0)
    }) else {
        return Err(Errno::EINVAL.into());
    };

    let cur_bversion_lo = fs.key_version.load(core::sync::atomic::Ordering::Relaxed).max(0) as u64;
    let cur_bversion_hi = 0u32;

    let trans = btree_trans!(fs);
    let (cur_snap, old_snap) = trans.lockrestart_do(|t| {
        let cur_snap = subvolume::lookup_live(t, inum.subvol)?.snapshot();
        let old_snap = if arg.old_snapshot_subvol != 0 {
            let (s, _) = verify_old_snapshot(t, cur_snap, arg.old_snapshot_subvol, &mut check_old_access)?;
            Some(s)
        } else {
            None
        };
        Ok((cur_snap, old_snap))
    })?;

    let mut cur_sec = arg.start_offset >> 9;
    let end_sec = if arg.end_offset == u64::MAX {
        u64::MAX
    } else {
        arg.end_offset.div_ceil(512)
    };

    let include_csum = flags.contains(ExtentDiffFlags::INCLUDE_CSUM);
    let check_dirty = !flags.contains(ExtentDiffFlags::SYNC);
    let mut out = ExtentRanges::new(arg.buf, arg.buf_size, flags.contains(ExtentDiffFlags::COALESCE));
    let since_ver = (arg.since_bversion_hi, arg.since_bversion_lo);

    while cur_sec < end_sec {
        let next: Option<(u64, Option<IoctlExtentDiffRange>)> = trans.lockrestart_do(|t| {
            let mut iter_cur = BtreeIter::new(t, Btree::extents,
                                              bkey::spos(inum.inum, cur_sec, cur_snap),
                                              BtreeIterFlags::TRIM);
            let k_cur = iter_cur.peek_max(t, bkey::pos(inum.inum, end_sec))?;

            if let Some(old_s) = old_snap {
                let mut iter_old = BtreeIter::new(t, Btree::extents,
                                                  bkey::spos(inum.inum, cur_sec, old_s),
                                                  BtreeIterFlags::TRIM);
                let k_old = iter_old.peek_max(t, bkey::pos(inum.inum, end_sec))?;

                let btree_next = match (k_cur, k_old) {
                    (Some(c), Some(o)) => c.k.start_offset().min(o.k.start_offset()).max(cur_sec),
                    (Some(c), None)    => c.k.start_offset().max(cur_sec),
                    (None, Some(o))    => o.k.start_offset().max(cur_sec),
                    (None, None)       => end_sec,
                };

                if check_dirty {
                    let dirty_limit = btree_next.min(end_sec);
                    if cur_sec < dirty_limit {
                        let d = pagecache_dirty(t, cur_sec, dirty_limit)?;
                        if !d.is_empty() {
                            return Ok(Some((d.end, Some(IoctlExtentDiffRange {
                                offset: d.start << 9,
                                len:    (d.end - d.start) << 9,
                                kind:   EXTENT_DIFF_KIND_DELALLOC,
                                ..Default::default()
                            }))));
                        }
                    }
                }

                if k_cur.is_none() && k_old.is_none() {
                    return Ok(None);
                }

                let seg_start = btree_next;
                let c_here = k_cur.filter(|k| k.k.start_offset() <= seg_start);
                let o_here = k_old.filter(|k| k.k.start_offset() <= seg_start);

                let mut seg_end = end_sec;
                if let Some(c) = c_here {
                    seg_end = seg_end.min(c.k.p.offset);
                } else if let Some(c) = k_cur {
                    seg_end = seg_end.min(c.k.start_offset());
                }
                if let Some(o) = o_here {
                    seg_end = seg_end.min(o.k.p.offset);
                } else if let Some(o) = k_old {
                    seg_end = seg_end.min(o.k.start_offset());
                }

                if check_dirty && seg_start < seg_end {
                    let d = pagecache_dirty(t, seg_start, seg_end)?;
                    if !d.is_empty() && d.start == seg_start {
                        return Ok(Some((d.end, Some(IoctlExtentDiffRange {
                            offset: d.start << 9,
                            len:    (d.end - d.start) << 9,
                            kind:   EXTENT_DIFF_KIND_DELALLOC,
                            ..Default::default()
                        }))));
                    } else if !d.is_empty() {
                        seg_end = seg_end.min(d.start);
                    }
                }

                let range = match (c_here, o_here) {
                    (Some(c), Some(o)) if c.k.p.snapshot == o.k.p.snapshot => None,
                    (Some(c), _) => Some(extent_range_from_key(fs, c, seg_start, seg_end, include_csum)),
                    (None, Some(_)) => Some(IoctlExtentDiffRange {
                        offset: seg_start << 9,
                        len:    (seg_end - seg_start) << 9,
                        kind:   EXTENT_DIFF_KIND_HOLE,
                        ..Default::default()
                    }),
                    (None, None) => None,
                };
                Ok(Some((seg_end, range)))
            } else {
                // since_bversion mode
                let btree_next = k_cur.map_or(end_sec, |c| c.k.start_offset().max(cur_sec));
                if check_dirty && cur_sec < btree_next {
                    let d = pagecache_dirty(t, cur_sec, btree_next)?;
                    if !d.is_empty() {
                        return Ok(Some((d.end, Some(IoctlExtentDiffRange {
                            offset: d.start << 9,
                            len:    (d.end - d.start) << 9,
                            kind:   EXTENT_DIFF_KIND_DELALLOC,
                            ..Default::default()
                        }))));
                    }
                }

                let Some(c) = k_cur else {
                    return Ok(None);
                };

                let seg_start = c.k.start_offset().max(cur_sec);
                let mut seg_end = c.k.p.offset.min(end_sec);

                if check_dirty && seg_start < seg_end {
                    let d = pagecache_dirty(t, seg_start, seg_end)?;
                    if !d.is_empty() && d.start == seg_start {
                        return Ok(Some((d.end, Some(IoctlExtentDiffRange {
                            offset: d.start << 9,
                            len:    (d.end - d.start) << 9,
                            kind:   EXTENT_DIFF_KIND_DELALLOC,
                            ..Default::default()
                        }))));
                    } else if !d.is_empty() {
                        seg_end = seg_end.min(d.start);
                    }
                }

                let ver = (c.k.bversion.hi, c.k.bversion.lo);
                let matched = since_ver == (0, 0) || ver > since_ver;
                let range = matched.then(|| extent_range_from_key(fs, c, seg_start, seg_end, include_csum));
                Ok(Some((seg_end, range)))
            }
        })?;

        let Some((next_sec, maybe_range)) = next else {
            cur_sec = end_sec;
            break;
        };

        if let Some(r) = maybe_range {
            trans.unlock();
            if !out.push(r)? {
                // Buffer full before pushing r; leave cur_sec at r.offset >> 9
                cur_sec = r.offset >> 9;
                break;
            }
        }
        cur_sec = next_sec;
    }

    trans.unlock();
    if !out.flush()? {
        if let Some(p) = out.pending {
            cur_sec = p.offset >> 9;
        }
    }
    out.check_room()?;

    let out_offset = if cur_sec == u64::MAX || cur_sec >= end_sec {
        arg.end_offset
    } else {
        cur_sec << 9
    };
    user.write_at(offset_of!(Q, cur_bversion_hi), &cur_bversion_hi)?;
    user.write_at(offset_of!(Q, cur_bversion_lo), &cur_bversion_lo)?;
    user.write_at(offset_of!(Q, start_offset), &out_offset)?;
    Ok(user.write_at(offset_of!(Q, used), &out.used)?)
}

/*
 * BCHFS_IOC_JOURNAL_CHANGES: strictly O(delta) persistent journal change feed
 * for a directory subtree (works online and across remount/reboot within the
 * intact on-disk journal window; returns -ESTALE on any gap or overflow).
 */

const JOURNAL_CHANGES_MAX_EVENTS: usize = 262_144;

const TOUCHED_CREATED: u8        = 1 << 0;
const TOUCHED_DATA_MOD: u8       = 1 << 1;
const TOUCHED_META_MOD: u8       = 1 << 2;
const TOUCHED_DIRENT_ADDED: u8   = 1 << 3;
const TOUCHED_DIRENT_REMOVED: u8 = 1 << 4;

#[derive(Clone, Copy)]
struct TouchedInum {
    inum:  u64,
    seq:   u64,
    flags: u8,
}

struct RemovedDirent {
    parent_dir: u64,
    inum:       u64,
    seq:        u64,
    d_type:     DType,
    name:       Vec<u8>,
}

#[derive(Clone, Copy)]
struct DeletedDirHint {
    parent_dir: u64,
    seq:        u64,
}

struct FinalJournalChange {
    change_mask:    u32,
    inum:           u64,
    bi_journal_seq: u64,
    bi_version:     u64,
    bi_size:        u64,
    bi_mtime_ns:    i64,
    bi_mode:        u32,
    d_type:         u8,
    path:           Vec<u8>,
}

fn vec_copy_slice(src: &[u8]) -> Result<Vec<u8>, BchError> {
    let mut v = Vec::with_capacity(src.len())?;
    v.extend_from_slice(src)?;
    Ok(v)
}

fn push_touched(list: &mut Vec<TouchedInum>, inum: u64, seq: u64, flags: u8) -> Result<(), BchError> {
    if inum == 0 {
        return Ok(());
    }
    if list.len() >= JOURNAL_CHANGES_MAX_EVENTS {
        return Err(Errno::ESTALE.into());
    }
    list.push(TouchedInum { inum, seq, flags })?;
    Ok(())
}

/// BCHFS_IOC_JOURNAL_CHANGES: enumerate changes under @dir in
/// (since_journal_seq ..= cur_journal_seq] by scanning only the covering
/// persistent journal entries.
pub fn journal_changes<V, DV>(
    fs: &Fs,
    dir: SubvolInum,
    is_dir: bool,
    mut visible: V,
    mut dir_visible: DV,
    user: UserArg<IoctlJournalChanges>,
) -> Result<(), BchError>
where
    V: FnMut(&TransAttempt<'_, '_>, SubvolInum, SubvolInum, bool, &mut Printbuf)
        -> Result<Option<DType>, BchError>,
    DV: FnMut(&TransAttempt<'_, '_>, SubvolInum, SubvolInum, &mut Printbuf)
        -> Result<bool, BchError>,
{
    type Q = IoctlJournalChanges;
    if !is_dir {
        return Err(Errno::ENOTDIR.into());
    }

    let arg = user.read()?;
    let Some(flags) = arg.flags.known().filter(|_| {
        arg.out_flags == 0 && arg.used == 0 && arg.nr_entries == 0 &&
        arg.pad == 0 && arg.reserved == 0 &&
        (arg.buf != 0 || arg.buf_size == 0)
    }) else {
        return Err(Errno::EINVAL.into());
    };

    if arg.since_journal_seq == 0 {
        return Err(Errno::ESTALE.into());
    }

    let fs_cur_seq = fs.journal_cur_seq();
    let ondisk_seq = fs.journal.lock.seq_ondisk.get()
        .max(fs.journal.lock.flushed_seq_ondisk.get())
        .min(fs_cur_seq);

    let target_seq = if arg.cur_journal_seq != 0 {
        if arg.cur_journal_seq > fs_cur_seq {
            return Err(Errno::EINVAL.into());
        }
        arg.cur_journal_seq
    } else if flags.contains(JournalChangesFlags::NO_FLUSH) ||
              !fs.flags.get(FsFlag::rw) ||
              fs.opts().nochanges.get() {
        ondisk_seq
    } else {
        if fs_cur_seq > arg.since_journal_seq && fs_cur_seq > ondisk_seq {
            fs.journal.flush_seq(fs_cur_seq)?;
        }
        fs_cur_seq
    };

    // Fast path: nothing committed since since_journal_seq (zero disk I/O)
    if arg.since_journal_seq >= target_seq {
        let zero_u64 = 0u64;
        let zero_u32 = 0u32;
        user.write_at(offset_of!(Q, cur_journal_seq), &target_seq)?;
        user.write_at(offset_of!(Q, cursor), &zero_u64)?;
        user.write_at(offset_of!(Q, out_flags), &zero_u32)?;
        user.write_at(offset_of!(Q, used), &zero_u32)?;
        return Ok(user.write_at(offset_of!(Q, nr_entries), &zero_u32)?);
    }

    let trans = btree_trans!(fs);
    let cur_snap = trans.lockrestart_do(|t| Ok(subvolume::lookup_live(t, dir.subvol)?.snapshot()))?;
    trans.unlock();

    let mut touched_raw: Vec<TouchedInum> = Vec::new();
    let mut removed_raw: Vec<RemovedDirent> = Vec::new();
    let mut dir_hints_raw: Vec<DeletedDirHint> = Vec::new();
    let mut overwrite_dirs_raw: Vec<(u64, u64)> = Vec::new(); // (seq, parent_dir)

    journal_scan_seq_range(fs, arg.since_journal_seq + 1, target_seq, |seq, jset| {
        for e in jset.start.iter() {
            if e.u64s() == 0 || e.level != 0 {
                continue;
            }
            let ty = entry_type(e);
            let is_overwrite = match ty {
                JsetEntryType::btree_keys => false,
                JsetEntryType::overwrite  => true,
                _ => continue,
            };
            let Some(btree) = entry_btree_id(e) else { continue };
            if !matches!(btree, Btree::inodes | Btree::dirents | Btree::extents | Btree::xattrs) {
                continue;
            }

            let bytes = e.as_bytes();
            let hdr_len = size_of::<Head<JsetEntry>>();
            if bytes.len() <= hdr_len {
                continue;
            }
            let payload = &bytes[hdr_len..];
            let mut off = 0usize;
            while off + size_of::<Bkey>() <= payload.len() {
                let Some(k) = cast_plain::<Bkey>(&payload[off..off + size_of::<Bkey>()]) else { break };
                let k_bytes = usize::from(k.u64s) * size_of::<u64>();
                if k_bytes < size_of::<Bkey>() || off + k_bytes > payload.len() {
                    break;
                }
                let val = &payload[off + size_of::<Bkey>()..off + k_bytes];
                off += k_bytes;

                if k.p.snapshot != 0 && !fs.snapshots.is_ancestor_by_parents(cur_snap, k.p.snapshot) {
                    continue;
                }

                let ktype = BkeyType(u32::from(k.type_));
                match btree {
                    Btree::inodes => {
                        let inum = k.p.offset;
                        if is_overwrite {
                            if matches!(ktype, BkeyType::deleted | BkeyType::whiteout) {
                                push_touched(&mut touched_raw, inum, seq, TOUCHED_CREATED)?;
                            }
                        } else if matches!(ktype, BkeyType::inode | BkeyType::inode_v2 | BkeyType::inode_v3) {
                            push_touched(&mut touched_raw, inum, seq, TOUCHED_META_MOD)?;
                        }
                    }
                    Btree::extents => {
                        if !is_overwrite {
                            push_touched(&mut touched_raw, k.p.inode, seq, TOUCHED_DATA_MOD)?;
                        }
                    }
                    Btree::xattrs => {
                        if !is_overwrite {
                            push_touched(&mut touched_raw, k.p.inode, seq, TOUCHED_META_MOD)?;
                        }
                    }
                    Btree::dirents => {
                        let parent_dir = k.p.inode;
                        if ktype == BkeyType::dirent && val.len() >= size_of::<Head<DirentRaw>>() {
                            // SAFETY: k and val come from a validated jset payload slice
                            // whose length matches k.u64s * 8 and is 8-byte aligned.
                            let any = unsafe {
                                BkeySC::<AnyVal<Unvalidated>>::from_parts(k, val.as_ptr().cast::<Val>())
                            };
                            if let Some(bsc) = any.arm::<DirentRaw<Unvalidated>>() {
                                let d = bsc.v();
                                let raw_names = RawNames::new(bsc);
                                if let Some(name_bytes) = raw_names.name() {
                                    if !name_bytes.is_empty() {
                                        if let DirentTarget::Inode { inum, d_type } = d.target() {
                                            if is_overwrite {
                                                if removed_raw.len() >= JOURNAL_CHANGES_MAX_EVENTS {
                                                    return Err(Errno::ESTALE.into());
                                                }
                                                removed_raw.push(RemovedDirent {
                                                    parent_dir,
                                                    inum,
                                                    seq,
                                                    d_type,
                                                    name: vec_copy_slice(name_bytes)?,
                                                })?;
                                                if overwrite_dirs_raw.len() < JOURNAL_CHANGES_MAX_EVENTS {
                                                    overwrite_dirs_raw.push((seq, parent_dir))?;
                                                }
                                                push_touched(&mut touched_raw, inum, seq, TOUCHED_DIRENT_REMOVED)?;
                                            } else {
                                                push_touched(&mut touched_raw, inum, seq, TOUCHED_DIRENT_ADDED)?;
                                            }
                                        }
                                    }
                                }
                            }
                        } else if !is_overwrite && matches!(ktype, BkeyType::deleted | BkeyType::whiteout) {
                            if dir_hints_raw.len() >= JOURNAL_CHANGES_MAX_EVENTS {
                                return Err(Errno::ESTALE.into());
                            }
                            dir_hints_raw.push(DeletedDirHint { parent_dir, seq })?;
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    })?;

    // Deduplicate touched_raw by inum, merging flags and keeping max seq
    heapsort_by(&mut touched_raw, |a, b| a.inum.cmp(&b.inum).then(a.seq.cmp(&b.seq)));
    let mut touched: Vec<TouchedInum> = Vec::new();
    for item in touched_raw.iter().copied() {
        if let Some(last) = touched.last_mut() {
            if last.inum == item.inum {
                last.seq = last.seq.max(item.seq);
                last.flags |= item.flags;
                continue;
            }
        }
        touched.push(item)?;
    }
    drop(touched_raw);

    // Deduplicate removed_raw by (parent_dir, name), keeping latest seq
    heapsort_by(&mut removed_raw, |a, b| {
        a.parent_dir.cmp(&b.parent_dir)
            .then_with(|| a.name.as_slice().cmp(b.name.as_slice()))
            .then_with(|| a.seq.cmp(&b.seq))
    });
    let mut removed: Vec<RemovedDirent> = Vec::new();
    for item in removed_raw {
        if let Some(last) = removed.last_mut() {
            if last.parent_dir == item.parent_dir && last.name.as_slice() == item.name.as_slice() {
                if item.seq >= last.seq {
                    last.inum = item.inum;
                    last.seq = item.seq;
                    last.d_type = item.d_type;
                }
                continue;
            }
        }
        removed.push(item)?;
    }

    // Sort overwrite_dirs_raw for O(log n) lookup to avoid redundant DIR_HINTs
    heapsort_by(&mut overwrite_dirs_raw, |a, b| a.cmp(b));

    let regular_only = flags.contains(JournalChangesFlags::REGULAR_ONLY);
    let mut final_changes: Vec<FinalJournalChange> = Vec::new();
    let mut live_inums: Vec<u64> = Vec::new();
    let mut path = Printbuf::new();
    let mut out_flags: u32 = 0;

    // Phase A: Materialize live touched inodes under @dir with VFS permission check
    for ti in touched.iter().copied() {
        let mut entry: Option<FinalJournalChange> = None;
        let mut is_live = false;

        trans.lockrestart_do(|t| -> Result<(), BchError> {
            entry = None;
            is_live = false;
            path.reset();
            let Some(bi) = inode::find_by_inum_snapshot(t, ti.inum, cur_snap, BtreeIterFlags::empty()).found()? else {
                return Ok(());
            };
            if bi.flag(InodeFlags::unlinked) {
                return Ok(());
            }
            is_live = true;
            if regular_only && !bi.bi_mode.is_reg() {
                return Ok(());
            }
            let Some(dt) = visible(t, SubvolInum { subvol: dir.subvol, inum: ti.inum }, dir, true, &mut path)? else {
                return Ok(());
            };

            let mut mask = 0u32;
            if (ti.flags & TOUCHED_CREATED) != 0 {
                mask |= SUBVOL_DIFF_CHANGE_CREATED;
            }
            if (ti.flags & (TOUCHED_DIRENT_ADDED | TOUCHED_DIRENT_REMOVED)) ==
               (TOUCHED_DIRENT_ADDED | TOUCHED_DIRENT_REMOVED) {
                mask |= SUBVOL_DIFF_CHANGE_RENAMED;
            }
            if (ti.flags & TOUCHED_DATA_MOD) != 0 {
                mask |= SUBVOL_DIFF_CHANGE_MODIFIED;
            }
            if (ti.flags & TOUCHED_META_MOD) != 0 && mask == 0 {
                mask |= SUBVOL_DIFF_CHANGE_META_CHANGED;
            } else if (ti.flags & TOUCHED_META_MOD) != 0 && (ti.flags & TOUCHED_DATA_MOD) == 0 && (ti.flags & TOUCHED_CREATED) == 0 {
                mask |= SUBVOL_DIFF_CHANGE_META_CHANGED;
            }
            if mask == 0 {
                mask = SUBVOL_DIFF_CHANGE_MODIFIED;
            }

            entry = Some(FinalJournalChange {
                change_mask:    mask,
                inum:           ti.inum,
                bi_journal_seq: bi.bi_journal_seq.max(ti.seq),
                bi_version:     bi.bi_version,
                bi_size:        bi.bi_size,
                bi_mtime_ns:    inode_mtime_ns(fs, &bi),
                bi_mode:        u32::from(bi.bi_mode.0),
                d_type:         dt.0,
                path:           vec_copy_slice(path.as_bytes())?,
            });
            Ok(())
        })?;

        if is_live {
            live_inums.push(ti.inum)?;
        }
        if let Some(fc) = entry {
            final_changes.push(fc)?;
        }
    }

    // live_inums is sorted because `touched` is sorted by inum
    // Build directory-deletion parent map for recursive `rm -rf` path recovery
    let mut removed_dir_idx: Vec<(u64, usize)> = Vec::new();
    for (i, rd) in removed.iter().enumerate() {
        if rd.d_type == DType::dir {
            removed_dir_idx.push((rd.inum, i))?;
        }
    }
    heapsort_by(&mut removed_dir_idx, |a, b| a.0.cmp(&b.0));

    // Phase B: Materialize removed/moved-out dirents that no longer exist at old path
    for rd in removed.iter() {
        if regular_only && rd.d_type != DType::reg && rd.d_type != DType::unknown {
            continue;
        }

        let mut entry: Option<FinalJournalChange> = None;
        trans.lockrestart_do(|t| -> Result<(), BchError> {
            entry = None;
            path.reset();

            // Check if parent_dir is still live in cur_snap
            let parent_bi = inode::find_by_inum_snapshot(t, rd.parent_dir, cur_snap, BtreeIterFlags::empty()).found()?
                .filter(|bi| !bi.flag(InodeFlags::unlinked));

            let mut suffix_parts: Vec<&[u8]> = Vec::new();
            suffix_parts.push(rd.name.as_slice())?;

            let anc_dir = if let Some(pbi) = parent_bi {
                // Verify (parent_dir, rd.name) does NOT still exist in current btree
                let hash = str_hash::hash_info_init(fs, &pbi)?;
                let mut iter = BtreeIter::uninit(t.trans());
                let still_exists = dirent::lookup_snapshot(
                    t, &mut iter,
                    SubvolInum { subvol: dir.subvol, inum: rd.parent_dir },
                    cur_snap, &hash, OsStr::from_bytes(&rd.name), BtreeIterFlags::empty(),
                ).found()?.is_some();
                if still_exists {
                    return Ok(());
                }
                Some(rd.parent_dir)
            } else {
                // Parent directory itself was deleted (e.g. rm -rf); walk up removed_dir_idx
                let mut cur_parent = rd.parent_dir;
                let mut found_live: Option<u64> = None;
                for _ in 0..64 {
                    let Ok(pos) = removed_dir_idx.binary_search_by_key(&cur_parent, |&(inum, _)| inum) else {
                        break;
                    };
                    let prd = &removed[removed_dir_idx[pos].1];
                    suffix_parts.push(prd.name.as_slice())?;
                    cur_parent = prd.parent_dir;

                    let live = inode::find_by_inum_snapshot(t, cur_parent, cur_snap, BtreeIterFlags::empty()).found()?
                        .is_some_and(|bi| !bi.flag(InodeFlags::unlinked));
                    if live {
                        found_live = Some(cur_parent);
                        break;
                    }
                }
                found_live
            };

            let Some(anc_inum) = anc_dir else {
                return Ok(());
            };
            if !dir_visible(t, SubvolInum { subvol: dir.subvol, inum: anc_inum }, dir, &mut path)? {
                return Ok(());
            }

            let mut full_path: Vec<u8> = Vec::new();
            let prefix = path.as_bytes();
            if !prefix.is_empty() {
                full_path.extend_from_slice(prefix)?;
            }
            for part in suffix_parts.iter().rev() {
                if !full_path.is_empty() {
                    full_path.push(b'/')?;
                }
                full_path.extend_from_slice(part)?;
            }

            let still_live_elsewhere = live_inums.binary_search(&rd.inum).is_ok();
            let mut mask = SUBVOL_DIFF_CHANGE_DELETED;
            if still_live_elsewhere {
                mask |= SUBVOL_DIFF_CHANGE_RENAMED;
            }

            entry = Some(FinalJournalChange {
                change_mask:    mask,
                inum:           rd.inum,
                bi_journal_seq: rd.seq,
                bi_version:     0,
                bi_size:        0,
                bi_mtime_ns:    0,
                bi_mode:        0,
                d_type:         rd.d_type.0,
                path:           full_path,
            });
            Ok(())
        })?;

        if let Some(fc) = entry {
            final_changes.push(fc)?;
        }
    }

    // Phase C: Fallback DIR_HINT when journal_transaction_names=0 (no overwrite dirents)
    if !dir_hints_raw.is_empty() {
        let mut uncovered: Vec<DeletedDirHint> = Vec::new();
        for h in dir_hints_raw.iter().copied() {
            if overwrite_dirs_raw.binary_search(&(h.seq, h.parent_dir)).is_err() {
                uncovered.push(h)?;
            }
        }
        heapsort_by(&mut uncovered, |a, b| a.parent_dir.cmp(&b.parent_dir).then(a.seq.cmp(&b.seq)));
        let mut dedup_hints: Vec<DeletedDirHint> = Vec::new();
        for h in uncovered.iter().copied() {
            if let Some(last) = dedup_hints.last_mut() {
                if last.parent_dir == h.parent_dir {
                    last.seq = last.seq.max(h.seq);
                    continue;
                }
            }
            dedup_hints.push(h)?;
        }
        for h in dedup_hints.iter().copied() {
            let mut entry: Option<FinalJournalChange> = None;
            trans.lockrestart_do(|t| -> Result<(), BchError> {
                entry = None;
                path.reset();
                let live = inode::find_by_inum_snapshot(t, h.parent_dir, cur_snap, BtreeIterFlags::empty()).found()?
                    .is_some_and(|bi| !bi.flag(InodeFlags::unlinked));
                if !live {
                    return Ok(());
                }
                if !dir_visible(t, SubvolInum { subvol: dir.subvol, inum: h.parent_dir }, dir, &mut path)? {
                    return Ok(());
                }
                entry = Some(FinalJournalChange {
                    change_mask:    SUBVOL_DIFF_CHANGE_DELETED | SUBVOL_DIFF_CHANGE_DIR_HINT,
                    inum:           h.parent_dir,
                    bi_journal_seq: h.seq,
                    bi_version:     0,
                    bi_size:        0,
                    bi_mtime_ns:    0,
                    bi_mode:        0,
                    d_type:         DType::dir.0,
                    path:           vec_copy_slice(path.as_bytes())?,
                });
                Ok(())
            })?;
            if let Some(fc) = entry {
                out_flags |= JOURNAL_CHANGES_OUT_TRUNCATED_PATHS;
                final_changes.push(fc)?;
            }
        }
    }

    trans.unlock();

    // Deterministic order for stateless pagination across calls
    heapsort_by(&mut final_changes, |a, b| {
        let a_del = (a.change_mask & SUBVOL_DIFF_CHANGE_DELETED) != 0;
        let b_del = (b.change_mask & SUBVOL_DIFF_CHANGE_DELETED) != 0;
        a_del.cmp(&b_del)
            .then_with(|| a.inum.cmp(&b.inum))
            .then_with(|| a.path.as_slice().cmp(b.path.as_slice()))
    });

    let start_idx = arg.cursor.min(final_changes.len() as u64) as usize;
    let mut out = Entries::new(arg.buf, arg.buf_size);
    let mut emitted = 0u32;

    for fc in &final_changes[start_idx..] {
        let ok = trans.lockrestart_do(|t| {
            out.emit(t, &fc.path, |reclen| IoctlSubvolDiffEntryHead {
                reclen,
                change_mask:    fc.change_mask,
                inum:           fc.inum,
                bi_journal_seq: fc.bi_journal_seq,
                bi_version:     fc.bi_version,
                bi_size:        fc.bi_size,
                bi_mtime_ns:    fc.bi_mtime_ns,
                bi_mode:        fc.bi_mode,
                d_type:         fc.d_type,
                ..Default::default()
            })
        })?;
        if !ok {
            break;
        }
        emitted += 1;
    }

    out.check_room()?;
    let next_cursor = (start_idx + emitted as usize) as u64;
    if (next_cursor as usize) < final_changes.len() {
        out_flags |= JOURNAL_CHANGES_OUT_MORE;
    }

    user.write_at(offset_of!(Q, cur_journal_seq), &target_seq)?;
    user.write_at(offset_of!(Q, cursor), &next_cursor)?;
    user.write_at(offset_of!(Q, out_flags), &out_flags)?;
    user.write_at(offset_of!(Q, used), &out.used)?;
    Ok(user.write_at(offset_of!(Q, nr_entries), &emitted)?)
}
