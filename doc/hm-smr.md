# bcachefs HM-SMR (Zoned Block Device) Verification & Hardware Bring-Up Report

> **Base version**: Upstream `bcachefs-tools` `v1.40.2` (`66f0d49`, unified pure-Rust kernel + userspace repository) on Linux `6.19.14` (`CONFIG_BLK_DEV_ZONED=y`, `CONFIG_BCACHEFS_DEBUG=y`)  
> **Branch**: `hm-smr`

---

## 1. Implementation Summary

### 1.1 On-Disk Format & Formatting (`bcachefs format`)
- **`SbFeature::zoned = 24`**: Incompat feature flag (`fs/format.rs`) preventing older kernels from mounting a zoned/HM-SMR filesystem read-write and corrupting sequential zones.
- **32-bit `bucket_size` (`Member::bucket_size_hi`)**: Widened `Member::bucket_size` from `Le16` (max 16 MiB) to 32-bit sectors via padding bytes 30..32 (`Member::bucket_size_hi: Le16`, `MemberCpu::bucket_size: u32`, max `BUCKET_SIZE_SECTORS_MAX = 1 << 22` = 2 GiB), plus `MemberFlags::zoned` (bit 38) — enabling 1:1 bucket-to-zone mapping for real 256 MiB / 512 MiB / 1 GiB HM-SMR drives while remaining 100% binary-compatible with non-zoned filesystems.
- **Superblock & Conventional Zone Layout**: Automatically probes ZBD geometry (`zone_sectors`, `nr_zones`, `nr_conv_zones`), enforces `bucket_size == zone_size`, places all superblock copies strictly within `[0, nr_conv_zones * zone_sectors)`, validates minimum conventional zones (`>= 1` for `--data_allowed=user` tiered SMR devices; `>= 10` for standalone devices carrying journal/btree), resets all non-empty SWR zones on format, and rejects erasure coding (`erasure_code=true`) on zoned devices.

### 1.2 Shared OS ZBD Layer (`os/zoned.rs`, `os/linux_kernel/`, `os/linux_user/`)
- **Kernel shims (`os/linux_kernel/shim.c`, `blkdev.rs`)**: `bdev_is_zoned`, `bdev_zone_sectors`, `bdev_nr_zones`, `bdev_max_open_zones`, `bdev_max_active_zones`, `bdev_max_zone_append_sectors`, `blkdev_report_zones` trampoline, and `blkdev_zone_mgmt` (`REQ_OP_ZONE_RESET` / `FINISH` / `OPEN` / `CLOSE`).
- **Userspace ioctls (`os/linux_user/blkdev.rs`)**: Symmetric `BLKGETZONESZ`, `BLKGETNRZONES`, `BLKREPORTZONE`, `BLKRESETZONE`, `BLKFINISHZONE`, `BLKOPENZONE`, `BLKCLOSEZONE`, sysfs queue limit reads, and `REQ_OP_ZONE_*` bio dispatch so `bcachefs format` and `bcachefs fsck` share the exact same kernel code.

### 1.3 Allocator, Write Path & Space Reclaim
- **Zone-Type Placement Confinement**: `Dev::alloc_bucket_range()` strictly confines `sb`, `journal`, and `btree` allocations to Conventional zones `[first_bucket, nr_conv_zones)` and user data to Sequential Write Required (SWR) zones `[nr_conv_zones, nbuckets)`, skipping `OFFLINE` and `READONLY` zones.
- **Lock-Free `REQ_OP_ZONE_APPEND` Write Path**:
  - Data writes to SWR zones submit `REQ_OP_ZONE_APPEND` with `bi_sector = zone_start`, relying on Linux >= 6.10 Zone Write Plugging (on HM-SMR HDDs) or native hardware Zone Append (on NVMe ZNS).
  - `wp.sectors_free` is clamped to `max_zone_append_sectors`.
  - `DevBio::finish_sector()` captures the actual written sector returned by the block layer; `remap_zone_appends()` patches `batch.keys` replica offsets before `index_batch()` commits pointers to the btree.
  - `nocow` writes and `nocow` unwritten `fallocate` are automatically disabled on SWR buckets/zoned filesystems.
- **Open/Active Zone Budget & Deadlock Prevention**:
  - Tracks `DevZoned::open_zones` against `effective_max_open = min_non_zero(max_open_zones, max_active_zones)`, reserving 1 slot for `Watermark::copygc`.
  - Caps hashed `WritePoint` count via `zoned_max_writepoints()` and evicts idle SWR buckets from `a.partial` and idle `WritePoint`s (`reconcile_write_point`, `copygc.write_point`, LRU hashed write points via non-blocking `try_lock()`) in `zoned_reclaim_open_zone()`.
  - Uses a zero-allocation intrusive singly-linked list (`Dev::zoned_close_head` + `OpenBucketSlot::zoned_close_next`) for asynchronous `zoned_close_work` (`Finish` partially-written zones; uncommitted zones with submitted IO are finished and quarantined via `ZONE_FLAG_QUARANTINE` rather than reset unchecked) while keeping the bucket pinned in `open_buckets_hash` until completion.
- **Safety Guardrails & Fail-Closed Protection**:
  - **Single Verified Runtime Reset Path**: Runtime `REQ_OP_ZONE_RESET` is strictly confined to the journal-ordered `discard` pipeline (after journal flush and rewind advancement) and verifies `dirty_sectors == 0 && cached_sectors == 0 && stripe_sectors == 0` before issuing any reset.
  - **Dual-Verified Recovery Reset**: Before `fs_zoned_reconcile()` resets any non-empty `DataType::free` SWR zone, it confirms `alloc` and `backpointers` are undamaged (and not `norecovery`), verifies `dirty/cached/stripe_sectors == 0`, flushes the btree write buffer, and scans `Btree::backpointers` for the bucket range to ensure zero live references exist.
  - **Fail-Closed on Mismatch / IO Error**: Out-of-bounds `ZONE_APPEND` completion sectors, `ZONE_RESET`/`ZONE_FINISH` IO failures, or live-sector/backpointer conflicts trigger `emergency_read_only()` (or reject `rw` mount during recovery) while preserving `-o ro,nochanges` read-only salvage mounts.
- **Mandatory Zone Reset & CopyGC Awareness**:
  - `fs/alloc/discard.rs` issues `REQ_OP_ZONE_RESET` for SWR buckets regardless of `nodiscard` or `max_discard_sectors == 0`, refusing to mark failed resets `DataType::free`.
  - `fs/alloc/free_space.rs` (`discards_wanted`), `fs/alloc/bucket_alloc.rs`, and `fs/data/copygc.rs` (`dev_wait_amount`) account for Conventional vs SWR zone separation so free conventional zones never mask SWR exhaustion or suppress CopyGC/discard wakeups.

### 1.4 Mount, Crash Recovery & Large-Zone (256 MiB+) Support
- **`fs_zoned_reconcile()`**: Runs during mount recovery (`fs/init/recovery.rs`) after journal replay: verifies journal buckets lie within conventional zones, refreshes `OFFLINE`/`READONLY` flags, automatically resets dirty `DataType::free` SWR zones (`zoned_recovery_reset`), finishes open/closed live SWR zones (`zoned_recovery_finish`), and logs/counts any hardware-empty vs allocated mismatch (`zoned_wp_mismatch`).
- **Clean Unmount Zone Closing**: `stop_rw()` (`fs/init/rw.rs`) and single-device RO transition (`fs/init/dev.rs`) call `open_buckets_stop(..., false)` before `io_ref_stop(WRITE)`, guaranteeing 0 residual open/closed SWR zones after clean unmount.
- **Chunked Journal Bucket Reader (`fs/journal/read.rs`)**: Replaced single-bio whole-bucket allocation (which panicked on 256 MiB buckets due to Linux's `u16` / `BIO_MAX_VECS=256` limit) with a 4 MiB sliding window backed by 1 MiB (`<= 256` bvec) bios, supporting up to 2 GiB zones while cutting mount recovery RAM & I/O overhead by 16x+.

### 1.5 Hardware Bring-Up Observability
- **Sysfs**: `/sys/fs/bcachefs/<uuid>/dev-N/zoned_info` (zone size, conv/SWR counts, live `open_zones`, hardware limits, `max_zone_append_sectors`, RO/offline zone counts).
- **Debugfs**: `/sys/kernel/debug/bcachefs/<fs>/zones` (per-zone type, hardware `cond`, `wp/cap`, `Btree::alloc` `data_type`, `dirty_sectors`, open flag).
- **Persistent Counters & Auto Tracepoints (`fs/sb/counters_format.rs`, IDs 147–155)**:
  `zoned_zone_append`, `zoned_zone_append_sectors`, `zoned_zone_reset`, `zoned_zone_finish`, `zoned_open_zone_wait`, `zoned_recovery_reset`, `zoned_recovery_finish`, `zoned_wp_mismatch`, `zoned_io_error`.

---

## 2. Simulated HM-SMR Test Matrix & Results

All 8 end-to-end test suites were executed in a Linux `6.19.14` QEMU test VM with `CONFIG_BCACHEFS_DEBUG=y` enabled:

| Test | Device / Configuration | What Was Verified | Key Observed Metrics | Result |
|------|------------------------|-------------------|----------------------|--------|
| **Test 1** | `null_blk` zoned: 256 MiB, 4 MiB zones, 16 conv + 48 SWR, `max_open=8` | `format` (0 non-empty SWR), `mount`, sysfs `zoned_info`, debugfs `zones` (SB/journal/btree in conv 0..15, user data in SWR 16..63), 6 concurrent writers (48 MiB), clean `umount` (0 open SWR zones), `remount` + SHA-256, offline `fsck -n` | 432 `ZONE_APPEND`s, `zoned_io_error=0`, `zoned_wp_mismatch=0`, 0 open SWR after umount | **PASS** |
| **Test 2** | `null_blk` zoned: 128 MiB, 2 MiB zones, 16 conv + 48 SWR, strict **`max_open=4, max_active=4`** | 8 concurrent writers (`> max_open`) across 4 overwrite rounds exceeding SWR capacity; CopyGC + `REQ_OP_ZONE_RESET` + `REQ_OP_ZONE_FINISH` + `WritePoint` open-zone eviction + SHA-256 + offline `fsck -n` | 1,120 `ZONE_APPEND`s (124 MiB), **41 `ZONE_RESET`s**, **20 `ZONE_FINISH`es**, **27 `open_zone_wait`s**, `zoned_io_error=0`, `zoned_wp_mismatch=0` | **PASS** |
| **Test 3** | **`scsi_debug`** `zbc=host-managed`, 256 MiB, 4 MiB zones, 16 conv + 48 SWR (`Direct-Access-ZBC` `/dev/sda`) | Real Linux SCSI ZBC command layer (`sd_zbc` + Zone Write Plugging), multi-writer workload, umount, remount, SHA-256, offline `fsck -n`, clean dmesg | Real SCSI `sd_zbc` HM-SMR, `max_open=8`, `max_append=8192` sectors, 0 errors | **PASS** |
| **Test 4** | `null_blk` zoned: 256 MiB, 4 MiB zones, crash-state injection | Direct `O_DIRECT` write to an EMPTY `DataType::free` SWR zone while unmounted -> RW mount triggers `fs_zoned_reconcile()` -> zone reset back to `1(em)`, survivor SHA-256 intact, post-recovery writes & `fsck -n` clean | `zoned_recovery_reset >= 1`, `zoned_wp_mismatch=0`, zone verified `1(em)` | **PASS** |
| **Test 5** | Hybrid Tiered: 128 MiB CMR (`--label=ssd`, `--metadata_target=ssd`) + 256 MiB HM-SMR (`--label=smr --data_allowed=user`, **only 2 conv zones**) | Multi-device tiered deployment with metadata/journal on CMR SSD and bulk user data on HM-SMR with minimal conventional zones; concurrent writes, remount, SHA-256 | Dev 0 CMR 64 KiB buckets + Dev 1 HM-SMR 4 MiB buckets, 0 errors | **PASS** |
| **Test 6** | `null_blk` zoned: **16 GiB, real 256 MiB zone size** (524,288 sectors), 16 conv + 48 SWR, `max_open=8` + live `hm-smr-diag.sh` | End-to-end 32-bit `bucket_size_hi` (`256M` buckets), non-power-of-2 `max_append=255` sectors clamping, 4 concurrent writers (64 MiB), live `hm-smr-diag.sh`, clean `umount` finishes all 4 partial 256 MiB zones (`0` open left), `remount` + SHA-256 + `fsck -n` | `Bucket size: 256M`, `zone_sectors: 524288`, 576 `ZONE_APPEND`s (64.0 MiB), **0 open SWR after umount**, 0 errors | **PASS** |
| **Test 7** | **`dm-flakey` `drop_writes`** on **16 GiB / 256 MiB HM-SMR** mid-write power-loss simulation | Durable writes + `sync`, streaming `O_DIRECT` writes interrupted by instantaneous `dm-flakey drop_writes` power cut, dirty unmount, power restore, dirty journal replay on 256 MiB journal bucket + `fs_zoned_reconcile()` + SHA-256 + post-crash writes + `fsck -n` | `zoned_recovery_reset=1`, `zoned_wp_mismatch=0`, `zoned_io_error=0`, durable SHA-256 100% OK, `fsck -n` clean | **PASS** |
| **Test 8** | `null_blk` zoned: 256 MiB, 4 MiB zones, **Safety Guardrails** fault injection | Dirty free SWR zone under `-o ro,nochanges` & `-o norecovery` (zero resets), dual-verified `alloc+backpointers` recovery reset on normal `rw` mount, and live FULL SWR zone hardware reset -> `rw` mount fails closed (`EIO`) while `-o ro,nochanges` salvage mount succeeds | 0 unintended resets on RO/`norecovery`, `rw` mount fails closed on WP mismatch, RO salvage succeeds | **PASS** |

### Real Bugs Caught & Fixed During Virtual Verification
1. **Kernel stack overflow in `data::write::write()`**: Storing `AppendRemap` inline inside `ReplicaErrs` expanded `write()`'s async state machine stack frame to 10,104 bytes. Moving remaps to a `Vec<AppendRemap>` on `InFlight` (drained inside `write_batch()`) and merging `nocow`/`zoned` tracking into a compact enum reduced `write()`'s stack frame 8.5x down to **1,192 bytes**.
2. **Allocation under `SpinLockIrq` in `zoned_enqueue_close()`**: Replaced `Locked<SpinLockIrq, Vec<ZoneCloseItem>>` with a zero-allocation intrusive singly-linked list on `OpenBucketSlot` (`zoned_close_next`, `zoned_close_action`).
3. **Open-zone exhaustion deadlock & premature `ENOSPC` under strict `max_open=4`**: Added idle `WritePoint` SWR bucket eviction (`zoned_reclaim_open_zone()`), Acquire/Release ordering around `open_buckets_events` snapshots, SWR-only free-space waiting in `bucket_alloc()`, and SWR-only free ratio calculation in `copygc::dev_wait_amount()`.
4. **Clean unmount leaving partial 256 MiB SWR zones open**: `stop_rw()` stopped `io_ref_write` before `dev_allocator_remove()` closed user open buckets. Moving `open_buckets_stop(None, false)` ahead of `io_ref_stop(WRITE)` ensures every partial SWR zone receives `REQ_OP_ZONE_FINISH` before unmount completes.
5. **256 MiB dirty journal recovery panic (`> BIO_MAX_VECS`)**: `journal::read::DevReader::new()` attempted to map a whole 256 MiB bucket (65,536 pages) into one `struct bio`. Replacing it with a 4 MiB sliding window over 1 MiB (`<= 256` bvec) bios fixed 256 MiB–2 GiB crash recovery and cut recovery RAM/I/O by 16x+.

---

## 3. Physical HM-SMR Drive Bring-Up Quick Start

When connecting a physical HM-SMR HDD (e.g., `/dev/sdX`, typically 14–28 TB, 256 MiB zone size, ~1% conventional zones, 128 max open zones):

### 3.1 Pre-Flight Hardware Inspection
```bash
# 1. Confirm host-managed model, zone size (524288 sectors = 256 MiB), and limits
grep . /sys/block/sdX/queue/{zoned,chunk_sectors,nr_zones,max_open_zones,max_active_zones,zone_append_max_bytes}

# 2. Check conventional vs sequential zone counts
blkzone report /dev/sdX | awk '
  /CONVENTIONAL/       { conv++ }
  /SEQ_WRITE_REQUIRED/ { swr++ }
  END { printf "conv=%d swr=%d total=%d\n", conv+0, swr+0, conv+swr }'
```

### 3.2 Format & Mount
```bash
# Standalone HM-SMR (requires >= 10 conventional zones, true for all standard HM-SMR HDDs):
sudo bcachefs format /dev/sdX
sudo mount -t bcachefs /dev/sdX /mnt/smr

# Or Hybrid Tiered (NVMe/SSD for metadata+journal, HM-SMR for bulk user data):
sudo bcachefs format \
    --metadata_target=ssd \
    --label=ssd /dev/nvme0n1 \
    --label=smr --data_allowed=user /dev/sdX
sudo mount -t bcachefs /dev/nvme0n1:/dev/sdX /mnt/smr
```

### 3.3 Live Diagnostics & Tracing
```bash
# Full one-shot snapshot (queue limits, blkzone summary, sysfs zoned_info, counters, dmesg)
sudo ./scripts/hm-smr-diag.sh /dev/sdX

# Inspect per-zone hardware WP vs bcachefs alloc state
sudo head -n 40 /sys/kernel/debug/bcachefs/*/zones

# Live tracepoints for zone append / reset / finish / WP mismatch / IO error
sudo trace-cmd record -e 'bcachefs:zoned_*'
```
