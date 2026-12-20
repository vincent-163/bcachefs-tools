# Water-Filling Erasure Coding Scheduler & Anti-Storm Guardrails

## Overview

When a bcachefs pool mixes disks of unequal capacity (or when a subset of disks
approaches full while other disks retain substantial free space), upstream EC
stripe creation and background reconcile can exhibit five interacting failure
modes:

1. **Greedy full-width stripe geometry**: `alloc_for_head()` always sizes new
   stripes to `nr_active` RW devices, draining small disks at a 1:1 bucket ratio
   against large disks and bypassing `DevStripeState` proportional selection.
2. **Full-stripe widening reuse under low space**: When disk free space falls
   below `EC_REUSE_FREE_THRESHOLD_PCT` (40%), `should_reuse_stripe()` forces
   `try_stripe_reuse()`, which can select 100%-full narrow stripes sitting on
   spacious disks and allocate the widening blocks onto nearly full disks.
3. **Watermark gap + `space_coming` shrink suppression**: Once a disk drops
   below `Watermark::stripe`, first-pass allocation fails repeatedly while
   `will_not_allocate()` suppresses shrinking whenever the full disk reports
   `space_coming` from copygc or pending discards.
4. **Reconcile read-then-fail storm**: `data_update_write_feasible()` ignores
   `WriteFlags::must_ec`, allowing reconcile threads to read extents before
   failing at write allocation with `freelist_empty`, and `Reconciler::pass()`
   loops without backing off whenever `sectors_seen > 0` even with zero real
   progress.
5. **Invisible reclaimable `cached` buckets**: `DevStripeState::increment()`
   only counts `free_buckets_at()`, underestimating spacious disks that hold
   large quantities of reclaimable `cached` EC staging replicas.

## Design (Zero On-Disk Format Changes)

All changes are strictly runtime in-memory scheduling policies. No superblock
fields, btree key formats, feature flags, or `can_widen` semantics are altered,
preserving full bidirectional mount and `fsck` compatibility with upstream
bcachefs.

1. **Effective Free Space (`alloc/free_space.rs`, `alloc/dev_select.rs`)**:
   `Dev::effective_free_buckets()` adds reclaimable `DataType::cached` buckets
   to `free_buckets_at()`, used by both `DevStripeState::increment()` and EC
   scheduling.
2. **Two-Tier Health Gate & Fixed-Point DRR Water-Filling (`data/ec/head.rs`)**:
   - **Tier 2 (healthy)**: above `Watermark::stripe` (or `Watermark::normal`
     with `cached > 0`) and not in `copygc.wants_space`.
   - **Tier 1 (fallback)**: above `Watermark::normal` or reclaimable `cached`,
     used only if fewer than `redundancy + 2` failure domains are in Tier 2.
   - Normalized fixed-point Deficit Round-Robin (`EC_DRR_SCALE = 1 << 20`,
     per-label `DevStripes::drr_credit`, ~3% homogeneous deadband) dynamically
     selects stripe devices and width in `[redundancy + 2, max_blocks]` while
     strictly enforcing one block per failure domain.
   - Unallocated failed `StripeNew` instances are discarded immediately so stale
     device masks are never pinned on a stripe head.
3. **Space-Aware Fragmentation Reuse (`data/ec/stripe_new_reuse.rs`, `data/ec/stripe_new_blocks.rs`)**:
   - Under low-space pressure (`require_empty = true`), `may_reuse_stripe()`
     rejects 100%-full stripes (`data_blocks_empty() == 0`) and verifies that
     remaining distinct failure domains in `s.devs & !carried` have allocatable
     space for `moving + nr_redundant + new_data`.
   - LRU scanning is bounded (`STRIPE_REUSE_SCAN_MAX = 64`).
   - When `may_shrink` is set and a stripe already holds enough buckets for a
     valid EC stripe, it shrinks immediately instead of aborting on a full disk
     reporting `space_coming`.
4. **Reconcile Pre-Read EC Feasibility & Zero-Progress Backoff (`data/update_feasible.rs`, `data/reconcile/work.rs`)**:
   - `data_update_write_feasible()` runs a lockless `must_ec` domain check
     before reading any extent data, returning `data_update_fail_space_coming`
     if space is arriving or `ec_alloc_failed_stripe_alloc` (transient) if all
     disks are full without `space_coming`.
   - `phys_dev()` sleeps on `freelist_events` / `copygc.run_done` on
     `space_coming` rather than aborting into random-IO logical walks.
   - `Reconciler::pass()` compares persistent progress counters before and after
     flushing each pass and backs off via `wait()` on zero progress.
5. **Proportional Parity Rotation (`data/ec/head.rs`, `data/ec/stripe_new_blocks.rs`)**:
   - Upstream allocates data blocks first via `DevStripeState` and assigns the
     remaining devices to parity, which in heterogeneous pools pins parity
     blocks onto the largest disks while smaller disks carry 0% parity.
   - `pick_parity_devs()` selects `nr_redundant` distinct failure domains with
     the lowest per-disk `parity_allocs / stripe_allocs` ratio (tie-broken by a
     rotating `parity_cursor`) before allocating parity buckets, distributing
     parity proportionally across all participating disks with seamless fallback
     to the full available mask if a preferred disk cannot allocate.
6. **Online In-Place EC Stripe Rebalance (`data/ec/rebalance.rs`, `debug/sysfs.rs`)**:
   - Supports online rebalancing of existing EC stripes (e.g., after adding new
     empty disks to an active EC pool) without rewriting untouched data blocks.
   - Uses `repair_rebuild()` to relocate one block per stripe from an
     over-utilized disk onto the least-utilized eligible disk not already in the
     stripe (strictly enforcing distinct failure domains).
   - Strongly prefers parity-only relocation (zero extent-btree updates), then
     single data-block relocation, with hysteresis (`max(threshold/2, 2.5%)`)
     and bounded journal flushes (`BATCH_FLUSH_STRIPES = 4`).
   - Controlled via sysfs:
     - `echo 1 > /sys/fs/bcachefs/<uuid>/internal/trigger_ec_rebalance` (start
       with default 10% utilization spread threshold; `2..50` sets custom `%`
       spread; `0` stops a running pass).
     - `cat /sys/fs/bcachefs/<uuid>/internal/ec_rebalance_status` (live worker
       state, counters, and per-disk EC utilization/tier summary).

## Verification Summary (QEMU `CONFIG_BCACHEFS_DEBUG=y`, `null_blk`, `128 KiB` buckets)

| Scenario | Metric | Upstream `v1.40.2` | `ec-scheduler` |
|----------|--------|--------------------|----------------|
| **A**: 4×256 MiB + 2×96 MiB (480 MiB EC fill) | `bucket_alloc_fail` | 36,770 | **0** |
| | `data_update_fail` | 2.36 GiB | **0** |
| | `data_update_read` / `write` | 2.37 / 2.39 GiB | **0 / 0** |
| | Pending `erasure_code` | 63.8 MiB | **256 KiB** |
| | Disk usage balance (large / small) | 46% / 86% (hit `norm_res`) | **52% / 48%** |
| **B**: 2×256 MiB + 2×96 MiB (280 MiB EC fill) | Stripe layout & bucket ratio | — | **100% alternating `2+1`, 1120:1120:560:560** |
| | `bucket_alloc_fail` / `data_update_fail` | — | **0 / 0** |
| **C**: 4×192 MiB homogeneous (200 MiB EC fill) | Stripe width | — | **100% full-width `3+1` (`bucket_alloc_fail=0`)** |
| **D**: 98%-full small disk + 96 MiB reconcile EC + 120 MiB concurrent writes | Elapsed / pending `erasure_code` | 33s / 191 MiB stuck | **13s / 0 pending** |
| | `bucket_alloc_fail` | 42,133 (94.8%) | **0 (0%)** |
| | `data_update` / `data_update_fail` | 19.3 MiB / 2.68 GiB | **96.0 MiB / 0** |
| | `data_update_read` / `write` | 2.71 / 2.72 GiB | **96.0 / 96.0 MiB (1.00×)** |
| | `stripe_create` / `stripe_reuse` | 0 / 137 | **499 / 0** |
| | Full small disk (`dev-5`) free buckets | 126 → 68 (exhausted) | **126 → 124 (protected)** |
| **E1**: Parity rotation on 2×256 MiB + 2×96 MiB (`2+1`) | Small-disk parity share | 0% | **34.6% / 35.9%** (large: 32.0% / 32.7%) |
| **E2**: Live EC rebalance after adding 2 empty 192 MiB disks to 4×192 MiB (53.6% full) | Stripes moved (`parity_only` / `data`) | — | **851 moved (`629` parity-only, `222` single-data)** |
| | Disk utilization before → after | `53.6%×4 / 7.7%×2` | **`41.2% / 38.2% / 39.3% / 40.6% / 35.3% / 35.3%`** |
| **E3**: RO degraded mount + auto-online guard | Kernel panic / Oops | Panic (`write_ref_wq`) | **PASS (0 errors)** |
| All scenarios | Remount SHA-256 + kernel `fsck` | — | **PASS** |
