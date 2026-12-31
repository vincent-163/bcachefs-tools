use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{process, thread};

use anyhow::{anyhow, bail, Context, Result};
use bcachefs_kernel::bcachefs_ioctl::{
    BCH_DATA_SCRUB_NO_FLUSH, BCH_DATA_SCRUB_RANGE, BCH_DATA_SCRUB_RATELIMIT, DataOp, IoctlData,
    IoctlDataArgs, IoctlDataEventRet, IoctlDataProgress, IoctlDataScrub,
};
use bcachefs_kernel::format::{Bpos, DataTypes};
use bcachefs_kernel::util::vstructs::read_past;
use chrono::{DateTime, Local};
use clap::Parser;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::commands::DeviceNameArgs;
use crate::util::{fmt_bytes_human, fmt_sectors_human};
use crate::wrappers::handle::BcachefsHandle;
use crate::wrappers::ioctl::{BCH_IOCTL_DATA, ioctl_w};
use crate::wrappers::sysfs::{DevInfo, fs_get_devices, read_sysfs_u64, sysfs_path_from_fd};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn stop_signal_handler(_: core::ffi::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGINT,
            stop_signal_handler as extern "C" fn(core::ffi::c_int) as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            stop_signal_handler as extern "C" fn(core::ffi::c_int) as libc::sighandler_t,
        );
    }
}

/// IoctlDataEvent is blocklisted from bindgen (packed+aligned conflict),
/// so we read raw bytes and extract fields manually.
/// Layout: u8 type, u8 ret, u8 pad[6], IoctlDataProgress, padding to 128.
const DATA_EVENT_SIZE: usize = 128;

fn read_data_event(fd: &mut File) -> io::Result<(u8, u8, IoctlDataProgress)> {
    let mut buf = [0u8; DATA_EVENT_SIZE];
    let n = fd.read(&mut buf)?;
    if n != DATA_EVENT_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("short read from progress fd: {} bytes", n),
        ));
    }
    let event_type = buf[0];
    let event_ret = buf[1];
    let p = read_past::<IoctlDataProgress>(&buf, 8);
    Ok((event_type, event_ret, p))
}

#[derive(Clone, Copy, Debug, Default)]
struct ScrubSliceOpts {
    start_sector: Option<u64>,
    end_sector: Option<u64>,
    rate_limit_bps: u64,
    no_flush: bool,
}

fn start_scrub_opts(
    ioctl_fd: std::os::fd::BorrowedFd,
    dev_idx: u32,
    data_types: DataTypes,
    opts: ScrubSliceOpts,
) -> Result<File> {
    let mut flags = 0u32;
    let mut start_pos: Bpos = pin_init::zeroed();
    let mut end_pos: Bpos = pin_init::zeroed();

    if opts.start_sector.is_some() || opts.end_sector.is_some() {
        flags |= BCH_DATA_SCRUB_RANGE;
        start_pos.offset = opts.start_sector.unwrap_or(0);
        end_pos.offset = opts.end_sector.unwrap_or(0);
    }
    if opts.no_flush {
        flags |= BCH_DATA_SCRUB_NO_FLUSH;
    }
    if opts.rate_limit_bps > 0 {
        flags |= BCH_DATA_SCRUB_RATELIMIT;
    }

    let cmd = IoctlData {
        op: DataOp::scrub.0 as u16,
        flags,
        start_pos,
        end_pos,
        args: IoctlDataArgs {
            scrub: IoctlDataScrub {
                dev: dev_idx,
                data_types,
                rate_limit_bps: opts.rate_limit_bps,
                ..pin_init::zeroed()
            },
        },
        ..pin_init::zeroed()
    };

    let ret = ioctl_w::<BCH_IOCTL_DATA>(ioctl_fd, &cmd).map_err(|e| {
        if flags != 0 && e.raw_os_error() == Some(libc::EINVAL) {
            anyhow!(
                "kernel bcachefs module rejected scrub flags (0x{:x}) with EINVAL; \
                 upgrade/reload the bcachefs kernel module with range/ratelimit scrub support",
                flags
            )
        } else {
            anyhow::Error::from(e)
        }
    })?;
    Ok(unsafe { File::from_raw_fd(ret) })
}

struct ScrubDev {
    name: String,
    progress_fd: Option<File>,
    done: u64,
    corrected: u64,
    uncorrected: u64,
    total: u64,
    ret_status: u8,
}

impl ScrubDev {
    fn format_line(&self, rate: u64) -> String {
        let pct = format!(
            "{}%",
            (self.done * 100).checked_div(self.total).unwrap_or(0)
        );

        let status = if self.progress_fd.is_some() {
            format!("{}/sec", fmt_bytes_human(rate))
        } else if self.ret_status
            == IoctlDataEventRet::BCH_IOCTL_DATA_EVENT_RET_device_offline.0 as u8
        {
            "offline".to_string()
        } else {
            "complete".to_string()
        };

        format!(
            "{:<16} {:>12} {:>12} {:>12} {:>12} {:>6}  {}",
            self.name,
            fmt_sectors_human(self.done),
            fmt_sectors_human(self.corrected),
            fmt_sectors_human(self.uncorrected),
            fmt_sectors_human(self.total),
            pct,
            status
        )
    }
}

#[derive(Parser, Debug)]
#[command(about = "Verify checksums and correct errors, if possible")]
pub struct Cli {
    /// Check metadata only
    #[arg(short, long)]
    metadata: bool,

    /// Start scrubbing at this 512-byte sector offset (enables range scrub)
    #[arg(long)]
    start_sector: Option<u64>,

    /// Stop scrubbing before this 512-byte sector offset (half-open [start, end))
    #[arg(long)]
    end_sector: Option<u64>,

    /// Limit in-kernel scrub read rate per device (e.g. 2M, 512K)
    #[arg(long)]
    rate_limit: Option<String>,

    /// Skip upfront synchronous btree write-buffer / interior-update flushes
    #[arg(long)]
    no_flush: bool,

    /// Run continuously in low-rate sliced background mode with persisted cursors
    #[arg(long)]
    continuous: bool,

    /// Print persisted continuous scrub status and exit
    #[arg(long)]
    status: bool,

    /// Format --status output as JSON
    #[arg(long)]
    json: bool,

    /// Target full-cycle duration per device in --continuous mode (e.g. 60d, 1440h)
    #[arg(long, default_value = "60d")]
    period: String,

    /// Physical slice span per ioctl in --continuous mode (e.g. 256M, 1G; bucket-aligned)
    #[arg(long, default_value = "256M")]
    slice_size: String,

    /// Minimum in-kernel scrub read rate per device in --continuous mode
    #[arg(long, default_value = "256K")]
    min_rate: String,

    /// Maximum in-kernel scrub read rate per device in --continuous mode
    #[arg(long, default_value = "16M")]
    max_rate: String,

    /// Defer starting a new slice when bcachefs device congestion >= this percent (0 disables)
    #[arg(long, default_value_t = 20)]
    congested_threshold: u32,

    /// Defer starting a new slice when block device in-flight I/Os >= this value (0 disables)
    #[arg(long, default_value_t = 8)]
    busy_inflight: u64,

    /// State JSON path for --continuous / --status (default: /var/lib/bcachefs-scrub/<uuid>.json)
    #[arg(long)]
    state_file: Option<PathBuf>,

    /// Only scrub devices whose label equals or starts with "<prefix>." (repeatable)
    #[arg(long)]
    include_label: Vec<String>,

    /// Exclude devices whose label equals or starts with "<prefix>." (repeatable)
    #[arg(long)]
    exclude_label: Vec<String>,

    /// Exclude devices by block name or "dev-N" (repeatable)
    #[arg(long)]
    exclude_dev: Vec<String>,

    /// Periodic summary log interval in --continuous mode (e.g. 6h, 30m)
    #[arg(long, default_value = "6h")]
    summary_interval: String,

    #[command(flatten)]
    device_names: DeviceNameArgs,

    /// Filesystem path or device
    filesystem: String,
}

// ── Parsing & pacing helpers ─────────────────────────────────────────────

pub(crate) fn parse_duration_secs(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty duration");
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_str, unit) = s.split_at(split);
    let val: f64 = num_str
        .parse()
        .with_context(|| format!("invalid duration number '{}'", s))?;
    if !val.is_finite() || val <= 0.0 {
        bail!("duration must be positive: '{}'", s);
    }
    let mult: f64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "s" | "sec" | "secs" => 1.0,
        "m" | "min" | "mins" => 60.0,
        "h" | "hr" | "hrs" => 3600.0,
        "d" | "day" | "days" => 86_400.0,
        "w" | "wk" | "wks" | "week" | "weeks" => 604_800.0,
        other => bail!("unknown duration unit '{}' in '{}'", other, s),
    };
    let secs = (val * mult).round() as u64;
    if secs == 0 {
        bail!("duration too small: '{}'", s);
    }
    Ok(secs)
}

pub(crate) fn parse_size_bytes(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty size");
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_str, unit) = s.split_at(split);
    let val: f64 = num_str
        .parse()
        .with_context(|| format!("invalid size number '{}'", s))?;
    if !val.is_finite() || val < 0.0 {
        bail!("size must be non-negative: '{}'", s);
    }
    let mult: f64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        other => bail!("unknown size unit '{}' in '{}'", other, s),
    };
    Ok((val * mult).round() as u64)
}

pub(crate) fn align_up_sectors(sectors: u64, bucket_size: u64) -> u64 {
    let b = bucket_size.max(1);
    let s = sectors.max(b);
    let rem = s % b;
    if rem == 0 {
        s
    } else {
        s.saturating_add(b - rem)
    }
}

pub(crate) fn align_down_sectors(sectors: u64, bucket_size: u64) -> u64 {
    let b = bucket_size.max(1);
    (sectors / b) * b
}

pub(crate) fn matches_label_prefix(label: Option<&str>, prefix: &str) -> bool {
    let Some(lbl) = label else {
        return false;
    };
    let p = prefix.trim().trim_end_matches('.');
    if p.is_empty() {
        return false;
    }
    lbl == p
        || lbl
            .strip_prefix(p)
            .is_some_and(|rest| rest.starts_with('.'))
}

pub(crate) fn dev_selected(
    dev: &DevInfo,
    include_labels: &[String],
    exclude_labels: &[String],
    exclude_devs: &[String],
) -> bool {
    let idx_name = format!("dev-{}", dev.idx);
    if exclude_devs
        .iter()
        .any(|x| x == &dev.dev || x == &idx_name)
    {
        return false;
    }
    if exclude_labels
        .iter()
        .any(|p| matches_label_prefix(dev.label.as_deref(), p))
    {
        return false;
    }
    if !include_labels.is_empty()
        && !include_labels
            .iter()
            .any(|p| matches_label_prefix(dev.label.as_deref(), p))
    {
        return false;
    }
    true
}

pub(crate) fn parse_congested_pct(text: &str) -> Option<u32> {
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("current:") {
            let num = rest.trim().trim_end_matches('%').trim();
            if let Ok(v) = num.parse::<u32>() {
                return Some(v);
            }
        }
    }
    None
}

pub(crate) fn parse_block_stat_inflight(text: &str) -> Option<u64> {
    text.split_whitespace().nth(8)?.parse::<u64>().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SlicePacingPlan {
    pub end_sector: u64,
    pub rate_limit_bps: u64,
    pub ideal_done_unix: u64,
}

/// Compute the physical slice end, in-kernel smooth read rate limit, and ideal
/// wall-clock completion timestamp so that a device sweeps uniformly across
/// `[first_sector, total_sectors)` over `period_secs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_slice_pacing(
    first_sector: u64,
    total_sectors: u64,
    used_sectors: u64,
    cur_sector: u64,
    slice_sectors: u64,
    period_secs: u64,
    cycle_started_unix: u64,
    now_unix: u64,
    min_rate_bps: u64,
    max_rate_bps: u64,
) -> SlicePacingPlan {
    let span = total_sectors.saturating_sub(first_sector).max(1);
    let clamped_cur = cur_sector.clamp(first_sector, total_sectors);
    let end_sector = clamped_cur
        .saturating_add(slice_sectors.max(1))
        .min(total_sectors);

    let rem_sectors = total_sectors.saturating_sub(clamped_cur);
    let rem_frac = (rem_sectors as f64 / span as f64).clamp(0.0, 1.0);
    let est_rem_bytes = (used_sectors as f64) * 512.0 * rem_frac;

    let cycle_deadline = cycle_started_unix.saturating_add(period_secs.max(1));
    let rem_secs = cycle_deadline.saturating_sub(now_unix).max(60) as f64;

    // 1.25x headroom absorbs local dense buckets and brief busy-backoff stalls
    // while keeping slice I/O smooth and bounded by [min_rate_bps, max_rate_bps].
    let raw_bps = if used_sectors == 0 {
        min_rate_bps
    } else {
        ((est_rem_bytes / rem_secs) * 1.25).round() as u64
    };
    let hi = max_rate_bps.max(min_rate_bps).max(1);
    let lo = min_rate_bps.min(hi).max(1);
    let rate_limit_bps = raw_bps.clamp(lo, hi);

    let done_span = end_sector.saturating_sub(first_sector);
    let progress_frac = (done_span as f64 / span as f64).clamp(0.0, 1.0);
    let ideal_done_unix = cycle_started_unix
        .saturating_add(((period_secs as f64) * progress_frac).round() as u64);

    SlicePacingPlan {
        end_sector,
        rate_limit_bps,
        ideal_done_unix,
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sleep_interruptible(secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if INTERRUPTED.load(Ordering::Relaxed) {
            return true;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        thread::sleep(rem.min(Duration::from_millis(500)));
    }
    INTERRUPTED.load(Ordering::Relaxed)
}

// ── Persisted continuous scrub state ─────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ContinuousState {
    version: u32,
    fs_uuid: String,
    period_secs: u64,
    slice_bytes: u64,
    metadata_only: bool,
    updated_at_unix: u64,
    devices: BTreeMap<String, DeviceScrubState>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct DeviceScrubState {
    dev_idx: u32,
    dev_name: String,
    label: Option<String>,
    first_sector: u64,
    total_sectors: u64,
    bucket_size_sectors: u64,
    next_sector: u64,
    cycle_started_unix: u64,
    last_completed_cycle_unix: Option<u64>,
    last_slice_unix: u64,
    cycles_completed: u64,
    cycle_sectors_checked: u64,
    total_sectors_checked: u64,
    total_corrected_sectors: u64,
    total_uncorrected_sectors: u64,
    last_rate_limit_bps: u64,
    status: String,
}

fn load_state(path: &Path) -> Result<Option<ContinuousState>> {
    match fs::read_to_string(path) {
        Ok(s) => {
            let st: ContinuousState = serde_json::from_str(&s)
                .with_context(|| format!("parsing state file {}", path.display()))?;
            Ok(Some(st))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading state file {}", path.display())),
    }
}

fn save_state_atomic(path: &Path, state: &ContinuousState) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating state dir {}", parent.display()))?;
        }
    }
    let tmp = path.with_extension(format!("json.tmp.{}", process::id()));
    let json = serde_json::to_string_pretty(state)?;
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .with_context(|| format!("creating temp state file {}", tmp.display()))?;
        f.write_all(json.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

fn default_state_file(fs_uuid: &str) -> PathBuf {
    PathBuf::from(format!("/var/lib/bcachefs-scrub/{}.json", fs_uuid))
}

fn read_dev_uuid(sysfs_path: &Path, dev_idx: u32) -> String {
    let p = sysfs_path.join(format!("dev-{}/uuid", dev_idx));
    fs::read_to_string(&p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("dev-{}", dev_idx))
}

fn read_dev_first_bucket(sysfs_path: &Path, dev_idx: u32) -> u64 {
    read_sysfs_u64(&sysfs_path.join(format!("dev-{}/first_bucket", dev_idx))).unwrap_or(0)
}

fn read_dev_busy(sysfs_path: &Path, dev_idx: u32) -> (u32, u64) {
    let dev_dir = sysfs_path.join(format!("dev-{}", dev_idx));
    let cong = fs::read_to_string(dev_dir.join("congested"))
        .ok()
        .and_then(|s| parse_congested_pct(&s))
        .unwrap_or(0);
    let inflight = fs::read_to_string(dev_dir.join("block/stat"))
        .ok()
        .and_then(|s| parse_block_stat_inflight(&s))
        .unwrap_or(0);
    (cong, inflight)
}

fn dev_is_scrubbable_state(sysfs_path: &Path, dev_idx: u32) -> bool {
    let p = sysfs_path.join(format!("dev-{}/state", dev_idx));
    let Ok(s) = fs::read_to_string(&p) else {
        return false;
    };
    s.contains("[rw]") || s.contains("[ro]")
}

fn fmt_ts_local(unix_secs: u64) -> String {
    DateTime::from_timestamp(unix_secs as i64, 0)
        .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| unix_secs.to_string())
}

fn fmt_eta(secs: u64) -> String {
    if secs == 0 {
        return "0s".to_string();
    }
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{}d{}h", days, hours)
    } else if hours > 0 {
        format!("{}h{}m", hours, mins)
    } else {
        format!("{}m", mins.max(1))
    }
}

// ── --status sub-mode ────────────────────────────────────────────────────

fn show_status(cli: &Cli, handle: &BcachefsHandle, fs_uuid: &str) -> Result<()> {
    let state_path = cli
        .state_file
        .clone()
        .unwrap_or_else(|| default_state_file(fs_uuid));
    let Some(state) = load_state(&state_path)? else {
        bail!(
            "no continuous scrub state file found at {}",
            state_path.display()
        );
    };
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&state)?);
        return Ok(());
    }

    let now = unix_now();
    println!(
        "Continuous scrub state: {} (fs {}, period {}, updated {})",
        state_path.display(),
        state.fs_uuid,
        fmt_eta(state.period_secs),
        fmt_ts_local(state.updated_at_unix)
    );
    println!(
        "{:<10} {:<12} {:>7} {:>10} {:>11} {:>9} {:>9} {:>6} {:>8}  {}",
        "device",
        "label",
        "prog",
        "rate_lim",
        "cycle_chk",
        "corr",
        "uncorr",
        "cycles",
        "eta",
        "status"
    );

    let mut rows: Vec<&DeviceScrubState> = state.devices.values().collect();
    rows.sort_by_key(|d| d.dev_idx);

    for d in rows {
        let span = d.total_sectors.saturating_sub(d.first_sector).max(1);
        let done = d.next_sector.saturating_sub(d.first_sector).min(span);
        let pct = (done as f64 * 100.0) / (span as f64);
        let eta_secs = d
            .cycle_started_unix
            .saturating_add(state.period_secs)
            .saturating_sub(now);
        let _ = handle; // kept for future live cross-checks
        println!(
            "{:<10} {:<12} {:>6.2}% {:>10} {:>11} {:>9} {:>9} {:>6} {:>8}  {}",
            d.dev_name,
            d.label.as_deref().unwrap_or("-"),
            pct,
            format!("{}/s", fmt_bytes_human(d.last_rate_limit_bps)),
            fmt_sectors_human(d.cycle_sectors_checked),
            fmt_sectors_human(d.total_corrected_sectors),
            fmt_sectors_human(d.total_uncorrected_sectors),
            d.cycles_completed,
            fmt_eta(eta_secs),
            d.status,
        );
    }
    Ok(())
}

// ── Continuous background daemon mode ────────────────────────────────────

struct ContinuousCfg {
    data_types: DataTypes,
    period_secs: u64,
    slice_bytes: u64,
    min_rate_bps: u64,
    max_rate_bps: u64,
    congested_threshold: u32,
    busy_inflight: u64,
    state_path: PathBuf,
    sysfs_path: PathBuf,
    summary_interval_secs: u64,
}

struct SliceRunResult {
    completed: bool,
    device_offline: bool,
    sectors_checked: u64,
    corrected: u64,
    uncorrected: u64,
}

fn run_one_slice(
    handle: &BcachefsHandle,
    dev_idx: u32,
    data_types: DataTypes,
    start_sector: u64,
    end_sector: u64,
    rate_limit_bps: u64,
) -> Result<SliceRunResult> {
    let mut fd = start_scrub_opts(
        handle.ioctl_fd(),
        dev_idx,
        data_types,
        ScrubSliceOpts {
            start_sector: Some(start_sector),
            end_sector: Some(end_sector),
            rate_limit_bps,
            no_flush: true,
        },
    )?;

    let mut done = 0u64;
    let mut corrected = 0u64;
    let mut uncorrected = 0u64;
    let mut ret_status = 0u8;
    let completed;

    loop {
        if INTERRUPTED.load(Ordering::Relaxed) {
            drop(fd);
            return Ok(SliceRunResult {
                completed: false,
                device_offline: false,
                sectors_checked: done,
                corrected,
                uncorrected,
            });
        }

        match read_data_event(&mut fd) {
            Ok((event_type, event_ret, p)) => {
                if event_type == 0 {
                    done = p.sectors_done;
                    corrected = p.sectors_error_corrected;
                    uncorrected = p.sectors_error_uncorrected;
                    if event_ret != 0 {
                        ret_status = event_ret;
                        completed = true;
                        break;
                    }
                }
            }
            Err(_) => {
                completed = true;
                break;
            }
        }

        if sleep_interruptible(1) {
            drop(fd);
            return Ok(SliceRunResult {
                completed: false,
                device_offline: false,
                sectors_checked: done,
                corrected,
                uncorrected,
            });
        }
    }

    let device_offline =
        ret_status == IoctlDataEventRet::BCH_IOCTL_DATA_EVENT_RET_device_offline.0 as u8;
    Ok(SliceRunResult {
        completed: completed && !device_offline,
        device_offline,
        sectors_checked: done,
        corrected,
        uncorrected,
    })
}

fn update_and_save_state(
    shared: &Mutex<ContinuousState>,
    state_path: &Path,
    f: impl FnOnce(&mut ContinuousState),
) {
    let mut guard = shared.lock().unwrap();
    f(&mut guard);
    guard.updated_at_unix = unix_now();
    if let Err(e) = save_state_atomic(state_path, &guard) {
        eprintln!(
            "[{}] WARN: failed to persist scrub state to {}: {:#}",
            fmt_ts_local(unix_now()),
            state_path.display(),
            e
        );
    }
}

fn run_device_worker(
    handle: Arc<BcachefsHandle>,
    cfg: Arc<ContinuousCfg>,
    state_lock: Arc<Mutex<ContinuousState>>,
    dev: DevInfo,
    dev_uuid: String,
    stagger_secs: u64,
) {
    if stagger_secs > 0 && sleep_interruptible(stagger_secs) {
        return;
    }

    let mut backoff_secs = 10u64;

    while !INTERRUPTED.load(Ordering::Relaxed) {
        if !dev_is_scrubbable_state(&cfg.sysfs_path, dev.idx) {
            update_and_save_state(&state_lock, &cfg.state_path, |st| {
                if let Some(ds) = st.devices.get_mut(&dev_uuid) {
                    ds.status = "offline/not-rw".to_string();
                }
            });
            if sleep_interruptible(60) {
                break;
            }
            continue;
        }

        let usage = match handle.dev_usage(dev.idx) {
            Ok(u) => u,
            Err(e) => {
                eprintln!(
                    "[{}] WARN: dev-{} ({}) dev_usage failed: {}; retrying in 60s",
                    fmt_ts_local(unix_now()),
                    dev.idx,
                    dev.dev,
                    e
                );
                if sleep_interruptible(60) {
                    break;
                }
                continue;
            }
        };

        let bucket_size = u64::from(usage.bucket_size).max(1);
        let total_sectors = usage.capacity_sectors();
        let first_bucket = read_dev_first_bucket(&cfg.sysfs_path, dev.idx);
        let first_sector = first_bucket.saturating_mul(bucket_size).min(total_sectors);
        let used_sectors = usage.used_sectors();
        let slice_sectors = align_up_sectors((cfg.slice_bytes / 512).max(1), bucket_size);

        if total_sectors <= first_sector {
            if sleep_interruptible(60) {
                break;
            }
            continue;
        }

        // Foreground I/O backoff check before issuing a new slice.
        let (cong, inflight) = read_dev_busy(&cfg.sysfs_path, dev.idx);
        let cong_busy = cfg.congested_threshold > 0 && cong >= cfg.congested_threshold;
        let inflight_busy = cfg.busy_inflight > 0 && inflight >= cfg.busy_inflight;
        if cong_busy || inflight_busy {
            update_and_save_state(&state_lock, &cfg.state_path, |st| {
                if let Some(ds) = st.devices.get_mut(&dev_uuid) {
                    ds.status = format!("backoff(cong={}%,inflight={})", cong, inflight);
                }
            });
            let wait = backoff_secs;
            backoff_secs = (backoff_secs * 2).min(60);
            if sleep_interruptible(wait) {
                break;
            }
            continue;
        }
        backoff_secs = 10;

        let now = unix_now();
        let (cur_sector, cycle_started_unix) = {
            let mut guard = state_lock.lock().unwrap();
            let ds = guard
                .devices
                .entry(dev_uuid.clone())
                .or_insert_with(|| DeviceScrubState {
                    dev_idx: dev.idx,
                    dev_name: dev.dev.clone(),
                    label: dev.label.clone(),
                    first_sector,
                    total_sectors,
                    bucket_size_sectors: bucket_size,
                    next_sector: first_sector,
                    cycle_started_unix: now,
                    last_completed_cycle_unix: None,
                    last_slice_unix: 0,
                    cycles_completed: 0,
                    cycle_sectors_checked: 0,
                    total_sectors_checked: 0,
                    total_corrected_sectors: 0,
                    total_uncorrected_sectors: 0,
                    last_rate_limit_bps: cfg.min_rate_bps,
                    status: "starting".to_string(),
                });
            ds.dev_idx = dev.idx;
            ds.dev_name = dev.dev.clone();
            ds.label = dev.label.clone();
            ds.first_sector = first_sector;
            ds.total_sectors = total_sectors;
            ds.bucket_size_sectors = bucket_size;
            if ds.cycle_started_unix == 0 {
                ds.cycle_started_unix = now;
            }
            if ds.next_sector < first_sector || ds.next_sector >= total_sectors {
                ds.next_sector = first_sector;
            } else {
                ds.next_sector = align_down_sectors(ds.next_sector, bucket_size).max(first_sector);
            }
            (ds.next_sector, ds.cycle_started_unix)
        };

        let plan = compute_slice_pacing(
            first_sector,
            total_sectors,
            used_sectors,
            cur_sector,
            slice_sectors,
            cfg.period_secs,
            cycle_started_unix,
            now,
            cfg.min_rate_bps,
            cfg.max_rate_bps,
        );

        update_and_save_state(&state_lock, &cfg.state_path, |st| {
            if let Some(ds) = st.devices.get_mut(&dev_uuid) {
                ds.last_rate_limit_bps = plan.rate_limit_bps;
                ds.status = "scrubbing".to_string();
            }
        });

        let res = match run_one_slice(
            &handle,
            dev.idx,
            cfg.data_types,
            cur_sector,
            plan.end_sector,
            plan.rate_limit_bps,
        ) {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "[{}] ERROR: dev-{} ({}) slice [{}..{}) failed: {:#}",
                    fmt_ts_local(unix_now()),
                    dev.idx,
                    dev.dev,
                    cur_sector,
                    plan.end_sector,
                    e
                );
                // Abort whole daemon immediately if the kernel lacks range/ratelimit ioctl flags.
                if e.to_string().contains("rejected scrub flags") {
                    INTERRUPTED.store(true, Ordering::Relaxed);
                    break;
                }
                if sleep_interruptible(60) {
                    break;
                }
                continue;
            }
        };

        if !res.completed {
            if res.device_offline {
                update_and_save_state(&state_lock, &cfg.state_path, |st| {
                    if let Some(ds) = st.devices.get_mut(&dev_uuid) {
                        ds.status = "offline".to_string();
                    }
                });
                if sleep_interruptible(60) {
                    break;
                }
                continue;
            }
            // Interrupted mid-slice: do NOT advance next_sector so nothing is skipped on restart.
            update_and_save_state(&state_lock, &cfg.state_path, |st| {
                if let Some(ds) = st.devices.get_mut(&dev_uuid) {
                    ds.status = "stopped".to_string();
                }
            });
            break;
        }

        let after_now = unix_now();
        if res.corrected > 0 || res.uncorrected > 0 {
            eprintln!(
                "[{}] WARN: dev-{} ({}) slice [{}..{}): checked={} corrected={} uncorrected={} (check dmesg for affected paths)",
                fmt_ts_local(after_now),
                dev.idx,
                dev.dev,
                cur_sector,
                plan.end_sector,
                fmt_sectors_human(res.sectors_checked),
                fmt_sectors_human(res.corrected),
                fmt_sectors_human(res.uncorrected),
            );
        }

        let cycle_wrapped = plan.end_sector >= total_sectors;
        let mut completed_cycle_summary: Option<(u64, u64, u64, u64)> = None;

        update_and_save_state(&state_lock, &cfg.state_path, |st| {
            if let Some(ds) = st.devices.get_mut(&dev_uuid) {
                ds.last_slice_unix = after_now;
                ds.cycle_sectors_checked = ds.cycle_sectors_checked.saturating_add(res.sectors_checked);
                ds.total_sectors_checked = ds.total_sectors_checked.saturating_add(res.sectors_checked);
                ds.total_corrected_sectors = ds.total_corrected_sectors.saturating_add(res.corrected);
                ds.total_uncorrected_sectors = ds.total_uncorrected_sectors.saturating_add(res.uncorrected);

                if cycle_wrapped {
                    ds.cycles_completed = ds.cycles_completed.saturating_add(1);
                    ds.last_completed_cycle_unix = Some(after_now);
                    completed_cycle_summary = Some((
                        ds.cycles_completed,
                        ds.cycle_sectors_checked,
                        ds.total_corrected_sectors,
                        ds.total_uncorrected_sectors,
                    ));
                    ds.next_sector = first_sector;
                    ds.cycle_started_unix = after_now;
                    ds.cycle_sectors_checked = 0;
                    ds.status = "cycle-complete".to_string();
                } else {
                    ds.next_sector = plan.end_sector;
                    ds.status = "pacing".to_string();
                }
            }
        });

        if let Some((cycles, checked, corr, uncorr)) = completed_cycle_summary {
            println!(
                "[{}] INFO: dev-{} ({}) completed scrub cycle #{}: checked={} total_corrected={} total_uncorrected={}",
                fmt_ts_local(after_now),
                dev.idx,
                dev.dev,
                cycles,
                fmt_sectors_human(checked),
                fmt_sectors_human(corr),
                fmt_sectors_human(uncorr),
            );
        } else {
            let sleep_secs = plan.ideal_done_unix.saturating_sub(after_now);
            if sleep_secs > 0 && sleep_interruptible(sleep_secs) {
                update_and_save_state(&state_lock, &cfg.state_path, |st| {
                    if let Some(ds) = st.devices.get_mut(&dev_uuid) {
                        ds.status = "stopped".to_string();
                    }
                });
                break;
            }
        }
    }
}

fn run_continuous(cli: &Cli, handle: BcachefsHandle, sysfs_path: PathBuf, fs_uuid: String) -> Result<()> {
    let period_secs = parse_duration_secs(&cli.period)?;
    let slice_bytes = parse_size_bytes(&cli.slice_size)?;
    if slice_bytes == 0 {
        bail!("--slice-size must be > 0");
    }
    let min_rate_bps = parse_size_bytes(&cli.min_rate)?.max(4096);
    let max_rate_bps = parse_size_bytes(&cli.max_rate)?.max(min_rate_bps);
    let summary_interval_secs = parse_duration_secs(&cli.summary_interval)?;
    let data_types = if cli.metadata {
        DataTypes::btree
    } else {
        DataTypes::FULL
    };

    let state_path = cli
        .state_file
        .clone()
        .unwrap_or_else(|| default_state_file(&fs_uuid));

    let name_mode = cli.device_names.name_mode();
    let all_devs = fs_get_devices(&sysfs_path, name_mode)?;
    let dev_idx = handle.dev_idx();
    let selected: Vec<DevInfo> = if dev_idx >= 0 {
        all_devs
            .into_iter()
            .filter(|d| d.idx == dev_idx as u32)
            .collect()
    } else {
        all_devs
            .into_iter()
            .filter(|d| {
                dev_selected(d, &cli.include_label, &cli.exclude_label, &cli.exclude_dev)
            })
            .collect()
    };

    if selected.is_empty() {
        bail!("no bcachefs devices matched scrub filters");
    }

    // Probe kernel support for range/ratelimit scrub flags with an empty [0, 0)
    // range (which returns immediately on new kernels and EINVAL on old kernels)
    // before spawning worker threads.
    {
        let probe_fd = start_scrub_opts(
            handle.ioctl_fd(),
            selected[0].idx,
            data_types,
            ScrubSliceOpts {
                start_sector: Some(1),
                end_sector: Some(1),
                rate_limit_bps: min_rate_bps,
                no_flush: true,
            },
        )?;
        drop(probe_fd);
    }

    let mut state = load_state(&state_path)?.unwrap_or_else(|| ContinuousState {
        version: 1,
        fs_uuid: fs_uuid.clone(),
        period_secs,
        slice_bytes,
        metadata_only: cli.metadata,
        updated_at_unix: unix_now(),
        devices: BTreeMap::new(),
    });
    state.version = 1;
    state.fs_uuid = fs_uuid.clone();
    state.period_secs = period_secs;
    state.slice_bytes = slice_bytes;
    state.metadata_only = cli.metadata;
    save_state_atomic(&state_path, &state)?;

    let dev_summary: Vec<String> = selected
        .iter()
        .map(|d| match &d.label {
            Some(l) => format!("{}({})", d.dev, l),
            None => d.dev.clone(),
        })
        .collect();
    println!(
        "[{}] INFO: starting continuous scrub on fs {} ({} devices: {}); period={}, slice={}, rate=[{}/s..{}/s], state={}",
        fmt_ts_local(unix_now()),
        fs_uuid,
        selected.len(),
        dev_summary.join(" "),
        fmt_eta(period_secs),
        fmt_bytes_human(slice_bytes),
        fmt_bytes_human(min_rate_bps),
        fmt_bytes_human(max_rate_bps),
        state_path.display(),
    );

    let handle = Arc::new(handle);
    let cfg = Arc::new(ContinuousCfg {
        data_types,
        period_secs,
        slice_bytes,
        min_rate_bps,
        max_rate_bps,
        congested_threshold: cli.congested_threshold,
        busy_inflight: cli.busy_inflight,
        state_path: state_path.clone(),
        sysfs_path: sysfs_path.clone(),
        summary_interval_secs,
    });
    let state_lock = Arc::new(Mutex::new(state));

    let mut workers = Vec::with_capacity(selected.len());
    for (i, dev) in selected.into_iter().enumerate() {
        let h = Arc::clone(&handle);
        let c = Arc::clone(&cfg);
        let st = Arc::clone(&state_lock);
        let dev_uuid = read_dev_uuid(&sysfs_path, dev.idx);
        let stagger = ((i as u64) * 2).min(30);
        workers.push(thread::spawn(move || {
            run_device_worker(h, c, st, dev, dev_uuid, stagger);
        }));
    }

    // Periodic summary logger on main thread until SIGINT/SIGTERM.
    while !INTERRUPTED.load(Ordering::Relaxed) {
        if sleep_interruptible(cfg.summary_interval_secs) {
            break;
        }
        let guard = state_lock.lock().unwrap();
        let mut checked = 0u64;
        let mut corr = 0u64;
        let mut uncorr = 0u64;
        let mut min_pct = 100.0f64;
        let mut max_pct = 0.0f64;
        for d in guard.devices.values() {
            let span = d.total_sectors.saturating_sub(d.first_sector).max(1);
            let done = d.next_sector.saturating_sub(d.first_sector).min(span);
            let pct = (done as f64 * 100.0) / (span as f64);
            min_pct = min_pct.min(pct);
            max_pct = max_pct.max(pct);
            checked = checked.saturating_add(d.total_sectors_checked);
            corr = corr.saturating_add(d.total_corrected_sectors);
            uncorr = uncorr.saturating_add(d.total_uncorrected_sectors);
        }
        println!(
            "[{}] INFO: continuous scrub summary (fs {}): devs={} progress={:.1}%..{:.1}% total_checked={} corrected={} uncorrected={}",
            fmt_ts_local(unix_now()),
            guard.fs_uuid,
            guard.devices.len(),
            if guard.devices.is_empty() { 0.0 } else { min_pct },
            max_pct,
            fmt_sectors_human(checked),
            fmt_sectors_human(corr),
            fmt_sectors_human(uncorr),
        );
    }

    for w in workers {
        let _ = w.join();
    }
    println!(
        "[{}] INFO: continuous scrub stopped cleanly (state saved to {})",
        fmt_ts_local(unix_now()),
        state_path.display()
    );
    Ok(())
}

// ── Entry point ──────────────────────────────────────────────────────────

fn scrub(cli: Cli) -> Result<()> {
    install_signal_handlers();

    let handle = BcachefsHandle::open(&cli.filesystem)
        .with_context(|| format!("opening filesystem '{}'", cli.filesystem))?;

    let sysfs_path = sysfs_path_from_fd(handle.sysfs_fd())?;
    let fs_uuid = Uuid::from_bytes(handle.uuid()).to_string();

    if cli.status {
        return show_status(&cli, &handle, &fs_uuid);
    }

    if cli.continuous {
        return run_continuous(&cli, handle, sysfs_path, fs_uuid);
    }

    let rate_limit_bps = match cli.rate_limit.as_deref() {
        Some(s) => parse_size_bytes(s)?,
        None => 0,
    };
    let slice_opts = ScrubSliceOpts {
        start_sector: cli.start_sector,
        end_sector: cli.end_sector,
        rate_limit_bps,
        no_flush: cli.no_flush,
    };

    let data_types = if cli.metadata {
        DataTypes::btree
    } else {
        DataTypes::FULL
    };

    let name_mode = cli.device_names.name_mode();
    let devices = fs_get_devices(&sysfs_path, name_mode)?;

    let ioctl_fd = handle.ioctl_fd();
    let dev_idx = handle.dev_idx();

    let mut scrub_devs: Vec<ScrubDev> = Vec::new();

    if dev_idx >= 0 {
        let name = devices
            .iter()
            .find(|d| d.idx == dev_idx as u32)
            .map(|d| d.dev.clone())
            .unwrap_or_else(|| format!("dev-{}", dev_idx));

        let fd = start_scrub_opts(ioctl_fd, dev_idx as u32, data_types, slice_opts)?;
        scrub_devs.push(ScrubDev {
            name,
            progress_fd: Some(fd),
            done: 0,
            corrected: 0,
            uncorrected: 0,
            total: 0,
            ret_status: 0,
        });
    } else {
        for dev in &devices {
            if !dev_selected(dev, &cli.include_label, &cli.exclude_label, &cli.exclude_dev) {
                continue;
            }
            let fd = start_scrub_opts(ioctl_fd, dev.idx, data_types, slice_opts)?;
            scrub_devs.push(ScrubDev {
                name: dev.dev.clone(),
                progress_fd: Some(fd),
                done: 0,
                corrected: 0,
                uncorrected: 0,
                total: 0,
                ret_status: 0,
            });
        }
    }

    let dev_names: Vec<&str> = scrub_devs.iter().map(|d| d.name.as_str()).collect();
    println!(
        "Starting scrub on {} devices: {}",
        scrub_devs.len(),
        dev_names.join(" ")
    );

    println!(
        "{:<16} {:>12} {:>12} {:>12} {:>12} {:>6}",
        "device", "checked", "corrected", "uncorrected", "total", ""
    );

    let mut exit_code = 0i32;
    let mut last = Instant::now();
    let mut first = true;
    let live_output = io::stdout().is_terminal();

    loop {
        let now = Instant::now();
        let ns_elapsed = if first {
            0u64
        } else {
            (now - last).as_nanos() as u64
        };

        let mut all_done = true;
        let mut lines: Vec<String> = Vec::new();

        for dev in &mut scrub_devs {
            let mut rate = 0u64;

            if let Some(ref mut fd) = dev.progress_fd {
                match read_data_event(fd) {
                    Ok((event_type, event_ret, p)) => {
                        if event_type != 0 {
                            all_done = false;
                            lines.push(dev.format_line(0));
                            continue;
                        }

                        if ns_elapsed > 0 {
                            rate = p
                                .sectors_done
                                .wrapping_sub(dev.done)
                                .checked_shl(9)
                                .unwrap_or(0)
                                .saturating_mul(1_000_000_000)
                                .checked_div(ns_elapsed)
                                .unwrap_or(0);
                        }

                        dev.done = p.sectors_done;
                        dev.corrected = p.sectors_error_corrected;
                        dev.uncorrected = p.sectors_error_uncorrected;
                        dev.total = p.sectors_total;

                        if dev.corrected > 0 {
                            exit_code |= 2;
                        }
                        if dev.uncorrected > 0 {
                            exit_code |= 4;
                        }

                        if event_ret != 0 {
                            dev.ret_status = event_ret;
                            dev.progress_fd = None;
                        }
                    }
                    Err(_) => {
                        dev.progress_fd = None;
                    }
                }
            }

            lines.push(dev.format_line(rate));

            if dev.progress_fd.is_some() {
                all_done = false;
            }
        }

        let interrupted = INTERRUPTED.load(Ordering::Relaxed);
        if live_output || all_done || interrupted {
            let stdout = io::stdout();
            let mut out = stdout.lock();

            if live_output && !first {
                for i in 0..scrub_devs.len() {
                    if i > 0 {
                        write!(out, "\x1b[1A")?;
                    }
                    write!(out, "\x1b[2K\r")?;
                }
            }

            for (i, line) in lines.iter().enumerate() {
                write!(out, "{}", line)?;
                if i < lines.len() - 1 {
                    writeln!(out)?;
                }
            }
            out.flush()?;
        }

        if all_done {
            writeln!(io::stdout())?;
            break;
        }

        if interrupted {
            writeln!(io::stdout())?;
            eprintln!("Interrupted");
            exit_code |= 1;

            // Parallelize kthread_stop() so we don't block on each thread serially
            let stops: Vec<_> = scrub_devs
                .iter_mut()
                .filter_map(|dev| dev.progress_fd.take())
                .map(|fd| thread::spawn(move || drop(fd)))
                .collect();
            for t in stops {
                let _ = t.join();
            }
            break;
        }

        last = now;
        first = false;
        thread::sleep(Duration::from_secs(1));
    }

    if exit_code != 0 {
        process::exit(exit_code);
    }

    Ok(())
}

pub const CMD: super::CmdDef = typed_cmd!(
    "scrub",
    "Verify data checksums; affected paths are logged to dmesg",
    Cli,
    scrub
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_duration_secs() {
        assert_eq!(parse_duration_secs("60d").unwrap(), 60 * 86_400);
        assert_eq!(parse_duration_secs("1440h").unwrap(), 60 * 86_400);
        assert_eq!(parse_duration_secs("30m").unwrap(), 1800);
        assert_eq!(parse_duration_secs("45s").unwrap(), 45);
        assert_eq!(parse_duration_secs("120").unwrap(), 120);
        assert_eq!(parse_duration_secs("2w").unwrap(), 14 * 86_400);
        assert!(parse_duration_secs("0s").is_err());
        assert!(parse_duration_secs("10x").is_err());
    }

    #[test]
    fn test_parse_size_bytes() {
        assert_eq!(parse_size_bytes("256M").unwrap(), 256 * 1024 * 1024);
        assert_eq!(parse_size_bytes("256MiB").unwrap(), 256 * 1024 * 1024);
        assert_eq!(parse_size_bytes("512K").unwrap(), 512 * 1024);
        assert_eq!(parse_size_bytes("2.5M").unwrap(), (2.5 * 1024.0 * 1024.0) as u64);
        assert_eq!(parse_size_bytes("1G").unwrap(), 1024 * 1024 * 1024);
        assert!(parse_size_bytes("5Q").is_err());
    }

    #[test]
    fn test_align_sectors() {
        // 2 MiB bucket = 4096 sectors
        assert_eq!(align_up_sectors(1, 4096), 4096);
        assert_eq!(align_up_sectors(4096, 4096), 4096);
        assert_eq!(align_up_sectors(4097, 4096), 8192);
        assert_eq!(align_down_sectors(8191, 4096), 4096);
        assert_eq!(align_down_sectors(8192, 4096), 8192);
    }

    #[test]
    fn test_label_filters_and_sysfs_parsers() {
        assert!(matches_label_prefix(Some("bulk.hmsmr"), "bulk"));
        assert!(matches_label_prefix(Some("bulk.hmsmr"), "bulk.hmsmr"));
        assert!(!matches_label_prefix(Some("bulk2.hmsmr"), "bulk"));
        assert!(!matches_label_prefix(None, "bulk"));

        let d = DevInfo {
            idx: 10,
            dev: "sdb".to_string(),
            label: Some("bulk.hmsmr".to_string()),
            failure_domain: None,
            durability: 1,
            online: true,
        };
        assert!(dev_selected(&d, &["bulk".into()], &[], &[]));
        assert!(!dev_selected(&d, &[], &["bulk.hmsmr".into()], &[]));
        assert!(!dev_selected(&d, &[], &[], &["dev-10".into()]));
        assert!(!dev_selected(&d, &[], &[], &["sdb".into()]));

        let cong_txt = "current:                       17%\nraw: 1029/1024\n";
        assert_eq!(parse_congested_pct(cong_txt), Some(17));
        let stat_txt = "11248639 5594986 11394526856 558625580 9845639 6351006 8584672396 506971660 12 44166420 1089693324";
        assert_eq!(parse_block_stat_inflight(stat_txt), Some(12));
    }

    #[test]
    fn test_compute_slice_pacing_60d_smr_and_catchup() {
        // 14 TB HM-SMR: 12.7 TiB capacity, 5.6 TiB used, 256 MiB slices, 60d period
        let total_sectors = 6_675_968u64 * 4096; // 12.73 TiB
        let used_sectors = (5.6 * 1024.0 * 1024.0 * 1024.0 * 2.0) as u64; // 5.6 TiB in sectors
        let slice_sectors = 256 * 2048; // 256 MiB
        let period = 60 * 86_400;
        let t0 = 1_800_000_000u64;
        let min_r = 256 * 1024;
        let max_r = 16 * 1024 * 1024;

        let p0 = compute_slice_pacing(
            0, total_sectors, used_sectors, 0, slice_sectors, period, t0, t0, min_r, max_r,
        );
        assert_eq!(p0.end_sector, slice_sectors);
        // 5.6 TiB / 60d * 1.25 ≈ 1.48 MiB/s
        assert!(p0.rate_limit_bps > 1_200_000 && p0.rate_limit_bps < 1_800_000);
        // 256 MiB / 12.73 TiB * 60d ≈ 99s per slice
        assert!(p0.ideal_done_unix >= t0 + 90 && p0.ideal_done_unix <= t0 + 115);

        // If we fell behind by 59 days with 50% disk left, catch-up clamps to max_rate
        let late_now = t0 + 59 * 86_400;
        let p_late = compute_slice_pacing(
            0, total_sectors, used_sectors, total_sectors / 2, slice_sectors, period, t0, late_now, min_r, max_r,
        );
        assert_eq!(p_late.rate_limit_bps, max_r);
        assert!(p_late.ideal_done_unix < late_now);

        // Empty disk falls back cleanly to min_rate
        let p_empty = compute_slice_pacing(
            0, total_sectors, 0, 0, slice_sectors, period, t0, t0, min_r, max_r,
        );
        assert_eq!(p_empty.rate_limit_bps, min_r);
    }

    #[test]
    fn test_state_atomic_roundtrip() {
        let dir = std::env::temp_dir().join(format!("bch-scrub-test-{}", process::id()));
        let path = dir.join("state.json");
        let mut st = ContinuousState {
            version: 1,
            fs_uuid: "11111111-2222-3333-4444-555555555555".into(),
            period_secs: 60 * 86_400,
            slice_bytes: 256 * 1024 * 1024,
            metadata_only: false,
            updated_at_unix: 123456,
            devices: BTreeMap::new(),
        };
        st.devices.insert(
            "dev-uuid-0".into(),
            DeviceScrubState {
                dev_idx: 0,
                dev_name: "sda1".into(),
                label: Some("bulk.cmr".into()),
                first_sector: 0,
                total_sectors: 100_000,
                bucket_size_sectors: 4096,
                next_sector: 8192,
                cycle_started_unix: 100_000,
                last_completed_cycle_unix: None,
                last_slice_unix: 123_456,
                cycles_completed: 0,
                cycle_sectors_checked: 4096,
                total_sectors_checked: 4096,
                total_corrected_sectors: 0,
                total_uncorrected_sectors: 0,
                last_rate_limit_bps: 2_000_000,
                status: "pacing".into(),
            },
        );
        save_state_atomic(&path, &st).unwrap();
        let loaded = load_state(&path).unwrap().unwrap();
        assert_eq!(loaded.fs_uuid, st.fs_uuid);
        assert_eq!(loaded.devices["dev-uuid-0"].next_sector, 8192);
        let _ = fs::remove_dir_all(&dir);
    }
}
