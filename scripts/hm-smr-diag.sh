#!/usr/bin/env bash
# Diagnostic snapshot collector for physical or virtual HM-SMR bcachefs bring-up
set -u

DEV="${1:-}"
FS_UUID="${2:-}"

echo "================ bcachefs HM-SMR Diagnostic Snapshot ================"
echo "Timestamp: $(date -Is)"
echo "Kernel:    $(uname -a)"
echo

if [[ -n "$DEV" && -b "$DEV" ]]; then
    BASE="$(basename "$(readlink -f "$DEV")")"
    echo "--- Block Device Queue Properties: $DEV ($BASE) ---"
    for f in zoned chunk_sectors nr_zones max_open_zones max_active_zones zone_append_max_bytes logical_block_size physical_block_size discard_max_bytes rotational scheduler; do
        p="/sys/block/$BASE/queue/$f"
        [[ -r "$p" ]] && printf "  %-24s = %s\n" "$f" "$(cat "$p")"
    done
    echo
    echo "--- blkzone report summary ($DEV) ---"
    if command -v blkzone >/dev/null 2>&1; then
        blkzone report "$DEV" | awk '
            {
                type="unknown"; cond="unknown"
                if (match($0, /\[type: *[^]]+\]/)) {
                    type = substr($0, RSTART+7, RLENGTH-8)
                    gsub(/^ +| +$/, "", type)
                }
                if (match($0, /zcond: *[^ \[]+/)) {
                    cond = substr($0, RSTART+6, RLENGTH-6)
                    gsub(/^ +| +$/, "", cond)
                }
                counts[type " / " cond]++
                total++
            }
            END {
                printf "  Total zones: %d\n", total
                for (k in counts) printf "  %-36s : %d\n", k, counts[k]
            }'
        echo
        echo "--- Non-empty / Non-full SWR zones (first 40) ---"
        blkzone report "$DEV" | awk '/SEQ_WRITE_REQUIRED/ && !/zcond: *(1\(em\)|14\(fu\))/' | head -n 40
    fi
fi

echo
echo "--- bcachefs sysfs zoned info & counters ---"
for d in /sys/fs/bcachefs/*; do
    [[ -d "$d" ]] || continue
    uuid="$(basename "$d")"
    [[ -n "$FS_UUID" && "$uuid" != "$FS_UUID" ]] && continue
    echo "Filesystem: $uuid"
    for z in "$d"/dev-*/zoned_info; do
        [[ -r "$z" ]] || continue
        echo "  [$z]"
        sed 's/^/    /' "$z"
    done
    echo "  [zoned counters]"
    for c in "$d"/counters/zoned_*; do
        [[ -r "$c" ]] || continue
        printf "    %-28s : %s\n" "$(basename "$c")" "$(tr '\n' ' ' < "$c")"
    done
done

echo
echo "--- Recent bcachefs / zone dmesg ---"
dmesg | grep -iE "bcachefs|zone|smr|unaligned|blk_update_request|I/O error" | tail -n 60
