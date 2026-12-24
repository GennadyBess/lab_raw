#!/usr/bin/env bash
# Low-latency Linux OS & NIC setup for RAW L2 Ethernet node.
# Saves and restores all modified kernel, CPU, IRQ, and NIC settings on exit.
set -uo pipefail

if [[ "${1:-}" == -* ]]; then
    BIN="./build/raw_node"
    CONFIG="./config.ini"
    EXTRA_ARGS=("$@")
else
    BIN="${1:-./build/raw_node}"
    CONFIG="${2:-./config.ini}"
    if [[ $# -ge 2 ]]; then shift 2; elif [[ $# -ge 1 ]]; then shift; fi
    EXTRA_ARGS=("$@")
fi

if [[ ! -x "$BIN" && -x "./raw_node" ]]; then BIN="./raw_node"; fi
if [[ ! -x "$BIN" && -x "./build/raw_node" ]]; then BIN="./build/raw_node"; fi
if [[ ! -x "$BIN" ]]; then echo "Error: executable '$BIN' not found" >&2; exit 1; fi

# Allow --config/-c and --iface in extra args to override CONFIG / IFACE
CLI_IFACE=""
for ((i=0; i<${#EXTRA_ARGS[@]}; ++i)); do
    case "${EXTRA_ARGS[$i]}" in
        -c|--config)
            [[ $((i + 1)) -lt ${#EXTRA_ARGS[@]} ]] && CONFIG="${EXTRA_ARGS[$((i + 1))]}"
            ;;
        --iface)
            [[ $((i + 1)) -lt ${#EXTRA_ARGS[@]} ]] && CLI_IFACE="${EXTRA_ARGS[$((i + 1))]}"
            ;;
    esac
done

if [[ ! -f "$CONFIG" ]]; then echo "Error: config '$CONFIG' not found" >&2; exit 1; fi
if [[ $EUID -ne 0 ]]; then exec sudo bash "$0" "$BIN" "$CONFIG" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}; fi

cfg_get() {
    local key="$1"
    awk -F'=' -v k="$key" '{
        sub(/[;#].*/, "", $0)
        gsub(/^[ \t]+|[ \t]+$/, "", $1)
        if (tolower($1) == k) {
            gsub(/^[ \t\r]+|[ \t\r]+$/, "", $2)
            print $2
            exit
        }
    }' "$CONFIG"
}

CFG_CPU="$(cfg_get cpu_affinity)"
CFG_CPU="${CFG_CPU:--1}"
CFG_IFACE="$(cfg_get interface)"
[[ -z "$CFG_IFACE" ]] && CFG_IFACE="$(cfg_get interface_name)"
CFG_IP="$(cfg_get interface_ip)"

if [[ -n "$CLI_IFACE" ]]; then
    if [[ "$CLI_IFACE" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        CFG_IP="$CLI_IFACE"
        CFG_IFACE=""
    else
        CFG_IFACE="$CLI_IFACE"
    fi
fi

resolve_iface() {
    if [[ -n "$CFG_IFACE" && -d "/sys/class/net/$CFG_IFACE" ]]; then
        echo "$CFG_IFACE"
        return
    fi
    if command -v ip >/dev/null 2>&1; then
        if [[ -n "$CFG_IP" && "$CFG_IP" != "0.0.0.0" ]]; then
            local by_ip
            by_ip="$(ip -o -4 addr show up 2>/dev/null | awk -v ip="$CFG_IP" '{ split($4, a, "/"); if (a[1] == ip) { print $2; exit } }')"
            if [[ -n "$by_ip" ]]; then
                echo "$by_ip"
                return
            fi
        fi
        local first_up
        first_up="$(ip -o link show up 2>/dev/null | awk -F': ' '$2 != "lo" { sub(/@.*/, "", $2); print $2; exit }')"
        if [[ -n "$first_up" ]]; then
            echo "$first_up"
            return
        fi
    fi
}

IFACE="$(resolve_iface)"

declare -A ORIG_GOVERNOR ORIG_SYSCTL ORIG_IRQ_AFFINITY ORIG_SYSFS
OFFLINED_SIBLINGS=()
ORIG_THP_ENABLED=""
ORIG_THP_DEFRAG=""
STOPPED_IRQBALANCE=0
ORIG_GRO=""
ORIG_LRO=""
ORIG_EEE=""
ORIG_COALESCE_ARGS=()
CLEANED_UP=0

save_and_write_sysfs() {
    local path="$1" val="$2"
    if [[ -r "$path" && -w "$path" ]]; then
        ORIG_SYSFS["$path"]="$(cat "$path" 2>/dev/null)"
        echo "$val" > "$path" 2>/dev/null || true
    fi
}

cleanup() {
    [[ $CLEANED_UP -eq 1 ]] && return
    CLEANED_UP=1
    set +eu
    exec 3>&- 2>/dev/null

    for path in "${!ORIG_SYSFS[@]}"; do
        echo "${ORIG_SYSFS[$path]}" > "$path" 2>/dev/null
    done
    if [[ -n "$IFACE" ]] && command -v ethtool >/dev/null 2>&1; then
        [[ -n "$ORIG_GRO" ]] && ethtool -K "$IFACE" gro "$ORIG_GRO" >/dev/null 2>&1
        [[ -n "$ORIG_LRO" ]] && ethtool -K "$IFACE" lro "$ORIG_LRO" >/dev/null 2>&1
        [[ -n "$ORIG_EEE" ]] && ethtool --set-eee "$IFACE" eee "$ORIG_EEE" >/dev/null 2>&1
        for arg in "${ORIG_COALESCE_ARGS[@]}"; do
            # shellcheck disable=SC2086
            ethtool -C "$IFACE" $arg >/dev/null 2>&1
        done
    fi
    for irq_file in "${!ORIG_IRQ_AFFINITY[@]}"; do
        echo "${ORIG_IRQ_AFFINITY[$irq_file]}" > "$irq_file" 2>/dev/null
    done
    for sibling in "${OFFLINED_SIBLINGS[@]}"; do
        echo 1 > "/sys/devices/system/cpu/cpu${sibling}/online" 2>/dev/null
    done
    for file in "${!ORIG_GOVERNOR[@]}"; do
        echo "${ORIG_GOVERNOR[$file]}" > "$file" 2>/dev/null
    done
    if [[ -n "$ORIG_THP_ENABLED" && -w /sys/kernel/mm/transparent_hugepage/enabled ]]; then
        echo "$ORIG_THP_ENABLED" > /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null
    fi
    if [[ -n "$ORIG_THP_DEFRAG" && -w /sys/kernel/mm/transparent_hugepage/defrag ]]; then
        echo "$ORIG_THP_DEFRAG" > /sys/kernel/mm/transparent_hugepage/defrag 2>/dev/null
    fi
    for key in "${!ORIG_SYSCTL[@]}"; do
        sysctl -w "${key}=${ORIG_SYSCTL[$key]}" >/dev/null 2>&1
    done
    if [[ $STOPPED_IRQBALANCE -eq 1 ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl start irqbalance >/dev/null 2>&1
    fi
    echo "[RESTORE] CPU, NIC, IRQ, THP, and sysctl settings restored."
}
trap cleanup EXIT INT TERM

# 1. Hold CPU DMA latency at 0 us (prevents package/core C-states > C0).
if [[ -w /dev/cpu_dma_latency ]]; then
    exec 3>/dev/cpu_dma_latency
    printf '\x00\x00\x00\x00' >&3
fi

# 2. Offline SMT hyperthread sibling(s) of the real-time CPU core.
if [[ "$CFG_CPU" =~ ^[0-9]+$ ]]; then
    sibling_file="/sys/devices/system/cpu/cpu${CFG_CPU}/topology/thread_siblings_list"
    if [[ -r "$sibling_file" ]]; then
        siblings="$(tr ',' '\n' < "$sibling_file" | awk -F'-' '{ if (NF == 2) for (i=$1;i<=$2;i++) print i; else print $1 }')"
        for sibling in $siblings; do
            if [[ "$sibling" != "$CFG_CPU" && -w "/sys/devices/system/cpu/cpu${sibling}/online" ]]; then
                if [[ "$(cat "/sys/devices/system/cpu/cpu${sibling}/online")" == "1" ]]; then
                    echo 0 > "/sys/devices/system/cpu/cpu${sibling}/online" 2>/dev/null && OFFLINED_SIBLINGS+=("$sibling")
                fi
            fi
        done
    fi
fi

# 3. Lock all CPU frequency governors to performance.
for file in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
    if [[ -r "$file" && -w "$file" ]]; then
        ORIG_GOVERNOR["$file"]="$(cat "$file")"
        echo performance > "$file" 2>/dev/null || true
    fi
done

# 4. Disable Transparent Huge Pages compaction jitter.
if [[ -r /sys/kernel/mm/transparent_hugepage/enabled && -w /sys/kernel/mm/transparent_hugepage/enabled ]]; then
    ORIG_THP_ENABLED="$(sed -n 's/.*\[\(.*\)\].*/\1/p' /sys/kernel/mm/transparent_hugepage/enabled)"
    echo never > /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null || true
fi
if [[ -r /sys/kernel/mm/transparent_hugepage/defrag && -w /sys/kernel/mm/transparent_hugepage/defrag ]]; then
    ORIG_THP_DEFRAG="$(sed -n 's/.*\[\(.*\)\].*/\1/p' /sys/kernel/mm/transparent_hugepage/defrag)"
    echo never > /sys/kernel/mm/transparent_hugepage/defrag 2>/dev/null || true
fi

# 5. Kernel scheduler, VM, and low-latency network sysctls.
set_sysctl() {
    local key="$1" value="$2" current
    current="$(sysctl -n "$key" 2>/dev/null)" || return 0
    ORIG_SYSCTL["$key"]="$current"
    sysctl -w "${key}=${value}" >/dev/null 2>&1 || true
}
set_sysctl kernel.sched_rt_runtime_us -1
set_sysctl kernel.timer_migration 0
set_sysctl kernel.nmi_watchdog 0
set_sysctl kernel.watchdog 0
set_sysctl kernel.numa_balancing 0
set_sysctl vm.stat_interval 60
set_sysctl vm.swappiness 0
set_sysctl net.core.busy_poll 50
set_sysctl net.core.busy_read 50
set_sysctl net.core.rmem_max 16777216
set_sysctl net.core.rmem_default 4194304
set_sysctl net.core.wmem_max 16777216
set_sysctl net.core.wmem_default 4194304
set_sysctl net.core.netdev_max_backlog 16384
set_sysctl net.core.netdev_budget 600
set_sysctl net.core.netdev_budget_usecs 8000

# 6. Select housekeeping / NIC IRQ CPU separate from real-time CFG_CPU.
HOUSEKEEPING_CPU=""
if command -v taskset >/dev/null 2>&1; then
    allowed_list="$(taskset -pc "$$" 2>/dev/null | sed 's/.*: //')"
    IFS=',' read -r -a allowed_parts <<< "$allowed_list"
    for part in "${allowed_parts[@]}"; do
        if [[ "$part" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            first="${BASH_REMATCH[1]}"
            last="${BASH_REMATCH[2]}"
        elif [[ "$part" =~ ^[0-9]+$ ]]; then
            first="$part"
            last="$part"
        else
            continue
        fi
        for ((cpu=first; cpu<=last; ++cpu)); do
            [[ "$CFG_CPU" =~ ^[0-9]+$ && "$cpu" -eq "$CFG_CPU" ]] && continue
            online_file="/sys/devices/system/cpu/cpu${cpu}/online"
            if [[ -r "$online_file" && "$(cat "$online_file")" != "1" ]]; then
                continue
            fi
            HOUSEKEEPING_CPU="$cpu"
            break 2
        done
    done
fi

# 7. Tune NIC interrupt coalescing, GRO/LRO, EEE, NAPI soft-poll, PM, and IRQ affinity.
if [[ -n "$IFACE" && -d "/sys/class/net/$IFACE" ]]; then
    save_and_write_sysfs "/sys/class/net/${IFACE}/device/power/control" "on"
    save_and_write_sysfs "/sys/class/net/${IFACE}/napi_defer_hard_irqs" "2"
    save_and_write_sysfs "/sys/class/net/${IFACE}/gro_flush_timeout" "10000"

    if command -v ethtool >/dev/null 2>&1; then
        # Save & disable GRO / LRO
        k_out="$(ethtool -k "$IFACE" 2>/dev/null || true)"
        if echo "$k_out" | grep -q '^generic-receive-offload:[[:space:]]*on'; then
            ORIG_GRO="on"
            ethtool -K "$IFACE" gro off >/dev/null 2>&1 || true
        fi
        if echo "$k_out" | grep -q '^large-receive-offload:[[:space:]]*on'; then
            ORIG_LRO="on"
            ethtool -K "$IFACE" lro off >/dev/null 2>&1 || true
        fi

        # Save & disable 802.3az EEE LPI sleep (prevents 16-30 us PHY wake penalty)
        eee_out="$(ethtool --show-eee "$IFACE" 2>/dev/null || true)"
        if echo "$eee_out" | grep -qi 'EEE status:.*enabled'; then
            ORIG_EEE="on"
            ethtool --set-eee "$IFACE" eee off >/dev/null 2>&1 || true
        fi

        # Save & minimize RX/TX interrupt coalescing (default 50-100 us -> 0/1 us)
        c_out="$(ethtool -c "$IFACE" 2>/dev/null || true)"
        if [[ -n "$c_out" ]]; then
            adap_line="$(echo "$c_out" | awk '/^Adaptive RX:/ { print tolower($3), tolower($5); exit }')"
            if [[ -n "$adap_line" ]]; then
                read -r orig_arx orig_atx <<< "$adap_line"
                [[ "$orig_arx" == "on" || "$orig_arx" == "off" ]] && ORIG_COALESCE_ARGS+=("adaptive-rx $orig_arx")
                [[ "$orig_atx" == "on" || "$orig_atx" == "off" ]] && ORIG_COALESCE_ARGS+=("adaptive-tx $orig_atx")
            fi
            for param in rx-usecs tx-usecs rx-frames tx-frames; do
                cur_val="$(echo "$c_out" | awk -F':' -v p="$param" '$1 ~ "^"p"$" { gsub(/[ \t]/, "", $2); if ($2 ~ /^[0-9]+$/) print $2; exit }')"
                [[ -n "$cur_val" ]] && ORIG_COALESCE_ARGS+=("$param $cur_val")
            done

            ethtool -C "$IFACE" adaptive-rx off >/dev/null 2>&1 || true
            ethtool -C "$IFACE" adaptive-tx off >/dev/null 2>&1 || true
            ethtool -C "$IFACE" rx-usecs 0 >/dev/null 2>&1 || \
                ethtool -C "$IFACE" rx-usecs 1 >/dev/null 2>&1 || \
                ethtool -C "$IFACE" rx-usecs 3 >/dev/null 2>&1 || true
            ethtool -C "$IFACE" tx-usecs 0 >/dev/null 2>&1 || \
                ethtool -C "$IFACE" tx-usecs 1 >/dev/null 2>&1 || true
            ethtool -C "$IFACE" rx-frames 1 >/dev/null 2>&1 || true
            ethtool -C "$IFACE" tx-frames 1 >/dev/null 2>&1 || true
        fi
    fi

    # Pause irqbalance and pin NIC IRQs to dedicated housekeeping core (away from spinning RT core)
    if [[ -n "$HOUSEKEEPING_CPU" ]]; then
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet irqbalance 2>/dev/null; then
            systemctl stop irqbalance >/dev/null 2>&1 && STOPPED_IRQBALANCE=1
        fi

        declare -A IFACE_IRQS=()
        if [[ -d "/sys/class/net/${IFACE}/device/msi_irqs" ]]; then
            for irq_path in "/sys/class/net/${IFACE}/device/msi_irqs"/*; do
                irq_num="$(basename "$irq_path")"
                [[ "$irq_num" =~ ^[0-9]+$ ]] && IFACE_IRQS["$irq_num"]=1
            done
        fi
        if [[ -r "/sys/class/net/${IFACE}/device/irq" ]]; then
            dev_irq="$(cat "/sys/class/net/${IFACE}/device/irq" 2>/dev/null || true)"
            [[ "$dev_irq" =~ ^[0-9]+$ && "$dev_irq" -gt 0 ]] && IFACE_IRQS["$dev_irq"]=1
        fi
        while read -r irq_col; do
            [[ "$irq_col" =~ ^[0-9]+$ ]] && IFACE_IRQS["$irq_col"]=1
        done < <(awk -v dev="$IFACE" '$0 ~ dev { sub(/:/, "", $1); print $1 }' /proc/interrupts 2>/dev/null)

        if [[ ${#IFACE_IRQS[@]} -gt 0 ]]; then
            for irq in "${!IFACE_IRQS[@]}"; do
                aff_file="/proc/irq/${irq}/smp_affinity_list"
                if [[ -r "$aff_file" && -w "$aff_file" ]]; then
                    ORIG_IRQ_AFFINITY["$aff_file"]="$(cat "$aff_file")"
                    echo "$HOUSEKEEPING_CPU" > "$aff_file" 2>/dev/null || true
                fi
                if command -v chrt >/dev/null 2>&1; then
                    while read -r kpid; do
                        [[ -n "$kpid" ]] && chrt -f -p 90 "$kpid" >/dev/null 2>&1 || true
                    done < <(ps -eo pid,comm 2>/dev/null | awk -v pfx="irq/${irq}-" '$2 ~ "^"pfx { print $1 }')
                fi
            done
        fi
    fi
fi

ulimit -l unlimited 2>/dev/null || true

echo "[RT] Interface=${IFACE:-auto} | Housekeeping/IRQ CPU=${HOUSEKEEPING_CPU:-default} | RT Exchange CPU=$CFG_CPU"
if [[ -n "$HOUSEKEEPING_CPU" ]]; then
    taskset -c "$HOUSEKEEPING_CPU" "$BIN" --config "$CONFIG" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
else
    "$BIN" --config "$CONFIG" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
fi
