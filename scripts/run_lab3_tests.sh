#!/usr/bin/env bash
# Lab 3 automated verification:
#   1) Mutation-based fuzzing of CLI arguments & config loading via zzuf (-r 0.038)
#   2) Intentional crash (--crash-test) with core dump generation (ulimit -c unlimited)
#   3) Post-mortem core dump stack trace analysis via gdb (bt)
set -uo pipefail

BIN="${1:-./build/raw_node}"
CONFIG="${2:-./config.ini}"
SEEDS="${3:-200}"
RATIO="${4:-0.038}"

if [[ ! -x "$BIN" && -x "./raw_node" ]]; then BIN="./raw_node"; fi
if [[ ! -x "$BIN" ]]; then
    echo "Error: executable '$BIN' not found. Build first: cmake -B build && cmake --build build -j" >&2
    exit 1
fi
if [[ ! -f "$CONFIG" ]]; then
    echo "Error: config '$CONFIG' not found." >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/raw_lab3.XXXXXX")"
cleanup() {
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

echo "============================================================"
echo " [1/2] Fuzzing CLI parameters & config loading with zzuf"
echo "       Binary : $BIN"
echo "       Ratio  : -r $RATIO (3.8% bit mutation)"
echo "       Seeds  : 0..$((SEEDS - 1))"
echo "============================================================"

if ! command -v zzuf >/dev/null 2>&1; then
    echo "[WARN] 'zzuf' is not installed. Install with: sudo apt-get install -y zzuf" >&2
else
    CLI_SEED_FILE="${WORK_DIR}/cli_args.txt"
    cat > "$CLI_SEED_FILE" <<EOF
--config ${CONFIG} --node-id 1 --expected-nodes 3 --cycles 100 --payload-size 2048 --iface lo
EOF

    CRASHES=0
    ACCEPTED=0
    REJECTED=0

    # Mode A: zzuf intercepts raw_node reading CLI arguments from --args-file (and config.ini)
    for ((s=0; s<SEEDS; ++s)); do
        zzuf -r "$RATIO" -s "$s" "$BIN" --args-file "$CLI_SEED_FILE" --help >/dev/null 2>&1
        rc=$?
        if [[ $rc -ge 128 ]]; then
            echo "[FAIL] Unexpected signal crash (rc=$rc) on --args-file at zzuf seed $s"
            ((CRASHES++))
        fi

        # Also fuzz full CLI + INI parsing without --help (exits cleanly before or at socket open)
        zzuf -r "$RATIO" -s "$s" "$BIN" --args-file "$CLI_SEED_FILE" >/dev/null 2>&1
        rc=$?
        if [[ $rc -ge 128 ]]; then
            echo "[FAIL] Unexpected signal crash (rc=$rc) during CLI/config load at zzuf seed $s"
            ((CRASHES++))
        elif [[ $rc -eq 0 ]]; then
            ((ACCEPTED++))
        else
            ((REJECTED++))
        fi

        # Mode B: mutate raw argv[] tokens directly via zzuf (with globbing disabled)
        mutated_line="$(zzuf -r "$RATIO" -s "$s" cat "$CLI_SEED_FILE" | tr '\0\r\n' '   ')"
        set -f
        read -r -a mutated_argv <<< "$mutated_line"
        set +f
        "$BIN" ${mutated_argv[@]+"${mutated_argv[@]}"} >/dev/null 2>&1
        rc=$?
        if [[ $rc -ge 128 ]]; then
            echo "[FAIL] Unexpected signal crash (rc=$rc) on raw argv[] at zzuf seed $s"
            ((CRASHES++))
        fi
    done

    echo "[ZZUF SUMMARY] Tested $SEEDS seeds (ratio=$RATIO): crashes=$CRASHES, clean_rejects_or_socket_stop=$REJECTED, ok=$ACCEPTED"
    if [[ $CRASHES -gt 0 ]]; then
        exit 1
    fi
fi

echo ""
echo "============================================================"
echo " [2/2] Generating core dump (--crash-test) & analyzing in gdb"
echo "============================================================"

ulimit -c unlimited

CORE_DIR="${WORK_DIR}/coredump"
mkdir -p "$CORE_DIR"
BIN_ABS="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

ORIG_PATTERN=""
RESTORE_PATTERN=0
if [[ -r /proc/sys/kernel/core_pattern ]]; then
    ORIG_PATTERN="$(cat /proc/sys/kernel/core_pattern)"
    if [[ "$ORIG_PATTERN" == \|* ]] && [[ $EUID -eq 0 && -w /proc/sys/kernel/core_pattern ]]; then
        echo "${CORE_DIR}/core.%p" > /proc/sys/kernel/core_pattern
        RESTORE_PATTERN=1
    fi
fi

(
    cd "$CORE_DIR"
    ulimit -c unlimited
    "$BIN_ABS" --crash-test
)
CRASH_RC=$?

if [[ $RESTORE_PATTERN -eq 1 ]]; then
    echo "$ORIG_PATTERN" > /proc/sys/kernel/core_pattern 2>/dev/null || true
fi

echo "[CRASH] Process exited with code $CRASH_RC (expected 139 = SIGSEGV)"

CORE_FILE="$(find "$CORE_DIR" -maxdepth 1 -type f -name 'core*' | head -n 1)"

# If systemd-coredump or apport intercepted the dump, try extracting it automatically
if [[ -z "$CORE_FILE" ]] && command -v coredumpctl >/dev/null 2>&1; then
    EXTRACTED="${CORE_DIR}/core.systemd"
    if coredumpctl dump "$(basename "$BIN_ABS")" --output="$EXTRACTED" >/dev/null 2>&1 && [[ -s "$EXTRACTED" ]]; then
        CORE_FILE="$EXTRACTED"
    fi
fi
if [[ -z "$CORE_FILE" && -d /var/lib/apport/coredump ]]; then
    CORE_FILE="$(ls -1t /var/lib/apport/coredump/*"$(basename "$BIN_ABS")"* 2>/dev/null | head -n 1 || true)"
fi

if [[ -z "$CORE_FILE" || ! -f "$CORE_FILE" ]]; then
    echo "[WARN] Core file was not written to '$CORE_DIR' (current kernel.core_pattern='$ORIG_PATTERN')." >&2
    echo "       Run with sudo or set: sudo sysctl -w kernel.core_pattern=core.%p" >&2
    exit 1
fi

echo "[CORE] Found core dump: $CORE_FILE"

if ! command -v gdb >/dev/null 2>&1; then
    echo "[WARN] 'gdb' is not installed. Install with: sudo apt-get install -y gdb" >&2
    exit 1
fi

echo "-------------------- GDB Backtrace (bt) --------------------"
gdb -batch \
    -ex "bt" \
    -ex "frame 0" \
    -ex "list" \
    "$BIN_ABS" "$CORE_FILE"
echo "------------------------------------------------------------"
