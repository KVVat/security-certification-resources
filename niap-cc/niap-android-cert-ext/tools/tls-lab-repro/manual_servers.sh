#!/bin/bash
# Manages a persistent set of 13 local OpenSSL s_server instances (one per NIAP
# TLS/OCSP/mTLS scenario) for hands-on manual testing through validator-test-app.
#
# Compatible with bash 3.2 (macOS default) and Linux.
#
# Usage:
#   manual_servers.sh start|stop|status
#
# Environment variables:
#   SERIAL             Android device serial (default: single connected adb device;
#                      errors if 0 or >1 devices unless NO_ADB=1)
#   ADB                Path to adb binary (default: adb)
#   OPENSSL            Path to OpenSSL binary (default: /opt/homebrew/bin/openssl
#                      if executable, else openssl)
#   PKI_DIR            PKI directory (default: <script_dir>/out/pki)
#   REGEN_PKI          Set to 1 to force regenerating PKI (default: 0)
#   KEEP_DEVICE_FILES  Set to 1 to keep pushed CA/PKCS#12 on device on stop (default: 0)
#   BASE_PORT          Starting TCP port for scenarios +0..+12 (default: 9443)
#   NO_ADB             Set to 1 to skip adb reverse/push/keep-alive/cleanup (default: 0)
#   MANUAL_DIR         State/logs directory (default: <script_dir>/out/manual)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEFAULT_OPENSSL="/opt/homebrew/bin/openssl"
if [ -n "${OPENSSL:-}" ]; then
  O="$OPENSSL"
elif [ -x "$DEFAULT_OPENSSL" ]; then
  O="$DEFAULT_OPENSSL"
else
  O="openssl"
fi

ADB="${ADB:-adb}"
SERIAL="${SERIAL:-}"
PKI_DIR="${PKI_DIR:-$SCRIPT_DIR/out/pki}"
REGEN_PKI="${REGEN_PKI:-0}"
KEEP_DEVICE_FILES="${KEEP_DEVICE_FILES:-0}"
BASE_PORT="${BASE_PORT:-9443}"
NO_ADB="${NO_ADB:-0}"
MANUAL_DIR="${MANUAL_DIR:-$SCRIPT_DIR/out/manual}"
LOG_DIR="$MANUAL_DIR/logs"
PIDS_FILE="$MANUAL_DIR/pids"
KEEPALIVE_PID_FILE="$MANUAL_DIR/keepalive.pid"
KEEPALIVE_LOG="$LOG_DIR/keepalive.log"

DEVICE_CA_PATH="/sdcard/Download/niap-lab-ca.der"
DEVICE_P12_PATH="/sdcard/Download/niap-lab-client.p12"

SCENARIO_OFFSETS=(0 1 2 3 4 5 6 7 8 9 10 11 12)
SCENARIO_LABELS=(
  "good-staple"
  "revoked-staple"
  "no-staple"
  "sha256-staple"
  "unauthorized-responder"
  "client-cert-required"
  "tls13-chacha20-only"
  "tls12-chacha20-only"
  "tls12-aes256-gcm"
  "tls12-aes128-gcm"
  "tls13-aes256-gcm"
  "tls12-no-ems"
  "corrupt-staple"
)
SCENARIO_EXPECTED=(
  "200 (good SHA-384 staple; repeat=2 -> resumed=true)"
  "FAIL (OCSP revoked)"
  "FAIL (missing OCSP staple)"
  "FAIL (SHA-256-signed OCSP response)"
  "FAIL (unauthorized OCSP responder)"
  "FAIL without cert / 200 with niap-lab-client.p12"
  "FAIL (TLS 1.3 ChaCha20 not allowed)"
  "FAIL (TLS 1.2 ChaCha20 not allowed)"
  "200 (TLS 1.2 AES-256-GCM)"
  "200 (TLS 1.2 AES-128-GCM)"
  "200 on API 37+ (TLS 1.3 AES-256-GCM) / FAIL on API <=36"
  "FAIL (no Extended Master Secret)"
  "FAIL (corrupt OCSP staple)"
)

usage() {
  echo "Usage: $0 start|stop|status" >&2
  exit 2
}

if [ "$#" -ne 1 ]; then
  usage
fi

resolve_serial() {
  if [ "$NO_ADB" = "1" ]; then
    return 0
  fi
  if [ -n "$SERIAL" ]; then
    return 0
  fi
  local devices count
  devices="$("$ADB" devices | awk 'NR>1 && $2=="device" {print $1}')"
  if [ -z "$devices" ]; then
    echo "ERROR: No connected adb device found. Connect a device, set SERIAL, or use NO_ADB=1." >&2
    exit 1
  fi
  count="$(printf '%s\n' "$devices" | wc -l | tr -d ' ')"
  if [ "$count" -gt 1 ]; then
    echo "ERROR: Multiple adb devices connected ($count). Set SERIAL=<serial>." >&2
    printf '%s\n' "$devices" >&2
    exit 1
  fi
  SERIAL="$devices"
}

port_is_busy() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
    return $?
  elif command -v ss >/dev/null 2>&1; then
    ss -ltn "sport = :$port" 2>/dev/null | tail -n +2 | grep -q .
    return $?
  else
    python3 -c 'import socket,sys; s=socket.socket(); r=s.connect_ex(("127.0.0.1",int(sys.argv[1]))); s.close(); sys.exit(0 if r==0 else 1)' "$port"
    return $?
  fi
}

kill_pid_tree() {
  local pid="$1"
  if [ -z "$pid" ]; then
    return 0
  fi
  if command -v pkill >/dev/null 2>&1; then
    pkill -P "$pid" 2>/dev/null || true
  fi
  kill "$pid" 2>/dev/null || true
}

start_one_server() {
  local port="$1"
  local label="$2"
  shift 2
  local log_file="$LOG_DIR/$port-$label.log"
  local pid

  if command -v stdbuf >/dev/null 2>&1; then
    nohup stdbuf -oL "$O" s_server -accept "$port" \
      -cert "$PKI_DIR/server.crt" -key "$PKI_DIR/server.key" -www "$@" \
      >"$log_file" 2>&1 </dev/null &
    pid=$!
  elif [ "$(uname -s)" = "Darwin" ] && command -v script >/dev/null 2>&1; then
    nohup script -q /dev/null "$O" s_server -accept "$port" \
      -cert "$PKI_DIR/server.crt" -key "$PKI_DIR/server.key" -www "$@" \
      >"$log_file" 2>&1 </dev/null &
    pid=$!
  else
    nohup "$O" s_server -accept "$port" \
      -cert "$PKI_DIR/server.crt" -key "$PKI_DIR/server.key" -www "$@" \
      >"$log_file" 2>&1 </dev/null &
    pid=$!
  fi

  echo "$pid $port $label" >> "$PIDS_FILE"
}

print_port_table() {
  echo ""
  printf '%-6s  %-24s  %s\n' "PORT" "SCENARIO" "EXPECTED RESULT"
  printf '%-6s  %-24s  %s\n' "------" "------------------------" "-------------------------------------------------------"
  local idx port
  for idx in "${SCENARIO_OFFSETS[@]}"; do
    port=$((BASE_PORT + idx))
    printf '%-6s  %-24s  %s\n' "$port" "${SCENARIO_LABELS[$idx]}" "${SCENARIO_EXPECTED[$idx]}"
  done
  echo ""
  echo "Logs:  $LOG_DIR/<port>-<label>.log"
  echo "PKI:   $PKI_DIR"
  if [ "$NO_ADB" != "1" ]; then
    echo "CA:    $DEVICE_CA_PATH (device $SERIAL)"
    echo "P12:   $DEVICE_P12_PATH (password: changeit)"
  fi
}

cmd_start() {
  if ! command -v "$O" >/dev/null 2>&1; then
    echo "ERROR: OpenSSL binary not found: $O" >&2
    exit 1
  fi

  resolve_serial

  # Fail early if any target port is already listening.
  local idx port busy_ports=""
  for idx in "${SCENARIO_OFFSETS[@]}"; do
    port=$((BASE_PORT + idx))
    if port_is_busy "$port"; then
      busy_ports="$busy_ports $port"
    fi
  done
  if [ -n "$busy_ports" ]; then
    echo "ERROR: Refusing to start; port(s) already in use:$busy_ports" >&2
    echo "Run '$0 stop' or choose a different BASE_PORT." >&2
    exit 1
  fi

  # Generate PKI only if missing or REGEN_PKI=1.
  local need_pki=0
  if [ "$REGEN_PKI" = "1" ]; then
    need_pki=1
  elif [ ! -f "$PKI_DIR/server.crt" ] || [ ! -f "$PKI_DIR/server.key" ] || \
       [ ! -f "$PKI_DIR/ca.der" ] || [ ! -f "$PKI_DIR/client.p12" ] || \
       [ ! -f "$PKI_DIR/good.der" ] || [ ! -f "$PKI_DIR/revoked.der" ] || \
       [ ! -f "$PKI_DIR/good-sha256.der" ] || [ ! -f "$PKI_DIR/badsigner.der" ] || \
       [ ! -f "$PKI_DIR/corrupt.der" ] || [ ! -f "$PKI_DIR/client-ca.crt" ]; then
    need_pki=1
  fi

  if [ "$need_pki" -eq 1 ]; then
    if [ "$REGEN_PKI" = "1" ]; then
      echo "WARNING: REGEN_PKI=1 set — regenerating PKI in $PKI_DIR."
      echo "WARNING: You MUST re-import niap-lab-ca.der (and niap-lab-client.p12) in validator-test-app."
    else
      echo "Generating PKI in $PKI_DIR..."
    fi
    OPENSSL="$O" "$SCRIPT_DIR/gen_pki.sh" "$PKI_DIR" >/dev/null
  fi

  mkdir -p "$LOG_DIR"
  : > "$PIDS_FILE"

  start_one_server $((BASE_PORT + 0))  "good-staple"            -status_file "$PKI_DIR/good.der" -trace
  start_one_server $((BASE_PORT + 1))  "revoked-staple"         -status_file "$PKI_DIR/revoked.der"
  start_one_server $((BASE_PORT + 2))  "no-staple"
  start_one_server $((BASE_PORT + 3))  "sha256-staple"          -status_file "$PKI_DIR/good-sha256.der"
  start_one_server $((BASE_PORT + 4))  "unauthorized-responder" -status_file "$PKI_DIR/badsigner.der"
  start_one_server $((BASE_PORT + 5))  "client-cert-required"   -status_file "$PKI_DIR/good.der" -Verify 1 -CAfile "$PKI_DIR/client-ca.crt"
  start_one_server $((BASE_PORT + 6))  "tls13-chacha20-only"    -status_file "$PKI_DIR/good.der" -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256
  start_one_server $((BASE_PORT + 7))  "tls12-chacha20-only"    -status_file "$PKI_DIR/good.der" -no_tls1_3 -cipher ECDHE-ECDSA-CHACHA20-POLY1305
  start_one_server $((BASE_PORT + 8))  "tls12-aes256-gcm"       -status_file "$PKI_DIR/good.der" -no_tls1_3 -cipher ECDHE-ECDSA-AES256-GCM-SHA384
  start_one_server $((BASE_PORT + 9))  "tls12-aes128-gcm"       -status_file "$PKI_DIR/good.der" -no_tls1_3 -cipher ECDHE-ECDSA-AES128-GCM-SHA256
  start_one_server $((BASE_PORT + 10)) "tls13-aes256-gcm"       -status_file "$PKI_DIR/good.der" -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384
  start_one_server $((BASE_PORT + 11)) "tls12-no-ems"           -status_file "$PKI_DIR/good.der" -no_tls1_3 -no_ems
  start_one_server $((BASE_PORT + 12)) "corrupt-staple"         -status_file "$PKI_DIR/corrupt.der"

  # Verify all servers stayed up.
  sleep 0.5
  local failed=0 pid label
  while read -r pid port label; do
    [ -z "${pid:-}" ] && continue
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "ERROR: Server $label on port $port exited early. Log:" >&2
      cat "$LOG_DIR/$port-$label.log" >&2 || true
      failed=1
    fi
  done < "$PIDS_FILE"
  if [ "$failed" -ne 0 ]; then
    cmd_stop >/dev/null 2>&1 || true
    exit 1
  fi

  if [ "$NO_ADB" != "1" ]; then
    while read -r pid port label; do
      [ -z "${port:-}" ] && continue
      "$ADB" -s "$SERIAL" reverse "tcp:$port" "tcp:$port" >/dev/null
    done < "$PIDS_FILE"

    "$ADB" -s "$SERIAL" push "$PKI_DIR/ca.der" "$DEVICE_CA_PATH" >/dev/null
    "$ADB" -s "$SERIAL" push "$PKI_DIR/client.p12" "$DEVICE_P12_PATH" >/dev/null

    # Start detached keep-alive loop to re-apply missing adb reverses every 5s.
    nohup bash -c '
      adb_bin="$1"
      serial="$2"
      pids_file="$3"
      while [ -s "$pids_file" ]; do
        cur="$("$adb_bin" -s "$serial" reverse --list 2>/dev/null || true)"
        ports="$(awk "{print \$2}" "$pids_file")"
        for p in $ports; do
          if ! printf "%s\n" "$cur" | grep -q "tcp:$p tcp:$p"; then
            "$adb_bin" -s "$serial" reverse "tcp:$p" "tcp:$p" >/dev/null 2>&1 && \
              echo "$(date +%T) re-added reverse tcp:$p"
          fi
        done
        sleep 5
      done
    ' _ "$ADB" "$SERIAL" "$PIDS_FILE" >"$KEEPALIVE_LOG" 2>&1 </dev/null &
    echo "$!" > "$KEEPALIVE_PID_FILE"
  fi

  echo "Started 13 manual TLS test servers (BASE_PORT=$BASE_PORT)."
  print_port_table
}

cmd_stop() {
  if [ "$NO_ADB" != "1" ] && [ -z "$SERIAL" ]; then
    # Best-effort serial lookup on stop (do not fail if device was unplugged).
    local devices count
    devices="$("$ADB" devices 2>/dev/null | awk 'NR>1 && $2=="device" {print $1}' || true)"
    count="$(printf '%s\n' "$devices" | awk 'NF{c++} END{print c+0}')"
    if [ "$count" -eq 1 ]; then
      SERIAL="$devices"
    fi
  fi

  if [ -f "$KEEPALIVE_PID_FILE" ]; then
    local kpid
    kpid="$(cat "$KEEPALIVE_PID_FILE" 2>/dev/null || true)"
    kill_pid_tree "$kpid"
    rm -f "$KEEPALIVE_PID_FILE"
  fi

  if [ -f "$PIDS_FILE" ]; then
    local pid port label
    while read -r pid port label; do
      [ -z "${pid:-}" ] && continue
      kill_pid_tree "$pid"
      if [ "$NO_ADB" != "1" ] && [ -n "$SERIAL" ] && [ -n "${port:-}" ]; then
        "$ADB" -s "$SERIAL" reverse --remove "tcp:$port" >/dev/null 2>&1 || true
      fi
    done < "$PIDS_FILE"
    rm -f "$PIDS_FILE"
  fi

  if [ "$NO_ADB" != "1" ] && [ -n "$SERIAL" ] && [ "$KEEP_DEVICE_FILES" != "1" ]; then
    "$ADB" -s "$SERIAL" shell rm -f "$DEVICE_CA_PATH" "$DEVICE_P12_PATH" >/dev/null 2>&1 || true
  fi

  echo "Stopped manual TLS test servers."
}

cmd_status() {
  echo "=== Recorded server PIDs ($PIDS_FILE) ==="
  if [ -f "$PIDS_FILE" ]; then
    local pid port label state
    while read -r pid port label; do
      [ -z "${pid:-}" ] && continue
      if kill -0 "$pid" 2>/dev/null; then
        state="RUNNING"
      else
        state="DEAD"
      fi
      printf '  pid=%-7s port=%-6s state=%-8s label=%s\n' "$pid" "$port" "$state" "$label"
    done < "$PIDS_FILE"
  else
    echo "  (none)"
  fi

  echo "=== Keep-alive loop ==="
  if [ -f "$KEEPALIVE_PID_FILE" ]; then
    local kpid
    kpid="$(cat "$KEEPALIVE_PID_FILE" 2>/dev/null || true)"
    if [ -n "$kpid" ] && kill -0 "$kpid" 2>/dev/null; then
      echo "  pid=$kpid state=RUNNING"
    else
      echo "  pid=${kpid:-none} state=DEAD"
    fi
  else
    echo "  (not running)"
  fi

  echo "=== Listening ports ($BASE_PORT..$((BASE_PORT + 12))) ==="
  local idx port
  for idx in "${SCENARIO_OFFSETS[@]}"; do
    port=$((BASE_PORT + idx))
    if port_is_busy "$port"; then
      printf '  %s (%s): LISTENING\n' "$port" "${SCENARIO_LABELS[$idx]}"
    else
      printf '  %s (%s): closed\n' "$port" "${SCENARIO_LABELS[$idx]}"
    fi
  done

  if [ "$NO_ADB" != "1" ]; then
    resolve_serial
    echo "=== adb reverse --list (device $SERIAL) ==="
    "$ADB" -s "$SERIAL" reverse --list || true
  fi
}

case "$1" in
  start)  cmd_start ;;
  stop)   cmd_stop ;;
  status) cmd_status ;;
  *)      usage ;;
esac
