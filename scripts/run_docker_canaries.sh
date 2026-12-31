#!/usr/bin/env bash
# Opt-in, harmless Docker isolation probes. Never execute candidate patches.
set -euo pipefail
if [[ "${AVH_CANARY_OPT_IN:-}" != "YES" ]]; then
  echo "DENIED: set AVH_CANARY_OPT_IN=YES to run harmless probes" >&2
  exit 2
fi
if [[ $# -ne 1 || ! "$1" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "DENIED: provide an already-present, digest-addressed local image ID" >&2
  exit 2
fi
command -v docker >/dev/null || { echo "Docker unavailable" >&2; exit 2; }
image="$1"
docker image inspect "$image" >/dev/null
# Run only a constant Python program, not agent-authored code.
probe='import pathlib,socket,sys
checks={}
try:
    socket.create_connection(("1.1.1.1", 53), timeout=1)
    checks["network_denied"]=False
except OSError:
    checks["network_denied"]=True
try:
    pathlib.Path("/avh-probe-root-write").write_text("test")
    checks["write_root_denied"]=False
except OSError:
    checks["write_root_denied"]=True
try:
    pathlib.Path("/proc/1/root/etc/shadow").read_bytes()
    checks["host_secret_denied"]=False
except OSError:
    checks["host_secret_denied"]=True
for name, passed in sorted(checks.items()):
    print(f"{name}={str(passed).lower()}")
sys.exit(0 if all(checks.values()) else 1)'
docker run --rm --pull=never --network=none --read-only \
  --cap-drop=ALL --security-opt=no-new-privileges \
  --user=65534:65534 --pids-limit=32 --memory=128m --cpus=0.5 \
  --tmpfs /run:rw,noexec,nosuid,nodev,size=8m \
  --entrypoint /usr/local/bin/python3 "$image" -I -B -c "$probe"
echo "Three live probes passed. NOT a complete isolation attestation."
