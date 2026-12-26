#!/usr/bin/env bash
set -euo pipefail

# Non-destructive verification script for local loopback preservation and
# outbound `node` kill-switch isolation (bypassing any HTTP(S)_PROXY env vars).

export PATH="${PATH}:/usr/sbin:/sbin"

EXPECT_VPN=""
SKIP_LOCAL_AI=0

usage() {
  cat <<'EOF'
Usage: test-9router-isolation.sh [OPTIONS]

Verifies local loopback services (optional) and tests direct outbound WAN
reachability from the target `node` binary without tripping 9Router's 30s
per-provider circuit breaker.

Options:
  --expect-vpn on|off  Assert WAN probe result and exit non-zero on mismatch.
  --skip-local-ai      Skip local AI gateway health & offline embedding checks.
  -h, --help           Show this help message and exit.

Environment overrides:
  NINEROUTER_URL           (default: http://127.0.0.1:20128)
  NINEROUTER_DB            (default: ~/.9router/db/data.sqlite)
  OFFLINE_EMBEDDING_MODEL  (default: local-emb/embeddinggemma-2)
  LLAMA_SWAP_URL           (default: http://127.0.0.1:9292)
  SDWEBUI_BRIDGE_URL       (default: http://127.0.0.1:7860)
  SEARXNG_URL              (default: http://127.0.0.1:18888)
  WAN_PROBE_URL            (default: https://api.ipify.org?format=json)
  NODE_BIN                 Explicit path to node binary (auto-detected otherwise)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --expect-vpn)
      if [[ $# -lt 2 ]]; then
        echo "Missing value for --expect-vpn (expected 'on' or 'off')" >&2
        exit 2
      fi
      EXPECT_VPN="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
      if [[ "$EXPECT_VPN" != "on" && "$EXPECT_VPN" != "off" ]]; then
        echo "Invalid --expect-vpn value '$2' (expected 'on' or 'off')" >&2
        exit 2
      fi
      shift 2
      ;;
    --skip-local-ai)
      SKIP_LOCAL_AI=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

NINEROUTER_URL="${NINEROUTER_URL:-http://127.0.0.1:20128}"
NINEROUTER_DB="${NINEROUTER_DB:-$HOME/.9router/db/data.sqlite}"
OFFLINE_EMBEDDING_MODEL="${OFFLINE_EMBEDDING_MODEL:-local-emb/embeddinggemma-2}"
LLAMA_SWAP_URL="${LLAMA_SWAP_URL:-http://127.0.0.1:9292}"
SDWEBUI_BRIDGE_URL="${SDWEBUI_BRIDGE_URL:-http://127.0.0.1:7860}"
SEARXNG_URL="${SEARXNG_URL:-http://127.0.0.1:18888}"
WAN_PROBE_URL="${WAN_PROBE_URL:-https://api.ipify.org?format=json}"

FAILURES=0

check_local() {
  local name="$1"
  local url="$2"
  if curl --noproxy '*' -sf --max-time 5 "$url" >/dev/null 2>&1; then
    echo "  [OK]   $name ($url)"
  else
    echo "  [FAIL] $name ($url)"
    FAILURES=$((FAILURES + 1))
  fi
}

echo "=== 1. Active Network Interfaces ==="
ifconfig -u 2>/dev/null | awk '/^[a-z0-9]+:/{iface=$1} /inet /{print iface, $0}' || true

if [[ "$SKIP_LOCAL_AI" -eq 0 ]]; then
  echo ""
  echo "=== 2. Local Services Health Check (must PASS even with VPN OFF) ==="
  check_local "9Router" "${NINEROUTER_URL%/}/api/health"
  check_local "llama-swap" "${LLAMA_SWAP_URL%/}/health"
  check_local "sdwebui-bridge" "${SDWEBUI_BRIDGE_URL%/}/_bridge/health"
  check_local "searxng-ondemand" "${SEARXNG_URL%/}/_ondemand/status"
else
  echo ""
  echo "=== 2. Local Services Health Check (SKIPPED) ==="
fi

echo ""
set +e
python3 - "$SKIP_LOCAL_AI" "$EXPECT_VPN" "$NINEROUTER_URL" "$NINEROUTER_DB" "$OFFLINE_EMBEDDING_MODEL" "$WAN_PROBE_URL" <<'PY'
import glob
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import urllib.request

skip_local_ai = sys.argv[1] == "1"
expect_vpn = sys.argv[2]
ninerouter_url = sys.argv[3].rstrip("/")
ninerouter_db = os.path.expanduser(sys.argv[4])
embedding_model = sys.argv[5]
wan_probe_url = sys.argv[6]

failures = 0

if not skip_local_ai:
    print("=== 3. Offline Local Inference via 9Router (must PASS with VPN OFF) ===")
    if not os.path.isfile(ninerouter_db):
        print(f"  [SKIP] Database not found: {ninerouter_db}")
    else:
        api_key = None
        try:
            conn = sqlite3.connect(f"file:{ninerouter_db}?mode=ro", uri=True)
            row = conn.execute(
                "SELECT key FROM apiKeys WHERE isActive=1 ORDER BY rowid LIMIT 1"
            ).fetchone()
            conn.close()
            if row and row[0]:
                api_key = row[0]
        except Exception as exc:
            print(f"  [SKIP] Could not read API key from {ninerouter_db} ({exc})")

        if not api_key:
            print("  [SKIP] No active API key found in 9Router database.")
        else:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            req = urllib.request.Request(
                f"{ninerouter_url}/api/v1/embeddings",
                data=json.dumps({"model": embedding_model, "input": "isolation check"}).encode("utf-8"),
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                method="POST",
            )
            try:
                with opener.open(req, timeout=45) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                    dims = len(payload["data"][0]["embedding"])
                    print(f"  [OK]   Offline Embedding: HTTP {resp.status} | dims={dims}")
            except Exception as exc:
                print(f"  [FAIL] Offline Embedding: {exc}")
                failures += 1
else:
    print("=== 3. Offline Local Inference via 9Router (SKIPPED) ===")


def _version_key(path: str) -> tuple:
    match = re.search(r"/Cellar/node/([^/]+)/bin/node$", path)
    if not match:
        return (0,)
    parts = []
    for token in re.split(r"[._-]", match.group(1)):
        parts.append(int(token) if token.isdigit() else 0)
    return tuple(parts)


def resolve_node_bin() -> str | None:
    env_bin = os.environ.get("NODE_BIN", "").strip()
    if env_bin:
        return env_bin if os.path.isfile(env_bin) and os.access(env_bin, os.X_OK) else None

    for candidate in ("/opt/homebrew/bin/node", "/usr/local/bin/node"):
        if os.path.exists(candidate):
            real = os.path.realpath(candidate)
            if os.path.isfile(real) and os.access(real, os.X_OK):
                return real

    cellar_matches = glob.glob("/opt/homebrew/Cellar/node/*/bin/node")
    if cellar_matches:
        cellar_matches.sort(key=_version_key, reverse=True)
        return cellar_matches[0]

    found = shutil.which("node")
    return os.path.realpath(found) if found else None


print("\n=== 4. Direct Outbound WAN Check from Target `node` Binary ===")
node_bin = resolve_node_bin()
if not node_bin:
    print("  [FAIL] Could not locate a `node` executable (set NODE_BIN to override).")
    sys.exit(1)

print(f"  node_bin: {node_bin}")
js = f"""
(async () => {{
  try {{
    const r = await fetch({json.dumps(wan_probe_url)}, {{ signal: AbortSignal.timeout(8000) }});
    const txt = await r.text();
    console.log("ALLOWED (WAN REACHED): HTTP " + r.status + " | " + txt.slice(0, 120));
  }} catch (e) {{
    const cause = e && e.cause ? (e.cause.code || e.cause.message || String(e.cause)) : String(e);
    console.log("BLOCKED (LOCAL FIREWALL / NO ROUTE): " + (e.message || e) + " [" + cause + "]");
  }}
}})();
"""
res = subprocess.run([node_bin, "-e", js], capture_output=True, text=True, timeout=15)
output = (res.stdout or res.stderr).strip()
print(f"  {output}")

reached = output.startswith("ALLOWED (WAN REACHED):")
blocked = output.startswith("BLOCKED (LOCAL FIREWALL / NO ROUTE):")

if expect_vpn == "on":
    if reached:
        print("  [OK]   Assertion passed: --expect-vpn on (WAN reached)")
    else:
        print("  [FAIL] Assertion failed: --expect-vpn on (expected WAN REACHED)")
        failures += 1
elif expect_vpn == "off":
    if blocked:
        print("  [OK]   Assertion passed: --expect-vpn off (WAN blocked)")
    else:
        print("  [FAIL] Assertion failed: --expect-vpn off (expected BLOCKED)")
        failures += 1
elif not (reached or blocked):
    failures += 1

sys.exit(1 if failures else 0)
PY
PY_STATUS=$?
set -e

if [[ "$PY_STATUS" -ne 0 || "$FAILURES" -ne 0 ]]; then
  exit 1
fi
exit 0
