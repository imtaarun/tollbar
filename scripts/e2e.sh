#!/usr/bin/env bash
# End-to-end test: runs the real tollbar binary against a fake API and a fake
# MCP server, and checks every feature. Usage: scripts/e2e.sh [path/to/tollbar]
set -euo pipefail

BIN="$(realpath "${1:-target/debug/tollbar}")"
SCRIPTS="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
cd "$WORK"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT

pass() { echo "  ok   $1"; }
fail() { echo "  FAIL $1"; echo "       got: $2"; exit 1; }
expect() { # name, haystack, needle
  if [[ "$2" == *"$3"* ]]; then pass "$1"; else fail "$1" "$2"; fi
}
reject() { # name, haystack, needle that must NOT appear
  if [[ "$2" != *"$3"* ]]; then pass "$1"; else fail "$1" "$2"; fi
}

export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
export FAKE_KEY="real-fake-key-1234567"
export TOLLBAR_ADMIN_TOKEN="test-admin-token"
cat > tollbar.toml <<EOF
database = "$WORK/tollbar.db"
listen = "127.0.0.1:7979"
approval_timeout = "20s"

[secrets]
fake = { env = "FAKE_KEY" }

[upstreams.fake]
url = "http://127.0.0.1:7980"
secret = "fake"
env = { FAKE_BASE_URL = "{base}", FAKE_API_KEY = "{token}" }

[mcp.fakemcp]
command = ["python3", "$SCRIPTS/fake_mcp_server.py"]
env = { FAKE_KEY = "fake" }

[agents.bot]
max_ttl = "10m"
upstreams = ["fake"]
mcp = ["fakemcp"]
rules = [
  { match = "DELETE *", action = "deny" },
  { match = "GET /fake/secret*", action = "deny" },
  { match = "POST /fake/issues*", action = "approve" },
  { match = "tool:fakemcp/delete_*", action = "deny" },
]
EOF

python3 "$SCRIPTS/fake_upstream.py" 7980 & PIDS+=($!)
"$BIN" serve 2>/dev/null & PIDS+=($!)
for _ in $(seq 50); do curl -sf http://127.0.0.1:7979/healthz >/dev/null && curl -s http://127.0.0.1:7980/ >/dev/null && break; sleep 0.1; done

echo "Short-lived scoped tokens"
TOKEN=$("$BIN" lease --agent bot --ttl 5m --task "e2e test" 2>/dev/null)
expect "lease token issued" "$TOKEN" "tb_"
OUT=$(curl -s http://127.0.0.1:7979/u/fake/hello -H "Authorization: Bearer $TOKEN")
# The fake API echoes the key it got; tollbar redacts it on the way back,
# so seeing the marker proves the real key was injected.
expect "real key injected upstream" "$OUT" "\"authorization\": \"Bearer [REDACTED:fake]\""
reject "lease token not sent upstream" "$OUT" "$TOKEN"
OUT=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:7979/u/fake/hello)
expect "no token is rejected" "$OUT" "401"
OUT=$("$BIN" lease --agent bot --ttl 1h 2>&1 || true)
expect "ttl above max_ttl is refused" "$OUT" "max_ttl"
OUT=$("$BIN" run --agent bot -- sh -c 'curl -s "$FAKE_BASE_URL/from-run" -H "Authorization: Bearer $FAKE_API_KEY"')
expect "tollbar run gives the agent a working env" "$OUT" "/from-run"

echo "Policy"
OUT=$(curl -s -X DELETE http://127.0.0.1:7979/u/fake/repos/x -H "Authorization: Bearer $TOKEN")
expect "DELETE is denied by rule" "$OUT" "tollbar_denied"

echo "Path tricks"
OUT=$(curl -s --path-as-is "http://127.0.0.1:7979/u/fake//./secret" -H "Authorization: Bearer $TOKEN")
expect "// and . segments still hit the rule" "$OUT" "tollbar_denied"
OUT=$(curl -s "http://127.0.0.1:7979/u/fake/%73ecret" -H "Authorization: Bearer $TOKEN")
expect "percent-encoded letters still hit the rule" "$OUT" "tollbar_denied"
OUT=$(curl -s -o /dev/null -w '%{http_code}' --path-as-is "http://127.0.0.1:7979/u/fake/x/../secret" -H "Authorization: Bearer $TOKEN")
expect ".. in the path is refused" "$OUT" "400"
OUT=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:7979/u/fake/x/%2e%2e/secret" -H "Authorization: Bearer $TOKEN")
expect "encoded .. is refused" "$OUT" "400"
OUT=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:7979/u/fake/%2573ecret" -H "Authorization: Bearer $TOKEN")
expect "double-encoded path is refused" "$OUT" "400"
OUT=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:7979/u/fake/secre%3Ft" -H "Authorization: Bearer $TOKEN")
expect "encoded ? is refused" "$OUT" "400"

echo "Redirects"
OUT=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://127.0.0.1:7979/u/fake/redirect -H "Authorization: Bearer $TOKEN")
expect "redirect goes back to the agent, not followed" "$OUT" "302 http://127.0.0.1:7980/landed"

echo "Human approval"
curl -s -X POST http://127.0.0.1:7979/u/fake/issues -H "x-api-key: $TOKEN" -d '{"title":"hi"}' > approved.out & WAITER=$!
sleep 1
ID=$("$BIN" approvals | grep -o 'ap_[0-9a-f]*' | head -1)
expect "request is waiting for approval" "$ID" "ap_"
"$BIN" approve "$ID" >/dev/null
wait $WAITER
expect "approved request goes through" "$(cat approved.out)" "\"path\": \"/issues\""
curl -s -X POST http://127.0.0.1:7979/u/fake/issues -H "Authorization: Bearer $TOKEN" -d '{}' > denied.out & WAITER=$!
sleep 1
ID=$(curl -s http://127.0.0.1:7979/v1/approvals?pending=true -H "Authorization: Bearer $TOLLBAR_ADMIN_TOKEN" | grep -o 'ap_[0-9a-f]*' | head -1)
curl -s -X POST "http://127.0.0.1:7979/v1/approvals/$ID/deny" -H "Authorization: Bearer $TOLLBAR_ADMIN_TOKEN" >/dev/null
wait $WAITER
expect "denied request is blocked (via API)" "$(cat denied.out)" "tollbar_not_approved"

echo "Leak guard"
OUT=$(curl -s -X POST http://127.0.0.1:7979/u/fake/chat -H "Authorization: Bearer $TOKEN" -d '{"prompt":"my aws key is AKIAABCDEFGHIJKLMNOP"}')
expect "outgoing AWS key is blocked" "$OUT" "tollbar_leak_blocked"
OUT=$(curl -s -X POST http://127.0.0.1:7979/u/fake/chat -H "Authorization: Bearer $TOKEN" -d "{\"prompt\":\"$FAKE_KEY\"}")
expect "outgoing real secret is blocked" "$OUT" "tollbar_leak_blocked"
OUT=$(curl -s http://127.0.0.1:7979/u/fake/leak -H "Authorization: Bearer $TOKEN")
expect "secret echoed by the service is redacted" "$OUT" "[REDACTED:fake]"
reject "real key never reaches the agent" "$OUT" "$FAKE_KEY"

echo "MCP gateway"
MCP_IN='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_files","arguments":{}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_repo","arguments":{}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"whoami","arguments":{}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"send","arguments":{"text":"ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}
[{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"delete_batch","arguments":{}}}]
not json'
OUT=$( (echo "$MCP_IN"; sleep 1) | "$BIN" mcp --agent bot --server fakemcp 2>/dev/null)
expect "allowed tool runs" "$OUT" "ran list_files"
expect "denied tool returns an error to the model" "$OUT" "denied by rule 'tool:fakemcp/delete_*'"
reject "denied tool never reached the server" "$OUT" "ran delete_repo"
expect "server's real key is redacted" "$OUT" "key=[REDACTED:fake]"
expect "token in tool arguments is blocked" "$OUT" "github token"
expect "batches are refused" "$OUT" "batches are not supported"
reject "batched tool never reached the server" "$OUT" "ran delete_batch"

echo "Revocation and timeline"
"$BIN" revoke "$(curl -s http://127.0.0.1:7979/v1/leases -H "Authorization: Bearer $TOLLBAR_ADMIN_TOKEN" | python3 -c 'import json,sys; print([l["id"] for l in json.load(sys.stdin) if l["task"]=="e2e test"][0])')" >/dev/null
OUT=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:7979/u/fake/hello -H "Authorization: Bearer $TOKEN")
expect "revoked lease stops working at once" "$OUT" "401"
LOG=$("$BIN" log --limit 500)
expect "timeline shows denials" "$LOG" "leak_blocked"
expect "timeline shows approvals" "$LOG" "approval_requested"
reject "timeline never stores the real key" "$LOG" "$FAKE_KEY"
expect "history verifies" "$("$BIN" verify)" "OK:"
sqlite3 "$WORK/tollbar.db" "UPDATE events SET decision='allowed' WHERE seq=3" 2>/dev/null && \
  expect "edited history is detected" "$("$BIN" verify || true)" "BROKEN" || echo "  skip edited-history check (no sqlite3)"
OUT=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:7979/v1/events)
expect "admin API needs the admin token" "$OUT" "401"

echo "All end-to-end checks passed."
