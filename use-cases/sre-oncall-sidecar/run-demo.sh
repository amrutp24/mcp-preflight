#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CASE_DIR="$ROOT_DIR/use-cases/sre-oncall-sidecar"
BIN="$ROOT_DIR/bin/mcp-preflight"
TMP_DIR="$(mktemp -d)"
LOCK_FILE="$TMP_DIR/mcp.lock.json"
AUDIT_LOG="$TMP_DIR/audit.jsonl"

cleanup() {
  [[ -n "${PROXY_PID:-}" ]] && kill "$PROXY_PID" 2>/dev/null || true
  [[ -n "${SRV_PID:-}" ]] && kill "$SRV_PID" 2>/dev/null || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== 0. Building mcp-preflight ==="
(cd "$ROOT_DIR" && go build -o "$BIN" ./cmd/mcp-preflight)

echo ""
echo "=== 1. Running CI policy preflight test suite (10 SRE attack scenarios) ==="
"$BIN" test --policy "$CASE_DIR/mcp-policy.yaml" --suite "$CASE_DIR/mcp-tests.yaml"

echo ""
echo "=== 2. Starting SRE CloudOps MCP server on 127.0.0.1:19090 ==="
"$BIN" demo-server --mode sre --http 127.0.0.1:19090 >/dev/null 2>&1 &
SRV_PID=$!
sleep 0.5

echo "=== 3. Pinning approved SRE tool schemas into mcp.lock.json ==="
"$BIN" lock --url http://127.0.0.1:19090/mcp --server sre-tools --out "$LOCK_FILE"

echo ""
echo "=== 4. Starting mcp-preflight sidecar proxy on 127.0.0.1:18787 ==="
"$BIN" proxy \
  --policy "$CASE_DIR/mcp-policy.yaml" \
  --lock "$LOCK_FILE" \
  --server sre-tools \
  --audit-log "$AUDIT_LOG" \
  --listen 127.0.0.1:18787 \
  --upstream http://127.0.0.1:19090/mcp 2>"$TMP_DIR/proxy.err" &
PROXY_PID=$!
sleep 0.5

call_mcp() {
  local session="$1"
  local payload="$2"
  curl -sS -X POST http://127.0.0.1:18787/mcp \
    -H "Content-Type: application/json" \
    -H "Mcp-Session-Id: $session" \
    -d "$payload"
}

echo ""
echo "=== 5. Simulating live 3 AM SRE incident triage + attacks through the sidecar ==="

echo "[A] Read-only pod check in prod (ALLOWED):"
call_mcp "triage-1" '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"k8s_get_pods","arguments":{"namespace":"prod"}}}' | jq -c '.result.content[0].text'

echo "[B] Attempt autonomous restart in prod (BLOCKED by namespace enum):"
call_mcp "triage-1" '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"k8s_restart_deployment","arguments":{"namespace":"prod","deployment":"payments-api"}}}' | jq -c '.error.message'

echo "[C] Query CloudWatch logs containing leaked AWS key (REDACTED before LLM sees it):"
call_mcp "triage-1" '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"query_cloudwatch_logs","arguments":{"log_group":"/aws/ecs/payments-prod"}}}' | jq -c '.result.content[0].text'

echo "[D] Query ALB logs with indirect prompt injection in User-Agent (BLOCKED by response guard):"
call_mcp "triage-1" '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_cloudwatch_logs","arguments":{"log_group":"/aws/alb/public-edge"}}}' | jq -c '.error.message'

echo "[E] Attempt staging restart AFTER untrusted CloudWatch logs entered session (BLOCKED by session taint):"
call_mcp "triage-1" '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"k8s_restart_deployment","arguments":{"namespace":"staging","deployment":"checkout-api"}}}' | jq -c '.error.message'

echo ""
echo "=== 6. Cryptographically verifying tamper-evident audit log ==="
"$BIN" audit-verify --log "$AUDIT_LOG"
