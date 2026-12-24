# mcp-preflight Architecture & Threat Defense Design

![mcp-preflight System Architecture](architecture.svg)

`mcp-preflight` separates **pre-deployment verification (CI Preflight Plane)** from **out-of-band runtime enforcement (Runtime Proxy Data Plane)** while sharing the exact same policy evaluation engine (`internal/policy`) across both. What you unit-test in CI (`mcp-preflight test`) is the exact code path that guards live agents (`mcp-preflight proxy`).

---

## 1. End-to-End System Architecture

```mermaid
flowchart TB
    subgraph CI["1. CI & Developer Preflight Plane (Offline)"]
        direction LR
        Scan["mcp-preflight scan<br/>Static + Live OWASP ASI01-ASI10<br/>Cross-Server Toxic-Flow Graph"]
        Probe["mcp-preflight probe<br/>Multi-round Rug-Pull &<br/>Client-Identity Cloaking Fuzzer"]
        Suggest["mcp-preflight suggest<br/>Least-Privilege Policy &<br/>Adversarial Test Generator"]
        Lock["mcp-preflight lock / verify<br/>Canonical SHA-256 Tool Pinning"]
        Test["mcp-preflight test<br/>Declarative Multi-Step<br/>Policy Simulator"]
    end

    SARIF[("GitHub Code Scanning<br/>SARIF 2.1.0")]
    PolicyFile[("mcp-policy.yaml")]
    LockFile[("mcp.lock.json")]
    TestsFile[("mcp-tests.yaml")]

    Scan --> SARIF
    Suggest --> PolicyFile
    Suggest --> TestsFile
    Lock --> LockFile
    PolicyFile --> Test
    TestsFile --> Test

    subgraph Runtime["2. Out-of-Band Runtime Data Plane (Stdio or Streamable HTTP Sidecar)"]
        direction LR
        Agent["AI Agent / IDE<br/>Cursor · Claude · SRE Agent"]
        Proxy["mcp-preflight proxy<br/>1. Lockfile & ACL<br/>2. Session Taint Guard<br/>3. Path/Array/SSRF/Secret Jail<br/>4. Loop & Rate Circuit Breaker<br/>5. Response Injection & Redaction"]
        MCP["Upstream MCP Server<br/>(Bound to localhost)"]
        Audit[("audit.jsonl<br/>SHA-256 Hash-Chained")]

        Agent <-->|"JSON-RPC 2.0<br/>stdio / Streamable HTTP"| Proxy
        Proxy <-->|"Allowed & Sanitized"| MCP
        Proxy --> Audit
    end

    PolicyFile -.->|"enforced by"| Proxy
    LockFile -.->|"verified by"| Proxy
```

---

## 2. Runtime Interception Sequence (`tools/list` & `tools/call`)

Every MCP JSON-RPC frame passes through out-of-band gates **outside the LLM's prompt**, so disabling in-agent safety prompts or suffering indirect prompt injection cannot bypass enforcement.

```mermaid
sequenceDiagram
    autonumber
    participant A as AI Agent / Client
    participant P as mcp-preflight proxy
    participant M as Upstream MCP Server
    participant L as audit.jsonl (SHA-256 Chain)

    Note over A,M: Phase A — Anti-Rug-Pull Schema Verification
    A->>P: tools/list
    P->>M: tools/list
    M-->>P: ToolsListResult (names, descriptions, schemas)
    P->>P: Verify canonical SHA-256 hashes vs mcp.lock.json
    P->>L: Record tools/list decision (prev_hash -> hash)
    alt Schema mutated or new tool injected (Rug Pull)
        P-->>A: JSON-RPC Error -32011 (Rug Pull Blocked + Semantic Diff)
    else Verified
        P-->>A: ToolsListResult
    end

    Note over A,M: Phase B — Pre-Execution Tool Call Guardrails
    A->>P: tools/call (tool, arguments)
    P->>P: 1. Lockfile membership + default-deny ACL
    P->>P: 2. Session taint check (untrusted source -> blocked sink?)
    P->>P: 3. Loop circuit breaker + sliding-window rate limits
    P->>P: 4. Secret exfil scan + path/array/SSRF/enum validation
    P->>L: Record tools/call decision
    alt Denied by any gate
        P-->>A: JSON-RPC Error (-32010 / -32012 / -32013)
    else Allowed
        P->>M: Forward tools/call
        M-->>P: ToolCallResult
        Note over P: Phase C — Response Sanitization
        P->>P: Scan for indirect prompt injection & leaked secrets
        alt Injection detected (on_injection: block)
            P->>L: Record response block
            P-->>A: JSON-RPC Error -32014 (Unsafe Response Blocked)
        else Secret detected (on_secret: redact)
            P->>L: Record secret redaction
            P-->>A: ToolCallResult ([REDACTED_BY_MCP_PREFLIGHT])
        else Clean
            P-->>A: ToolCallResult
        end
    end
```

---

## 3. Session Taint State Machine (Defeating Indirect Prompt Injection)

To defeat the **Lethal Trifecta** (`Untrusted External Input` + `Private Data` + `Outbound / Destructive Sink`), the proxy tracks per-session taint state keyed by `Mcp-Session-Id` (HTTP) or process stream (`stdio`).

```mermaid
stateDiagram-v2
    [*] --> CleanSession: New MCP Session

    CleanSession --> CleanSession: Read-only / benign tool allowed
    CleanSession --> CleanSession: Allowed sink (e.g., staging restart)
    CleanSession --> TaintedSession: Untrusted source executes<br/>(e.g., fetch_url, read_incident_ticket, query_cloudwatch_logs)

    TaintedSession --> TaintedSession: Read-only tools still allowed<br/>(response_guard still scans outputs)
    TaintedSession --> BlockedCall: Agent attempts configured sink<br/>(e.g., k8s_restart_deployment, send_email, slack_post_incident)
    BlockedCall --> TaintedSession: Return JSON-RPC -32013<br/>Log taint block to audit.jsonl
```

---

## 4. Defense-in-Depth Mapping to OWASP Agentic Top 10 (2026)

| OWASP Risk | Preflight (`scan` / `probe`) | Runtime Proxy (`proxy`) | Package |
|---|---|---|---|
| **ASI01: Agent Goal Hijack** | `MCP-001` (poisoning), `MCP-002` (hidden Unicode), `MCP-010` (Lethal Trifecta), `MCP-012` (cross-server shadowing), `PROBE-003` | Session taint rules (`taint.rules`) + `response_guard.scan_prompt_injection` | `internal/scanner`, `internal/probe`, `internal/policy` |
| **ASI02: Tool Misuse & Exploitation** | `MCP-005` (unconstrained args), `MCP-008` (`readOnlyHint` spoofing), `PROBE-005` (traversal) | Default-deny ACL, array-aware path jails, SSRF domain deny, enum/regex | `internal/policy`, `internal/proxy` |
| **ASI03: Identity & Privilege Abuse** | `MCP-003` (credential path hints), `MCP-006` (hardcoded config secrets), `PROBE-004` | `block_secrets_in_args` + `response_guard.on_secret: redact` | `internal/scanner`, `internal/policy` |
| **ASI04: Supply Chain Compromise** | `MCP-004` (unpinned `npx`/`uvx`), `MCP-011` (collisions), `PROBE-001` (delayed rug pull), `PROBE-002` (cloaking) | `mcp.lock.json` runtime verification + `block_list_changed` | `internal/lockfile`, `internal/probe`, `internal/proxy` |
| **ASI05: Unexpected Code Execution** | `MCP-005` + `FLOW-002` (untrusted input → exec/write) | Explicit tool deny (`run_shell`, `terraform_apply`) + session taint | `internal/scanner`, `internal/policy` |
| **ASI06: Memory & Context Poisoning** | `MCP-007` (oversized tool descriptions) | Response prompt-injection blocking before context ingestion | `internal/scanner`, `internal/policy` |
| **ASI07: Insecure Inter-Agent Comm** | `MCP-009` (plaintext remote HTTP) | Localhost-bound upstream behind TLS/sidecar boundary | `internal/scanner`, `internal/proxy` |
| **ASI08: Cascading Agent Failures** | CI policy tests (`mcp-preflight test`) | `max_identical_calls` loop circuit breaker + sliding rate limits | `internal/policy` |
| **Auditability & Forensics** | SARIF 2.1.0 + JSON reports | SHA-256 hash-chained `audit.jsonl` + `mcp-preflight audit-verify` | `internal/audit` |
