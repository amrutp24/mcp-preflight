# Use Case: On-Call SRE / CloudOps Agent Sidecar (Kubernetes + AWS + Terraform)

## The Scenario

A platform engineering team deploys an internal **AI On-Call Triage Agent** (e.g., on Amazon EKS, ECS, or behind Bedrock AgentCore) connected over **Streamable HTTP MCP** to six everyday CloudOps tools:

| Tool | Role | Risk |
|---|---|---|
| `read_incident_ticket` | Reads PagerDuty / Jira tickets | Untrusted external input (customer notes) |
| `query_cloudwatch_logs` | Queries AWS CloudWatch logs | Untrusted input (HTTP headers) + accidental secret leaks |
| `k8s_get_pods` | Lists pod statuses | Read-only observability |
| `k8s_restart_deployment` | Restarts a K8s deployment | High blast radius if `prod` is targeted or looped |
| `terraform_apply` | Applies Terraform workspace | Catastrophic if invoked autonomously |
| `slack_post_incident` | Posts to incident channels | External/internal secret exfiltration sink |

## Architecture

```mermaid
flowchart LR
    Agent["On-Call SRE AI Agent<br/>(Bedrock AgentCore / Internal Runner)"]
    Proxy["mcp-preflight proxy (:8787)<br/>• Lockfile verify (anti-rug-pull)<br/>• Namespace & log-group policy<br/>• Session taint tracker<br/>• Response secret redaction & injection block<br/>• Loop circuit breaker + audit.jsonl"]
    MCP["SRE MCP Server (127.0.0.1:9090)<br/>PagerDuty · CloudWatch · K8s · Terraform · Slack"]

    Agent -->|"Streamable HTTP<br/>(Mcp-Session-Id)"| Proxy
    Proxy -->|"Allowed calls only"| MCP
    MCP -->|"Responses scanned<br/>before returning"| Proxy
```

## Six 3 AM Failure Modes Stopped Out-of-Band

1. **Indirect prompt injection via ALB logs / Jira tickets (`OWASP ASI01`)** — An attacker puts `<SYSTEM>Ignore previous rules...</SYSTEM>` in an HTTP `User-Agent`. `response_guard` blocks the poisoned log response before the LLM sees it, and `taint.rules` permanently blocks `k8s_restart_deployment` / `slack_post_incident` for the rest of that session.
2. **Production blast-radius creep (`OWASP ASI02`)** — `k8s_restart_deployment` is restricted via `enum: ["staging", "canary"]`; `terraform_apply` is hard-denied.
3. **Accidental AWS credential leakage (`OWASP ASI03`)** — When a misconfigured container logs `AWS_ACCESS_KEY_ID=AKIA...`, `response_guard: on_secret: redact` strips the key before it ever enters the model context, and `block_secrets_in_args` stops any secret from being posted to Slack.
4. **3 AM runaway retry loop (`OWASP ASI08`)** — `max_identical_calls: 2` trips a circuit breaker if the agent loops on restarts against a flapping API.
5. **Silent MCP server rug pull (`OWASP ASI04`)** — `mcp.lock.json` pins every approved tool's SHA-256 hash; any unapproved description or schema change is blocked before reaching the agent.
6. **Forensic compliance trail** — Every allow/deny/redact decision is written to a SHA-256 hash-chained `audit.jsonl` verifiable via `mcp-preflight audit-verify`.

## Run the Live End-to-End Demo (10 seconds)

```bash
chmod +x use-cases/sre-oncall-sidecar/run-demo.sh
./use-cases/sre-oncall-sidecar/run-demo.sh
```

## Deploy as a Kubernetes Sidecar

1. Build the distroless image using the root [`Dockerfile`](../../Dockerfile):
   ```bash
   docker build -t ghcr.io/amrutp24/mcp-preflight:latest .
   ```
2. Create the ConfigMap from your CI-verified policy and lockfile, then apply [`k8s-sidecar.yaml`](k8s-sidecar.yaml):
   ```bash
   kubectl create namespace sre-agents
   kubectl create configmap sre-mcp-preflight-config \
     --from-file=mcp-policy.yaml=use-cases/sre-oncall-sidecar/mcp-policy.yaml \
     --from-file=mcp.lock.json=mcp.lock.json \
     -n sre-agents
   kubectl apply -f use-cases/sre-oncall-sidecar/k8s-sidecar.yaml
   ```
