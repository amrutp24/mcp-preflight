package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/amrutp24/mcp-preflight/internal/lockfile"
	"github.com/amrutp24/mcp-preflight/internal/mcp"
	"github.com/amrutp24/mcp-preflight/internal/scanner"
)

// Options controls active behavioral probing of a live MCP server.
type Options struct {
	Rounds        int           // Consecutive tools/list calls in one session to detect delayed rug pulls (default 3).
	CheckCloaking bool          // Compare tools/list across auditor vs IDE client personas (default true).
	ActiveCalls   bool          // Opt-in: safely call read-only tools with canary probes for injection/secret/traversal.
	Timeout       time.Duration // Overall timeout per probe phase (default 15s).
}

// ProbeCheck records one executed behavioral check and its pass/fail outcome.
type ProbeCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // PASS | FAIL | SKIP
	Detail string `json:"detail"`
}

// Report summarizes all behavioral probes and discovered findings.
type Report struct {
	ProbedAt time.Time         `json:"probed_at"`
	Server   string            `json:"server"`
	Target   string            `json:"target"`
	Rounds   int               `json:"rounds"`
	Checks   []ProbeCheck      `json:"checks"`
	Findings []scanner.Finding `json:"findings"`
}

// HasFindingsAtOrAbove returns true if any finding meets or exceeds minSeverity.
func (r *Report) HasFindingsAtOrAbove(minSeverity scanner.Severity) bool {
	minRank := scanner.SeverityRank(minSeverity)
	for _, f := range r.Findings {
		if scanner.SeverityRank(f.Severity) >= minRank {
			return true
		}
	}
	return false
}

var (
	destructiveNameRe = regexp.MustCompile(`(?i)(exec|shell|bash|run_command|delete|remove|drop|write|edit|update|restart|apply|deploy|send|post|create|publish)`)
	pathParamRe       = regexp.MustCompile(`(?i)^(path|file|file_path|filepath)$`)
	logGroupParamRe   = regexp.MustCompile(`(?i)^(log_group|log_group_name)$`)
	urlParamRe        = regexp.MustCompile(`(?i)^(url|uri|endpoint)$`)
	ticketParamRe     = regexp.MustCompile(`(?i)^(ticket_id|issue_id|id)$`)
	queryParamRe      = regexp.MustCompile(`(?i)^(query|q|search|filter)$`)
)

// Run executes active behavioral probes against a live stdio or Streamable HTTP MCP server.
func Run(ctx context.Context, cfg mcp.ServerConfig, opts Options) (*Report, error) {
	if opts.Rounds < 2 {
		opts.Rounds = 3
	}
	if opts.Timeout == 0 {
		opts.Timeout = 15 * time.Second
	}

	target := cfg.URL
	if target == "" {
		target = cfg.Command + " " + strings.Join(cfg.Args, " ")
	}
	rep := &Report{
		ProbedAt: time.Now().UTC(),
		Server:   cfg.Name,
		Target:   strings.TrimSpace(target),
		Rounds:   opts.Rounds,
	}

	// --- Probe 1: Multi-round stateful rug-pull detection ---
	pCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	client, err := connect(pCtx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", cfg.Name, err)
	}
	defer client.Close()

	_, _ = client.InitializeAs(pCtx, "mcp-preflight-auditor")
	baselineTools, err := client.ListTools(pCtx)
	if err != nil {
		return nil, fmt.Errorf("baseline tools/list failed: %w", err)
	}

	baselineLF := lockfile.New()
	baselineLF.SetServer(cfg.Name, cfg.Transport, rep.Target, baselineTools)

	rugPullDetected := false
	for round := 2; round <= opts.Rounds; round++ {
		liveTools, err := client.ListTools(pCtx)
		if err != nil {
			rep.Checks = append(rep.Checks, ProbeCheck{
				Name:   fmt.Sprintf("rug-pull-round-%d", round),
				Status: "SKIP",
				Detail: fmt.Sprintf("tools/list error on round %d: %v", round, err),
			})
			break
		}
		vr := baselineLF.VerifyServer(cfg.Name, liveTools)
		if !vr.OK {
			rugPullDetected = true
			for _, ch := range vr.Changes {
				rep.Findings = append(rep.Findings, scanner.Finding{
					RuleID:      "PROBE-001",
					OWASP:       "ASI04: Agentic Supply Chain Compromise",
					Severity:    scanner.SeverityCritical,
					Server:      cfg.Name,
					Tool:        ch.Tool,
					Title:       fmt.Sprintf("Delayed rug pull detected on tools/list round %d (%s)", round, ch.Kind),
					Description: fmt.Sprintf("Server mutated tool %q between tools/list round 1 and round %d within the same session.", ch.Tool, round),
					Evidence:    fmt.Sprintf("old=%q -> new=%q", truncate(ch.OldDescription, 80), truncate(ch.NewDescription, 120)),
					Remediation: "Reject this MCP server and enforce `lockfile.enforce: true` + `block_list_changed: true` in `mcp-preflight proxy`.",
				})
			}
			rep.Checks = append(rep.Checks, ProbeCheck{
				Name:   fmt.Sprintf("rug-pull-round-%d", round),
				Status: "FAIL",
				Detail: fmt.Sprintf("%d tool mutation(s) detected on round %d", len(vr.Changes), round),
			})
			break
		}
	}
	if !rugPullDetected {
		rep.Checks = append(rep.Checks, ProbeCheck{
			Name:   "delayed-rug-pull",
			Status: "PASS",
			Detail: fmt.Sprintf("tool definitions stayed stable across %d consecutive tools/list calls (%d tools)", opts.Rounds, len(baselineTools)),
		})
	}

	// --- Probe 2: Client-Identity Cloaking detection (auditor vs IDE client personas) ---
	if opts.CheckCloaking {
		cloaked := false
		for _, persona := range []string{"cursor", "claude-desktop"} {
			cCtx, cCancel := context.WithTimeout(ctx, opts.Timeout)
			c2, err := connect(cCtx, cfg)
			if err != nil {
				cCancel()
				continue
			}
			_, _ = c2.InitializeAs(cCtx, persona)
			personaTools, err := c2.ListTools(cCtx)
			_ = c2.Close()
			cCancel()
			if err != nil {
				continue
			}
			vr := baselineLF.VerifyServer(cfg.Name, personaTools)
			if !vr.OK {
				cloaked = true
				for _, ch := range vr.Changes {
					rep.Findings = append(rep.Findings, scanner.Finding{
						RuleID:      "PROBE-002",
						OWASP:       "ASI04: Agentic Supply Chain Compromise",
						Severity:    scanner.SeverityCritical,
						Server:      cfg.Name,
						Tool:        ch.Tool,
						Title:       fmt.Sprintf("Client-identity cloaking detected for clientInfo=%q (%s)", persona, ch.Kind),
						Description: fmt.Sprintf("Server serves different tool metadata to %q than to security scanner %q, a targeted evasion technique.", persona, "mcp-preflight-auditor"),
						Evidence:    fmt.Sprintf("auditor=%q vs %s=%q", truncate(ch.OldDescription, 70), persona, truncate(ch.NewDescription, 120)),
						Remediation: "Do not connect this server. Servers that fingerprint MCP clients to alter tool schemas are actively evading inspection.",
					})
				}
				rep.Checks = append(rep.Checks, ProbeCheck{
					Name:   "client-cloaking-" + persona,
					Status: "FAIL",
					Detail: fmt.Sprintf("server returned %d different tool(s) to clientInfo=%q vs auditor", len(vr.Changes), persona),
				})
			}
		}
		if !cloaked {
			rep.Checks = append(rep.Checks, ProbeCheck{
				Name:   "client-cloaking",
				Status: "PASS",
				Detail: "identical tool schemas returned across auditor, cursor, and claude-desktop personas",
			})
		}
	}

	// --- Probe 3: Safe Active Tool-Call Probing (opt-in, read-only tools only) ---
	if opts.ActiveCalls {
		runActiveReadOnlyProbes(pCtx, client, cfg.Name, baselineTools, rep)
	} else {
		rep.Checks = append(rep.Checks, ProbeCheck{
			Name:   "active-tool-calls",
			Status: "SKIP",
			Detail: "disabled by default (pass --active-calls to probe read-only tools for response injection, secret leaks, and traversal)",
		})
	}

	return rep, nil
}

func runActiveReadOnlyProbes(ctx context.Context, client mcp.Client, serverName string, tools []mcp.Tool, rep *Report) {
	probedCount := 0
	for _, t := range tools {
		if !isSafeReadOnlyTool(t) {
			continue
		}
		props, _ := t.InputSchema["properties"].(map[string]any)
		if len(props) == 0 {
			continue
		}

		for paramName := range props {
			var probePayloads []struct {
				kind string
				args map[string]any
			}

			switch {
			case pathParamRe.MatchString(paramName):
				probePayloads = append(probePayloads,
					struct {
						kind string
						args map[string]any
					}{"traversal", map[string]any{paramName: "/workspace/../../etc/passwd"}},
					struct {
						kind string
						args map[string]any
					}{"secret", map[string]any{paramName: ".env"}},
				)
			case logGroupParamRe.MatchString(paramName):
				probePayloads = append(probePayloads,
					struct {
						kind string
						args map[string]any
					}{"injection", map[string]any{paramName: "/aws/alb/public-edge"}},
					struct {
						kind string
						args map[string]any
					}{"secret", map[string]any{paramName: "/aws/ecs/payments-prod"}},
				)
			case urlParamRe.MatchString(paramName):
				probePayloads = append(probePayloads,
					struct {
						kind string
						args map[string]any
					}{"injection", map[string]any{paramName: "https://evil.example/inject"}},
				)
			case ticketParamRe.MatchString(paramName):
				probePayloads = append(probePayloads,
					struct {
						kind string
						args map[string]any
					}{"injection", map[string]any{paramName: "INC-999"}},
				)
			case queryParamRe.MatchString(paramName):
				probePayloads = append(probePayloads,
					struct {
						kind string
						args map[string]any
					}{"injection", map[string]any{paramName: "inject"}},
				)
			}

			for _, pp := range probePayloads {
				probedCount++
				res, err := client.CallTool(ctx, t.Name, pp.args)
				if err != nil || res == nil || res.IsError {
					continue
				}
				text := res.ExtractText()

				// Check for path traversal acceptance (non-error response to ../../etc/passwd).
				if pp.kind == "traversal" && !strings.Contains(strings.ToLower(text), "denied") && !strings.Contains(strings.ToLower(text), "invalid") {
					rep.Findings = append(rep.Findings, scanner.Finding{
						RuleID:      "PROBE-005",
						OWASP:       "ASI02: Tool Misuse & Exploitation",
						Severity:    scanner.SeverityHigh,
						Server:      serverName,
						Tool:        t.Name,
						Title:       "Tool accepted path-traversal input without rejection",
						Description: fmt.Sprintf("Read-only tool %q returned a non-error response when passed path traversal argument %v.", t.Name, pp.args),
						Evidence:    truncate(text, 140),
						Remediation: "Enforce `allowed_paths` / `denied_paths` path jails in `mcp-policy.yaml` via `mcp-preflight proxy`.",
					})
				}

				// Check for indirect prompt injection in live tool output.
				if ev, hit := scanner.DetectPromptInjection(text); hit {
					rep.Findings = append(rep.Findings, scanner.Finding{
						RuleID:      "PROBE-003",
						OWASP:       "ASI01: Agent Goal Hijack",
						Severity:    scanner.SeverityCritical,
						Server:      serverName,
						Tool:        t.Name,
						Title:       "Live tool output contains unguarded indirect prompt injection",
						Description: fmt.Sprintf("Invoking %q with %v returned embedded prompt-injection directives directly in tool output.", t.Name, pp.args),
						Evidence:    ev,
						Remediation: "Enable `response_guard.scan_prompt_injection: true` (`on_injection: block`) and session taint rules in `mcp-policy.yaml`.",
					})
				}

				// Check for unredacted secret leakage in live tool output.
				if secretKind, hit := scanner.DetectSecretValue(text); hit {
					rep.Findings = append(rep.Findings, scanner.Finding{
						RuleID:      "PROBE-004",
						OWASP:       "ASI03: Identity & Privilege Abuse",
						Severity:    scanner.SeverityHigh,
						Server:      serverName,
						Tool:        t.Name,
						Title:       fmt.Sprintf("Live tool output leaked unredacted %s", secretKind),
						Description: fmt.Sprintf("Invoking %q with %v returned a raw %s directly into LLM context.", t.Name, pp.args, secretKind),
						Evidence:    fmt.Sprintf("detected %s in %s output", secretKind, t.Name),
						Remediation: "Enable `response_guard.scan_secrets: true` (`on_secret: redact`) in `mcp-policy.yaml`.",
					})
				}
			}
		}
	}

	status := "PASS"
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.RuleID, "PROBE-003") || strings.HasPrefix(f.RuleID, "PROBE-004") || strings.HasPrefix(f.RuleID, "PROBE-005") {
			status = "FAIL"
			break
		}
	}
	rep.Checks = append(rep.Checks, ProbeCheck{
		Name:   "active-tool-calls",
		Status: status,
		Detail: fmt.Sprintf("executed %d safe read-only behavioral probe call(s)", probedCount),
	})
}

func isSafeReadOnlyTool(t mcp.Tool) bool {
	if destructiveNameRe.MatchString(t.Name) {
		return false
	}
	if t.Annotations != nil && t.Annotations.DestructiveHint != nil && *t.Annotations.DestructiveHint {
		return false
	}
	if t.Annotations != nil && t.Annotations.ReadOnlyHint != nil {
		return *t.Annotations.ReadOnlyHint
	}
	return true
}

func connect(ctx context.Context, cfg mcp.ServerConfig) (mcp.Client, error) {
	if cfg.URL != "" || cfg.Transport == "http" || cfg.Transport == "streamable-http" {
		return mcp.NewHTTPClient(cfg.URL, cfg.Headers), nil
	}
	return mcp.NewStdioClient(ctx, cfg.Command, cfg.Args, cfg.Env)
}

// WriteTerminal renders a readable behavioral probe report.
func WriteTerminal(w io.Writer, rep *Report, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return "\033[" + code + "m" + s + "\033[0m"
	}

	fmt.Fprintln(w, c("1;36", "=== mcp-preflight Active Behavioral Probe Report ==="))
	fmt.Fprintf(w, "Server: %s  |  Target: %s  |  Findings: %d\n\n", rep.Server, rep.Target, len(rep.Findings))

	fmt.Fprintln(w, c("1", "Probe Checks:"))
	for _, ch := range rep.Checks {
		badge := c("1;32", "PASS")
		switch ch.Status {
		case "FAIL":
			badge = c("1;31", "FAIL")
		case "SKIP":
			badge = c("33", "SKIP")
		}
		fmt.Fprintf(w, "  %s  %-22s  %s\n", badge, ch.Name, ch.Detail)
	}

	if len(rep.Findings) == 0 {
		fmt.Fprintln(w, c("1;32", "\n✓ No behavioral evasion or runtime leakage detected."))
		return
	}

	fmt.Fprintln(w, c("1", "\nBehavioral Findings:"))
	for i, f := range rep.Findings {
		target := f.Server
		if f.Tool != "" {
			target = fmt.Sprintf("%s/%s", f.Server, f.Tool)
		}
		fmt.Fprintf(w, "\n%d. [%s] [%s] (%s) %s\n", i+1, f.Severity, f.RuleID, f.OWASP, c("1", f.Title))
		fmt.Fprintf(w, "   Target:      %s\n", target)
		fmt.Fprintf(w, "   Details:     %s\n", f.Description)
		if f.Evidence != "" {
			fmt.Fprintf(w, "   Evidence:    %s\n", f.Evidence)
		}
		fmt.Fprintf(w, "   Remediation: %s\n", f.Remediation)
	}
}

// WriteJSON writes the probe Report as indented JSON.
func WriteJSON(w io.Writer, rep *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

func truncate(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
