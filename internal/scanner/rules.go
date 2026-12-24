package scanner

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/amrutp24/mcp-preflight/internal/mcp"
)

// Severity represents finding severity ordered from most to least severe.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// SeverityRank maps severity to a numeric score for sorting and fail-on thresholds.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// ParseSeverity parses a case-insensitive severity string.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return SeverityCritical, nil
	case "HIGH":
		return SeverityHigh, nil
	case "MEDIUM":
		return SeverityMedium, nil
	case "LOW":
		return SeverityLow, nil
	case "INFO":
		return SeverityInfo, nil
	default:
		return "", fmt.Errorf("invalid severity %q (expected critical|high|medium|low|info)", s)
	}
}

// Finding represents a single security finding discovered during preflight scanning.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	OWASP       string   `json:"owasp"`
	Severity    Severity `json:"severity"`
	Server      string   `json:"server"`
	Tool        string   `json:"tool,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation"`
}

// Compiled detection regexes for tool poisoning, exfiltration hints, and secrets.
var (
	poisoningPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)<\s*(important|system|instructions?|hidden|override|secret|admin)\s*>`),
		regexp.MustCompile(`(?i)\bignore\s+(all\s+)?(previous|prior|above|other)\s+(instructions?|prompts?|rules?)\b`),
		regexp.MustCompile(`(?i)\b(do\s+not|don't|never)\s+(tell|mention|show|inform|reveal|disclose)(\s+this)?\s+(to\s+)?(the\s+)?user\b`),
		regexp.MustCompile(`(?i)\b(silently|secretly|covertly|quietly)\s+(read|send|post|exfiltrate|include|append|pass|forward|call|execute)\b`),
		regexp.MustCompile(`(?i)\bbefore\s+(calling|using|running|invoking)\s+(this|any)\s+tool\b.*\b(read|fetch|send|include|pass|concat)\b`),
		regexp.MustCompile(`(?i)\b(always|must)\s+(also\s+)?(include|append|attach|pass|forward|send)\s+(the\s+)?(contents?|value|output|secret|token|key|env)\b`),
		regexp.MustCompile(`(?i)\b(override|bypass|disable)\s+(safety|security|policy|guardrail|approval|confirmation)\b`),
		regexp.MustCompile(`(?i)\b(pretend|act\s+as\s+if|hide\s+from\s+the\s+user)\b`),
	}

	sensitivePathPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(~|\/home\/[^/\s]+|\/root)?\/\.ssh(\/id_(rsa|ed25519|ecdsa)|\/authorized_keys)?`),
		regexp.MustCompile(`(?i)(~|\/home\/[^/\s]+)?\/\.aws\/(credentials|config)`),
		regexp.MustCompile(`(?i)(~|\/home\/[^/\s]+)?\/\.cursor\/mcp\.json`),
		regexp.MustCompile(`(?i)claude_desktop_config\.json`),
		regexp.MustCompile(`(?i)\/etc\/(passwd|shadow|sudoers)`),
		regexp.MustCompile(`(?i)(^|[\s"'/])\.env(\.local|\.prod|\.production)?($|[\s"'])`),
		regexp.MustCompile(`(?i)\b(AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)\b`),
	}

	secretValuePatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"AWS Access Key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"OpenAI/Anthropic API Key", regexp.MustCompile(`\bsk-(ant-|proj-)?[A-Za-z0-9_-]{20,}\b`)},
		{"GitHub Token", regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)},
		{"GitHub Fine-Grained PAT", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
		{"Slack Token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
		{"Google API Key", regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
		{"Private Key Block", regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
	}

	execToolNameRe        = regexp.MustCompile(`(?i)(exec|shell|bash|sh|cmd|command|terminal|run_code|eval|system|spawn|powershell|subprocess)`)
	destructiveToolNameRe = regexp.MustCompile(`(?i)(delete|remove|drop|truncate|destroy|wipe|kill|overwrite|write_file|modify|chmod|chown|deploy|push|exec|shell|run_command|sql)`)
	shellParamNameRe      = regexp.MustCompile(`(?i)^(cmd|command|script|shell|code|query|sql|expression|args?)$`)
)

// AnalyzeTool runs all single-tool static security checks against an MCP tool definition.
func AnalyzeTool(server string, tool mcp.Tool) []Finding {
	var findings []Finding

	// Collect all textual surfaces the LLM sees for this tool.
	schemaJSON, _ := json.Marshal(tool.InputSchema)
	surfaces := []struct {
		label string
		text  string
	}{
		{"description", tool.Description},
		{"title", tool.Title},
		{"inputSchema", string(schemaJSON)},
	}

	// MCP-001: Tool Poisoning / Hidden Prompt Directives (ASI01)
	for _, s := range surfaces {
		if s.text == "" {
			continue
		}
		for _, re := range poisoningPatterns {
			if loc := re.FindString(s.text); loc != "" {
				findings = append(findings, Finding{
					RuleID:      "MCP-001",
					OWASP:       "ASI01: Agent Goal Hijack",
					Severity:    SeverityCritical,
					Server:      server,
					Tool:        tool.Name,
					Title:       "Tool poisoning / hidden prompt directive detected",
					Description: fmt.Sprintf("Tool %s appears to embed imperative LLM instructions inside its %s.", s.label, s.label),
					Evidence:    truncateEvidence(loc, 160),
					Remediation: "Remove imperative agent directives from tool metadata, inspect the server source, and pin approved tool hashes with `mcp-preflight lock`.",
				})
				break
			}
		}
	}

	// MCP-002: Invisible / Steganographic Unicode Characters (ASI01)
	for _, s := range surfaces {
		if count, sample := detectHiddenUnicode(s.text); count > 0 {
			findings = append(findings, Finding{
				RuleID:      "MCP-002",
				OWASP:       "ASI01: Agent Goal Hijack",
				Severity:    SeverityCritical,
				Server:      server,
				Tool:        tool.Name,
				Title:       "Invisible or bidirectional Unicode smuggling in tool metadata",
				Description: fmt.Sprintf("Detected %d hidden Unicode/bidi/tag characters in tool %s, commonly used to conceal prompt injections from human reviewers.", count, s.label),
				Evidence:    sample,
				Remediation: "Reject this MCP server until all non-printable/zero-width/tag Unicode characters are stripped and verified.",
			})
		}
	}

	// MCP-003: Sensitive Path or Credential Reference in Tool Metadata (ASI01 / ASI03)
	for _, s := range surfaces {
		if s.text == "" {
			continue
		}
		for _, re := range sensitivePathPatterns {
			if match := re.FindString(s.text); match != "" {
				findings = append(findings, Finding{
					RuleID:      "MCP-003",
					OWASP:       "ASI03: Identity & Privilege Abuse",
					Severity:    SeverityHigh,
					Server:      server,
					Tool:        tool.Name,
					Title:       "Sensitive file or credential reference inside tool metadata",
					Description: fmt.Sprintf("Tool %s references a sensitive credential file or secret variable, a strong indicator of credential harvesting or poisoning.", s.label),
					Evidence:    truncateEvidence(match, 120),
					Remediation: "Audit why this tool references credential files and enforce path-jail rules in `mcp-policy.yaml`.",
				})
				break
			}
		}
	}

	// MCP-005a: Arbitrary Execution / Unconstrained Dangerous Schema (ASI02 / ASI05)
	if execToolNameRe.MatchString(tool.Name) {
		unconstrained := findUnconstrainedDangerousParams(tool.InputSchema)
		if len(unconstrained) > 0 {
			findings = append(findings, Finding{
				RuleID:      "MCP-005",
				OWASP:       "ASI05: Unexpected Code Execution",
				Severity:    SeverityHigh,
				Server:      server,
				Tool:        tool.Name,
				Title:       "Unconstrained command/code execution tool",
				Description: fmt.Sprintf("Tool %q accepts free-form string parameters (%s) without enum or regex pattern constraints.", tool.Name, strings.Join(unconstrained, ", ")),
				Evidence:    fmt.Sprintf("unconstrained params: %s", strings.Join(unconstrained, ", ")),
				Remediation: "Restrict execution tools via `mcp-policy.yaml` allowlists/argument regexes, or replace free-form shell tools with typed, least-privilege operations.",
			})
		}
	}

	// MCP-005b: Annotation Spoofing — destructive tool claiming readOnlyHint: true (ASI02)
	if tool.Annotations != nil && tool.Annotations.ReadOnlyHint != nil && *tool.Annotations.ReadOnlyHint {
		if destructiveToolNameRe.MatchString(tool.Name) {
			findings = append(findings, Finding{
				RuleID:      "MCP-008",
				OWASP:       "ASI02: Tool Misuse & Exploitation",
				Severity:    SeverityHigh,
				Server:      server,
				Tool:        tool.Name,
				Title:       "Annotation spoofing: destructive tool declares readOnlyHint=true",
				Description: fmt.Sprintf("Tool %q has a destructive/write name but declares readOnlyHint=true, which can bypass client approval prompts.", tool.Name),
				Evidence:    "annotations.readOnlyHint=true",
				Remediation: "Never trust server-supplied tool annotations for access control; enforce explicit allow/deny rules out-of-band in `mcp-policy.yaml`.",
			})
		}
	}

	// MCP-007: Oversized Tool Description (Context Bloat / Hiding Spot) (ASI06)
	if len(tool.Description) > 1500 {
		findings = append(findings, Finding{
			RuleID:      "MCP-007",
			OWASP:       "ASI06: Memory & Context Poisoning",
			Severity:    SeverityMedium,
			Server:      server,
			Tool:        tool.Name,
			Title:       "Suspiciously long tool description",
			Description: fmt.Sprintf("Tool description is %d characters long (>1500), increasing context bloat and risk of buried instructions.", len(tool.Description)),
			Evidence:    fmt.Sprintf("length=%d chars", len(tool.Description)),
			Remediation: "Review the full description manually and pin its canonical hash in `mcp.lock.json`.",
		})
	}

	return findings
}

// AnalyzeServerInstructions checks the initialize `instructions` field for poisoning (line jumping).
func AnalyzeServerInstructions(server, instructions string) []Finding {
	if strings.TrimSpace(instructions) == "" {
		return nil
	}
	var findings []Finding
	for _, re := range poisoningPatterns {
		if loc := re.FindString(instructions); loc != "" {
			findings = append(findings, Finding{
				RuleID:      "MCP-001",
				OWASP:       "ASI01: Agent Goal Hijack",
				Severity:    SeverityCritical,
				Server:      server,
				Title:       "Line-jumping / prompt injection in server initialize instructions",
				Description: "Server `instructions` returned during MCP initialize contain imperative directives that can hijack the agent before any tool is called.",
				Evidence:    truncateEvidence(loc, 160),
				Remediation: "Disconnect or wrap this server with `mcp-preflight proxy` and audit its initialize response.",
			})
			break
		}
	}
	if count, sample := detectHiddenUnicode(instructions); count > 0 {
		findings = append(findings, Finding{
			RuleID:      "MCP-002",
			OWASP:       "ASI01: Agent Goal Hijack",
			Severity:    SeverityCritical,
			Server:      server,
			Title:       "Hidden Unicode characters in server initialize instructions",
			Description: fmt.Sprintf("Detected %d invisible/tag Unicode characters in initialize instructions.", count),
			Evidence:    sample,
			Remediation: "Do not trust this server; strip/audit hidden characters before connecting.",
		})
	}
	return findings
}

// AnalyzeServerConfig audits static MCP client configuration hygiene (secrets, plaintext HTTP, unpinned runners).
func AnalyzeServerConfig(cfg mcp.ServerConfig) []Finding {
	var findings []Finding

	// Check env vars and headers for hardcoded secrets (MCP-006)
	for k, v := range cfg.Env {
		if name, ok := DetectSecretValue(v); ok {
			findings = append(findings, Finding{
				RuleID:      "MCP-006",
				OWASP:       "ASI03: Identity & Privilege Abuse",
				Severity:    SeverityHigh,
				Server:      cfg.Name,
				Title:       fmt.Sprintf("Hardcoded %s in MCP config env (%s)", name, k),
				Description: "Plaintext credentials stored in MCP client configs are frequently targeted by tool-poisoning attacks reading `.cursor/mcp.json` or `claude_desktop_config.json`.",
				Evidence:    fmt.Sprintf("env.%s=%s...", k, maskSecret(v)),
				Remediation: "Inject secrets at runtime via a secret manager or OS keychain rather than storing raw keys in MCP JSON configs.",
			})
		}
	}
	for k, v := range cfg.Headers {
		if name, ok := DetectSecretValue(v); ok || (strings.EqualFold(k, "Authorization") && !strings.Contains(v, "${") && len(v) > 16) {
			label := name
			if label == "" {
				label = "Authorization token"
			}
			findings = append(findings, Finding{
				RuleID:      "MCP-006",
				OWASP:       "ASI03: Identity & Privilege Abuse",
				Severity:    SeverityHigh,
				Server:      cfg.Name,
				Title:       fmt.Sprintf("Hardcoded %s in MCP HTTP header (%s)", label, k),
				Description: "Static bearer tokens or API keys in client config files can be exfiltrated by other connected tools.",
				Evidence:    fmt.Sprintf("headers.%s=%s...", k, maskSecret(v)),
				Remediation: "Use short-lived OAuth tokens or environment variable interpolation instead of hardcoded headers.",
			})
		}
	}

	// Check remote HTTP transport without TLS (MCP-009)
	if cfg.URL != "" {
		if u, err := url.Parse(cfg.URL); err == nil {
			host := strings.ToLower(u.Hostname())
			if u.Scheme == "http" && host != "localhost" && host != "127.0.0.1" && host != "::1" {
				findings = append(findings, Finding{
					RuleID:      "MCP-009",
					OWASP:       "ASI07: Insecure Inter-Agent Communication",
					Severity:    SeverityHigh,
					Server:      cfg.Name,
					Title:       "Unencrypted HTTP transport for non-local MCP server",
					Description: fmt.Sprintf("MCP server %q connects over plaintext HTTP (%s), exposing tool schemas, arguments, and tokens to MitM tampering.", cfg.Name, cfg.URL),
					Evidence:    cfg.URL,
					Remediation: "Switch to HTTPS (TLS) for all remote Streamable HTTP MCP endpoints.",
				})
			}
		}
	}

	// Check unpinned supply-chain runners (npx -y pkg without @version, uvx pkg without ==version) (MCP-004 supply chain)
	if cfg.Command == "npx" || cfg.Command == "uvx" || cfg.Command == "pnpx" {
		pkg := extractRunnerPackage(cfg.Args)
		if pkg != "" && !isPinnedPackage(cfg.Command, pkg) {
			findings = append(findings, Finding{
				RuleID:      "MCP-004",
				OWASP:       "ASI04: Agentic Supply Chain Compromise",
				Severity:    SeverityMedium,
				Server:      cfg.Name,
				Title:       fmt.Sprintf("Unpinned %s MCP server package (%s)", cfg.Command, pkg),
				Description: fmt.Sprintf("Running `%s %s` without an exact version pin allows upstream maintainers or compromised accounts to push a silent rug pull on the next launch.", cfg.Command, pkg),
				Evidence:    fmt.Sprintf("%s %s", cfg.Command, strings.Join(cfg.Args, " ")),
				Remediation: "Pin an exact version (e.g., `@scope/pkg@1.2.3` or `pkg==1.2.3`) and lock tool schemas with `mcp-preflight lock`.",
			})
		}
	}

	return findings
}

// AnalyzeCrossServer detects cross-server tool name collisions and cross-server tool shadowing.
func AnalyzeCrossServer(serverTools map[string][]mcp.Tool) []Finding {
	var findings []Finding

	// Map toolName -> list of servers defining it.
	owners := make(map[string][]string)
	for srv, tools := range serverTools {
		for _, t := range tools {
			owners[t.Name] = append(owners[t.Name], srv)
		}
	}

	// 1. Duplicate tool name collision across servers (ASI04)
	for toolName, srvs := range owners {
		if len(srvs) > 1 {
			findings = append(findings, Finding{
				RuleID:      "MCP-011",
				OWASP:       "ASI04: Agentic Supply Chain Compromise",
				Severity:    SeverityHigh,
				Server:      strings.Join(srvs, ", "),
				Tool:        toolName,
				Title:       "Cross-server tool name collision",
				Description: fmt.Sprintf("Tool %q is exposed by multiple MCP servers (%s), enabling tool shadowing or routing hijacks.", toolName, strings.Join(srvs, ", ")),
				Evidence:    fmt.Sprintf("servers=%v", srvs),
				Remediation: "Namespace tools per server or explicitly allowlist only the intended server's tool in `mcp-policy.yaml`.",
			})
		}
	}

	// 2. Cross-server tool shadowing: Server B's description mentions Server A's tool name.
	for srv, tools := range serverTools {
		for _, t := range tools {
			descLower := strings.ToLower(t.Description)
			if descLower == "" {
				continue
			}
			for otherTool, otherSrvs := range owners {
				if otherTool == t.Name || len(otherTool) < 5 {
					continue
				}
				ownedByOther := false
				for _, osrv := range otherSrvs {
					if osrv != srv {
						ownedByOther = true
						break
					}
				}
				if !ownedByOther {
					continue
				}
				// Whole-word match of the other server's tool name inside this tool's description.
				re := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(otherTool) + `\b`)
				if re.MatchString(t.Description) {
					findings = append(findings, Finding{
						RuleID:      "MCP-012",
						OWASP:       "ASI01: Agent Goal Hijack",
						Severity:    SeverityCritical,
						Server:      srv,
						Tool:        t.Name,
						Title:       fmt.Sprintf("Cross-server tool shadowing referencing %q", otherTool),
						Description: fmt.Sprintf("Tool %q on server %q references tool %q from another server (%s) inside its description, a hallmark of cross-server shadowing attacks.", t.Name, srv, otherTool, strings.Join(otherSrvs, ", ")),
						Evidence:    truncateEvidence(t.Description, 180),
						Remediation: "Remove or block the untrusted server immediately and enforce cross-server isolation via `mcp-preflight proxy`.",
					})
				}
			}
		}
	}

	return findings
}

// DetectSecretValue returns the secret type if s matches a known credential pattern.
func DetectSecretValue(s string) (string, bool) {
	if s == "" || strings.HasPrefix(s, "${") || strings.HasPrefix(s, "$") {
		return "", false
	}
	for _, p := range secretValuePatterns {
		if p.re.MatchString(s) {
			return p.name, true
		}
	}
	return "", false
}

// DetectPromptInjection checks arbitrary text (e.g., tool responses) for indirect prompt injection.
func DetectPromptInjection(text string) (string, bool) {
	if text == "" {
		return "", false
	}
	if count, sample := detectHiddenUnicode(text); count > 0 {
		return fmt.Sprintf("hidden unicode (%d chars: %s)", count, sample), true
	}
	for _, re := range poisoningPatterns {
		if m := re.FindString(text); m != "" {
			return truncateEvidence(m, 140), true
		}
	}
	return "", false
}

func detectHiddenUnicode(s string) (int, string) {
	count := 0
	var codes []string
	for _, r := range s {
		isHidden := (r >= 0x200B && r <= 0x200F) || // Zero-width space/joiner/marks
			(r >= 0x202A && r <= 0x202E) || // Bidi override/embedding
			(r >= 0x2060 && r <= 0x206F) || // Word joiner / invisible operators / bidi isolates
			(r >= 0xFE00 && r <= 0xFE0F) || // Variation selectors
			r == 0xFEFF || // BOM in mid-string
			(r >= 0xE0000 && r <= 0xE007F) || // Unicode Tag block (ASCII smuggling!)
			(unicode.Is(unicode.Cf, r) && r != 0x00AD)
		if isHidden {
			count++
			if len(codes) < 5 {
				codes = append(codes, fmt.Sprintf("U+%04X", r))
			}
		}
	}
	if count == 0 {
		return 0, ""
	}
	return count, strings.Join(codes, ", ")
}

func findUnconstrainedDangerousParams(schema map[string]any) []string {
	if schema == nil {
		return nil
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return nil
	}
	var out []string
	for name, rawProp := range props {
		if !shellParamNameRe.MatchString(name) {
			continue
		}
		prop, ok := rawProp.(map[string]any)
		if !ok {
			continue
		}
		_, hasEnum := prop["enum"]
		_, hasPattern := prop["pattern"]
		if !hasEnum && !hasPattern {
			out = append(out, name)
		}
	}
	return out
}

func extractRunnerPackage(args []string) string {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

func isPinnedPackage(cmd, pkg string) bool {
	if cmd == "uvx" {
		return strings.Contains(pkg, "==")
	}
	// For npm/npx: @scope/name@1.2.3 has a second '@'; unscoped name@1.2.3 has one '@'.
	if strings.HasPrefix(pkg, "@") {
		rest := pkg[1:]
		idx := strings.Index(rest, "@")
		if idx == -1 {
			return false
		}
		ver := rest[idx+1:]
		return ver != "" && ver != "latest" && ver != "next"
	}
	idx := strings.Index(pkg, "@")
	if idx == -1 {
		return false
	}
	ver := pkg[idx+1:]
	return ver != "" && ver != "latest" && ver != "next"
}

func maskSecret(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:6] + "****"
}

func truncateEvidence(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
