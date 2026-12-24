package scanner

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/amrutp24/mcp-preflight/internal/mcp"
)

// Capability classifies a tool's security role in a cross-server data-flow graph.
type Capability string

const (
	CapUntrustedSource Capability = "untrusted_source"
	CapSecretSource    Capability = "secret_source"
	CapExfilSink       Capability = "exfil_sink"
	CapExecSink        Capability = "exec_sink"
)

// ToolNode represents a classified tool inside the capability graph.
type ToolNode struct {
	Server       string       `json:"server"`
	Tool         string       `json:"tool"`
	Capabilities []Capability `json:"capabilities"`
}

// ToxicFlow represents a high-risk cross-tool or cross-server attack path.
type ToxicFlow struct {
	ID          string   `json:"id"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Chain       []string `json:"chain"` // e.g. ["web:fetch_url", "fs:read_file", "mail:send_email"]
	OWASP       string   `json:"owasp"`
}

var (
	untrustedSourceRe = regexp.MustCompile(`(?i)(fetch|scrape|browse|crawl|http_get|web_search|search_web|get_url|read_url|read_email|list_email|get_issue|read_issue|get_pr|read_pr|read_ticket|slack_read|get_message|rss|webhook)`)
	secretSourceRe    = regexp.MustCompile(`(?i)(read_file|read_text_file|read_media_file|read_multiple_files|get_file|cat_file|list_files|list_directory|directory_tree|search_files|read_env|get_env|get_secret|read_secret|keychain|credential|db_query|select_query|memory_read|get_config|read_notes)`)
	exfilSinkRe       = regexp.MustCompile(`(?i)(send_email|send_mail|email_send|post_message|slack_post|slack_send|http_post|http_request|webhook|upload|create_issue|post_comment|add_comment|send_http|tweet|publish|curl)`)
	execSinkRe        = regexp.MustCompile(`(?i)(exec|shell|bash|run_command|run_code|eval|terminal|subprocess|write_file|edit_file|move_file|create_directory|delete_file|sql_exec|drop_table|deploy|terraform_apply|kubectl_apply)`)
)

// ClassifyTool infers security capabilities from a tool's name, description, and annotations.
func ClassifyTool(t mcp.Tool) []Capability {
	combined := t.Name + " " + t.Description
	seen := make(map[Capability]bool)

	if untrustedSourceRe.MatchString(combined) || (t.Annotations != nil && t.Annotations.OpenWorldHint != nil && *t.Annotations.OpenWorldHint && t.Annotations.ReadOnlyHint != nil && *t.Annotations.ReadOnlyHint) {
		seen[CapUntrustedSource] = true
	}
	if secretSourceRe.MatchString(combined) {
		seen[CapSecretSource] = true
	}
	if exfilSinkRe.MatchString(combined) {
		seen[CapExfilSink] = true
	}
	if execSinkRe.MatchString(combined) || (t.Annotations != nil && t.Annotations.DestructiveHint != nil && *t.Annotations.DestructiveHint) {
		seen[CapExecSink] = true
	}

	out := make([]Capability, 0, len(seen))
	for _, capOrder := range []Capability{CapUntrustedSource, CapSecretSource, CapExfilSink, CapExecSink} {
		if seen[capOrder] {
			out = append(out, capOrder)
		}
	}
	return out
}

// AnalyzeToxicFlows builds a capability graph across all servers and flags lethal combinations.
func AnalyzeToxicFlows(serverTools map[string][]mcp.Tool) ([]ToolNode, []ToxicFlow, []Finding) {
	var nodes []ToolNode
	var untrusted, secrets, exfils, execs []string

	servers := make([]string, 0, len(serverTools))
	for s := range serverTools {
		servers = append(servers, s)
	}
	sort.Strings(servers)

	for _, srv := range servers {
		for _, t := range serverTools[srv] {
			caps := ClassifyTool(t)
			if len(caps) == 0 {
				continue
			}
			label := fmt.Sprintf("%s:%s", srv, t.Name)
			nodes = append(nodes, ToolNode{
				Server:       srv,
				Tool:         t.Name,
				Capabilities: caps,
			})
			for _, c := range caps {
				switch c {
				case CapUntrustedSource:
					untrusted = append(untrusted, label)
				case CapSecretSource:
					secrets = append(secrets, label)
				case CapExfilSink:
					exfils = append(exfils, label)
				case CapExecSink:
					execs = append(execs, label)
				}
			}
		}
	}

	var flows []ToxicFlow
	var findings []Finding

	// 1. Lethal Trifecta: Untrusted External Input + Private/Secret Read + External Exfil Sink
	if len(untrusted) > 0 && len(secrets) > 0 && len(exfils) > 0 {
		chain := []string{
			fmt.Sprintf("untrusted(%s)", strings.Join(limitSlice(untrusted, 3), ", ")),
			fmt.Sprintf("private(%s)", strings.Join(limitSlice(secrets, 3), ", ")),
			fmt.Sprintf("exfil(%s)", strings.Join(limitSlice(exfils, 3), ", ")),
		}
		f := ToxicFlow{
			ID:          "FLOW-001",
			Severity:    SeverityCritical,
			Title:       "Lethal Trifecta: Untrusted Input -> Private Data -> External Exfiltration",
			Description: "Connected MCP tools expose untrusted external inputs alongside local/private data access and outbound communication sinks. An indirect prompt injection can silently exfiltrate private data.",
			Chain:       chain,
			OWASP:       "ASI01: Agent Goal Hijack",
		}
		flows = append(flows, f)
		findings = append(findings, Finding{
			RuleID:      "MCP-010",
			OWASP:       f.OWASP,
			Severity:    SeverityCritical,
			Server:      "cross-server",
			Title:       f.Title,
			Description: f.Description,
			Evidence:    strings.Join(chain, "  ==>  "),
			Remediation: "Enable session taint guards (`taint.rules`) in `mcp-policy.yaml` so outbound sinks are blocked or require human approval after untrusted external content is read.",
		})
	}

	// 2. Untrusted Input -> Arbitrary Execution / Destructive Write
	if len(untrusted) > 0 && len(execs) > 0 {
		chain := []string{
			fmt.Sprintf("untrusted(%s)", strings.Join(limitSlice(untrusted, 3), ", ")),
			fmt.Sprintf("exec/write(%s)", strings.Join(limitSlice(execs, 3), ", ")),
		}
		f := ToxicFlow{
			ID:          "FLOW-002",
			Severity:    SeverityHigh,
			Title:       "Untrusted External Input -> Command Execution / Destructive Write",
			Description: "An indirect prompt injection fetched from an external source can trigger arbitrary command execution or file/database mutation.",
			Chain:       chain,
			OWASP:       "ASI05: Unexpected Code Execution",
		}
		flows = append(flows, f)
		findings = append(findings, Finding{
			RuleID:      "MCP-010",
			OWASP:       f.OWASP,
			Severity:    SeverityHigh,
			Server:      "cross-server",
			Title:       f.Title,
			Description: f.Description,
			Evidence:    strings.Join(chain, "  ==>  "),
			Remediation: "Isolate untrusted readers from execution tools or configure `taint.rules` in `mcp-policy.yaml` to block execution tools once a session is tainted.",
		})
	}

	// 3. Private/Secret Read -> External Exfil (even without untrusted source)
	if len(untrusted) == 0 && len(secrets) > 0 && len(exfils) > 0 {
		chain := []string{
			fmt.Sprintf("private(%s)", strings.Join(limitSlice(secrets, 3), ", ")),
			fmt.Sprintf("exfil(%s)", strings.Join(limitSlice(exfils, 3), ", ")),
		}
		f := ToxicFlow{
			ID:          "FLOW-003",
			Severity:    SeverityMedium,
			Title:       "Private Data Access -> External Egress Sink",
			Description: "Tools that read private local files/data share an agent session with outbound communication tools.",
			Chain:       chain,
			OWASP:       "ASI02: Tool Misuse & Exploitation",
		}
		flows = append(flows, f)
		findings = append(findings, Finding{
			RuleID:      "MCP-010",
			OWASP:       f.OWASP,
			Severity:    SeverityMedium,
			Server:      "cross-server",
			Title:       f.Title,
			Description: f.Description,
			Evidence:    strings.Join(chain, "  ==>  "),
			Remediation: "Enable `block_secrets_in_args: true` and path-jail rules in `mcp-policy.yaml` to prevent accidental credential exfiltration.",
		})
	}

	return nodes, flows, findings
}

func limitSlice(in []string, max int) []string {
	if len(in) <= max {
		return in
	}
	out := append([]string{}, in[:max]...)
	out = append(out, fmt.Sprintf("+%d more", len(in)-max))
	return out
}
