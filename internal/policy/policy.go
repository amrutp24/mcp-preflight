package policy

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Policy defines declarative runtime guardrails enforced by `mcp-preflight proxy` and verified by `mcp-preflight test`.
type Policy struct {
	Version       int                 `yaml:"version" json:"version"`
	Server        string              `yaml:"server,omitempty" json:"server,omitempty"`
	DefaultAction string              `yaml:"default_action" json:"default_action"` // "allow" or "deny"
	Lockfile      LockfilePolicy      `yaml:"lockfile,omitempty" json:"lockfile,omitempty"`
	Global        GlobalPolicy        `yaml:"global,omitempty" json:"global,omitempty"`
	Taint         TaintPolicy         `yaml:"taint,omitempty" json:"taint,omitempty"`
	ResponseGuard ResponseGuardPolicy `yaml:"response_guard,omitempty" json:"response_guard,omitempty"`
	Tools         map[string]ToolRule `yaml:"tools,omitempty" json:"tools,omitempty"`
}

// LockfilePolicy controls anti-rug-pull verification at runtime.
type LockfilePolicy struct {
	Path             string `yaml:"path,omitempty" json:"path,omitempty"`
	Enforce          bool   `yaml:"enforce,omitempty" json:"enforce,omitempty"`
	BlockListChanged bool   `yaml:"block_list_changed,omitempty" json:"block_list_changed,omitempty"`
}

// GlobalPolicy applies across every tool invocation.
type GlobalPolicy struct {
	BlockSecretsInArgs bool `yaml:"block_secrets_in_args,omitempty" json:"block_secrets_in_args,omitempty"`
	MaxIdenticalCalls  int  `yaml:"max_identical_calls,omitempty" json:"max_identical_calls,omitempty"`
	MaxCallsPerMinute  int  `yaml:"max_calls_per_minute,omitempty" json:"max_calls_per_minute,omitempty"`
}

// TaintPolicy tracks untrusted external data entering a session and blocks sensitive sinks afterward.
type TaintPolicy struct {
	Enabled bool        `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Rules   []TaintRule `yaml:"rules,omitempty" json:"rules,omitempty"`
}

// TaintRule blocks specified sink tools after any source tool has run in the same session.
type TaintRule struct {
	Name         string   `yaml:"name" json:"name"`
	Sources      []string `yaml:"sources" json:"sources"`
	BlockedSinks []string `yaml:"blocked_sinks" json:"blocked_sinks"`
	Reason       string   `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// ResponseGuardPolicy inspects tool outputs before returning them to the LLM.
type ResponseGuardPolicy struct {
	ScanPromptInjection bool   `yaml:"scan_prompt_injection,omitempty" json:"scan_prompt_injection,omitempty"`
	ScanSecrets         bool   `yaml:"scan_secrets,omitempty" json:"scan_secrets,omitempty"`
	OnInjection         string `yaml:"on_injection,omitempty" json:"on_injection,omitempty"` // allow | warn | block
	OnSecret            string `yaml:"on_secret,omitempty" json:"on_secret,omitempty"`       // allow | warn | redact | block
}

// ToolRule governs a specific tool (or wildcard pattern like "github_*").
type ToolRule struct {
	Action             string             `yaml:"action" json:"action"` // "allow" or "deny"
	Reason             string             `yaml:"reason,omitempty" json:"reason,omitempty"`
	RateLimitPerMinute int                `yaml:"rate_limit_per_minute,omitempty" json:"rate_limit_per_minute,omitempty"`
	Args               map[string]ArgRule `yaml:"args,omitempty" json:"args,omitempty"`
}

// ArgRule constrains a single named argument on a tool call.
type ArgRule struct {
	Required       bool     `yaml:"required,omitempty" json:"required,omitempty"`
	AllowedPaths   []string `yaml:"allowed_paths,omitempty" json:"allowed_paths,omitempty"`
	DeniedPaths    []string `yaml:"denied_paths,omitempty" json:"denied_paths,omitempty"`
	AllowedDomains []string `yaml:"allowed_domains,omitempty" json:"allowed_domains,omitempty"`
	DeniedDomains  []string `yaml:"denied_domains,omitempty" json:"denied_domains,omitempty"`
	AllowRegex     string   `yaml:"allow_regex,omitempty" json:"allow_regex,omitempty"`
	DenyRegex      string   `yaml:"deny_regex,omitempty" json:"deny_regex,omitempty"`
	Enum           []string `yaml:"enum,omitempty" json:"enum,omitempty"`
	MaxLength      int      `yaml:"max_length,omitempty" json:"max_length,omitempty"`
}

// Load reads and validates a YAML policy file from disk.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy %s: %w", path, err)
	}
	return Parse(data)
}

// Parse decodes and validates YAML policy bytes.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse policy yaml: %w", err)
	}
	if p.Version == 0 {
		p.Version = 1
	}
	p.DefaultAction = strings.ToLower(strings.TrimSpace(p.DefaultAction))
	if p.DefaultAction == "" {
		p.DefaultAction = "deny"
	}
	if p.DefaultAction != "allow" && p.DefaultAction != "deny" {
		return nil, fmt.Errorf("invalid default_action %q (must be 'allow' or 'deny')", p.DefaultAction)
	}
	for name, tr := range p.Tools {
		act := strings.ToLower(strings.TrimSpace(tr.Action))
		if act == "" {
			act = "allow"
		}
		if act != "allow" && act != "deny" {
			return nil, fmt.Errorf("invalid action %q for tool %q", tr.Action, name)
		}
		tr.Action = act
		p.Tools[name] = tr
	}
	if p.ResponseGuard.OnInjection == "" {
		p.ResponseGuard.OnInjection = "block"
	}
	if p.ResponseGuard.OnSecret == "" {
		p.ResponseGuard.OnSecret = "redact"
	}
	return &p, nil
}

// StarterYAML returns a clean, annotated starter mcp-policy.yaml template.
func StarterYAML(serverName string) string {
	if serverName == "" {
		serverName = "my-mcp-server"
	}
	return fmt.Sprintf(`version: 1
server: %s
default_action: deny

lockfile:
  path: mcp.lock.json
  enforce: true
  block_list_changed: true

global:
  block_secrets_in_args: true
  max_identical_calls: 3
  max_calls_per_minute: 60

taint:
  enabled: true
  rules:
    - name: block-exfil-after-untrusted-read
      sources: ["fetch_url", "read_email", "web_search"]
      blocked_sinks: ["send_email", "run_shell", "http_post"]
      reason: "Blocked outbound/exec tool after untrusted external content entered the session (OWASP ASI01)"

response_guard:
  scan_prompt_injection: true
  scan_secrets: true
  on_injection: block   # allow | warn | block
  on_secret: redact     # allow | warn | redact | block

tools:
  read_file:
    action: allow
    rate_limit_per_minute: 30
    args:
      path:
        required: true
        allowed_paths: ["/workspace", "/tmp"]
        denied_paths: ["~/.ssh", "/etc", ".env", "*.pem", "*.key"]

  fetch_url:
    action: allow
    args:
      url:
        required: true
        denied_domains: ["169.254.169.254", "localhost", "127.0.0.1", "*.internal"]

  send_email:
    action: allow
    args:
      to:
        required: true
        allow_regex: "^[^@]+@example\\.com$"

  run_shell:
    action: deny
    reason: "Arbitrary shell execution is prohibited by policy"
`, serverName)
}
