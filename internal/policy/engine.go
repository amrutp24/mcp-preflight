package policy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/amrutp24/mcp-preflight/internal/lockfile"
	"github.com/amrutp24/mcp-preflight/internal/mcp"
	"github.com/amrutp24/mcp-preflight/internal/scanner"
)

// Decision is the result of evaluating a tool call, tools/list, or tool response.
type Decision struct {
	Allowed      bool     `json:"allowed"`
	Action       string   `json:"action"` // allow | deny | redact | warn
	ErrorCode    int      `json:"error_code,omitempty"`
	Rule         string   `json:"rule,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	Warnings     []string `json:"warnings,omitempty"`
	TaintSources []string `json:"taint_sources,omitempty"`
}

type sessionState struct {
	taintedBy       map[string]bool
	globalCalls     []time.Time
	toolCalls       map[string][]time.Time
	lastCallSig     string
	identicalStreak int
}

// Engine evaluates MCP traffic against a Policy and optional Lockfile.
type Engine struct {
	Policy   *Policy
	Lockfile *lockfile.Lockfile
	Server   string

	mu       sync.Mutex
	sessions map[string]*sessionState
	nowFunc  func() time.Time
}

// NewEngine constructs a policy evaluation engine.
func NewEngine(p *Policy, lf *lockfile.Lockfile, serverName string) *Engine {
	if serverName == "" && p != nil {
		serverName = p.Server
	}
	if serverName == "" {
		serverName = "default"
	}
	return &Engine{
		Policy:   p,
		Lockfile: lf,
		Server:   serverName,
		sessions: make(map[string]*sessionState),
		nowFunc:  time.Now,
	}
}

func (e *Engine) getSession(sessionID string) *sessionState {
	if sessionID == "" {
		sessionID = "default"
	}
	st, ok := e.sessions[sessionID]
	if !ok {
		st = &sessionState{
			taintedBy: make(map[string]bool),
			toolCalls: make(map[string][]time.Time),
		}
		e.sessions[sessionID] = st
	}
	return st
}

// ResetSession clears runtime taint and rate-limit state for a session.
func (e *Engine) ResetSession(sessionID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.sessions, sessionID)
}

// EvaluateToolsList verifies a live tools/list payload against the pinned lockfile (anti-rug-pull).
func (e *Engine) EvaluateToolsList(tools []mcp.Tool) (Decision, *lockfile.VerifyResult) {
	if e.Policy == nil || !e.Policy.Lockfile.Enforce {
		return Decision{Allowed: true, Action: "allow", Rule: "lockfile.disabled"}, nil
	}
	if e.Lockfile == nil {
		return Decision{
			Allowed:   false,
			Action:    "deny",
			ErrorCode: mcp.ErrCodeRugPullBlocked,
			Rule:      "lockfile.missing",
			Reason:    "lockfile enforcement is enabled, but no lockfile is loaded",
		}, nil
	}

	res := e.Lockfile.VerifyServer(e.Server, tools)
	if !res.OK {
		return Decision{
			Allowed:   false,
			Action:    "deny",
			ErrorCode: mcp.ErrCodeRugPullBlocked,
			Rule:      "lockfile.verify",
			Reason:    fmt.Sprintf("rug-pull/schema drift blocked: %d tool change(s) detected on server %q", len(res.Changes), e.Server),
		}, &res
	}
	return Decision{Allowed: true, Action: "allow", Rule: "lockfile.verified"}, &res
}

// ShouldBlockListChanged returns true if notifications/tools/list_changed should be dropped.
func (e *Engine) ShouldBlockListChanged() bool {
	return e.Policy != nil && e.Policy.Lockfile.BlockListChanged
}

// EvaluateToolCall runs all pre-execution checks for a single tools/call request.
func (e *Engine) EvaluateToolCall(sessionID, toolName string, args map[string]any) Decision {
	if e.Policy == nil {
		return Decision{Allowed: true, Action: "allow", Rule: "no-policy"}
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	st := e.getSession(sessionID)

	// 1. Lockfile membership check (block calls to unpinned tools).
	if e.Policy.Lockfile.Enforce && e.Lockfile != nil {
		if srvLock, ok := e.Lockfile.Servers[e.Server]; ok {
			if _, pinned := srvLock.Tools[toolName]; !pinned {
				return Decision{
					Allowed:   false,
					Action:    "deny",
					ErrorCode: mcp.ErrCodeRugPullBlocked,
					Rule:      "lockfile.unpinned_tool",
					Reason:    fmt.Sprintf("tool %q is not present in pinned lockfile for server %q", toolName, e.Server),
				}
			}
		}
	}

	// 2. Tool allow/deny lookup (exact match, then wildcard match, then default_action).
	ruleName, toolRule, matched := e.matchToolRule(toolName)
	if matched {
		if toolRule.Action == "deny" {
			reason := toolRule.Reason
			if reason == "" {
				reason = fmt.Sprintf("tool %q denied by policy rule %q", toolName, ruleName)
			}
			return Decision{
				Allowed:   false,
				Action:    "deny",
				ErrorCode: mcp.ErrCodePolicyDenied,
				Rule:      "tools." + ruleName,
				Reason:    reason,
			}
		}
	} else if e.Policy.DefaultAction == "deny" {
		return Decision{
			Allowed:   false,
			Action:    "deny",
			ErrorCode: mcp.ErrCodePolicyDenied,
			Rule:      "default_action",
			Reason:    fmt.Sprintf("tool %q denied by default_action=deny", toolName),
		}
	}

	// 3. Session taint guardrails (OWASP ASI01/ASI02 — block sinks after untrusted external sources).
	if e.Policy.Taint.Enabled {
		for _, tr := range e.Policy.Taint.Rules {
			if matchesAnyPattern(toolName, tr.BlockedSinks) {
				var triggered []string
				for src := range st.taintedBy {
					if matchesAnyPattern(src, tr.Sources) {
						triggered = append(triggered, src)
					}
				}
				if len(triggered) > 0 {
					reason := tr.Reason
					if reason == "" {
						reason = fmt.Sprintf("session tainted by %v; sink tool %q is blocked by taint rule %q", triggered, toolName, tr.Name)
					}
					return Decision{
						Allowed:      false,
						Action:       "deny",
						ErrorCode:    mcp.ErrCodeTaintBlocked,
						Rule:         "taint." + tr.Name,
						Reason:       reason,
						TaintSources: triggered,
					}
				}
			}
		}
	}

	// 4. Global runaway-loop circuit breaker (consecutive identical calls).
	if e.Policy.Global.MaxIdenticalCalls > 0 {
		sigBytes, _ := json.Marshal(args)
		sig := toolName + ":" + string(sigBytes)
		if sig == st.lastCallSig {
			st.identicalStreak++
		} else {
			st.lastCallSig = sig
			st.identicalStreak = 1
		}
		if st.identicalStreak > e.Policy.Global.MaxIdenticalCalls {
			return Decision{
				Allowed:   false,
				Action:    "deny",
				ErrorCode: mcp.ErrCodeRateLimited,
				Rule:      "global.max_identical_calls",
				Reason:    fmt.Sprintf("runaway loop detected: tool %q called identically %d times (limit %d)", toolName, st.identicalStreak, e.Policy.Global.MaxIdenticalCalls),
			}
		}
	}

	// 5. Global and per-tool sliding-window rate limits.
	cutoff := now.Add(-1 * time.Minute)
	if e.Policy.Global.MaxCallsPerMinute > 0 {
		st.globalCalls = pruneTimes(st.globalCalls, cutoff)
		if len(st.globalCalls) >= e.Policy.Global.MaxCallsPerMinute {
			return Decision{
				Allowed:   false,
				Action:    "deny",
				ErrorCode: mcp.ErrCodeRateLimited,
				Rule:      "global.max_calls_per_minute",
				Reason:    fmt.Sprintf("global rate limit exceeded (%d calls/min)", e.Policy.Global.MaxCallsPerMinute),
			}
		}
	}
	if matched && toolRule.RateLimitPerMinute > 0 {
		st.toolCalls[toolName] = pruneTimes(st.toolCalls[toolName], cutoff)
		if len(st.toolCalls[toolName]) >= toolRule.RateLimitPerMinute {
			return Decision{
				Allowed:   false,
				Action:    "deny",
				ErrorCode: mcp.ErrCodeRateLimited,
				Rule:      "tools." + ruleName + ".rate_limit",
				Reason:    fmt.Sprintf("rate limit exceeded for tool %q (%d calls/min)", toolName, toolRule.RateLimitPerMinute),
			}
		}
	}

	// 6. Global secret-exfiltration scan on all argument values.
	if e.Policy.Global.BlockSecretsInArgs {
		if secretKind, keyPath := scanArgsForSecrets(args, ""); secretKind != "" {
			return Decision{
				Allowed:   false,
				Action:    "deny",
				ErrorCode: mcp.ErrCodePolicyDenied,
				Rule:      "global.block_secrets_in_args",
				Reason:    fmt.Sprintf("blocked potential %s exfiltration in argument %q", secretKind, keyPath),
			}
		}
	}

	// 7. Per-argument constraints (path jails, domain allow/deny, regex, enum, max_length).
	if matched && len(toolRule.Args) > 0 {
		for argName, argRule := range toolRule.Args {
			val, exists := args[argName]
			if !exists || val == nil {
				if argRule.Required {
					return Decision{
						Allowed:   false,
						Action:    "deny",
						ErrorCode: mcp.ErrCodePolicyDenied,
						Rule:      fmt.Sprintf("tools.%s.args.%s.required", ruleName, argName),
						Reason:    fmt.Sprintf("required argument %q missing for tool %q", argName, toolName),
					}
				}
				continue
			}
			if err := validateArgValue(argName, val, argRule); err != nil {
				return Decision{
					Allowed:   false,
					Action:    "deny",
					ErrorCode: mcp.ErrCodePolicyDenied,
					Rule:      fmt.Sprintf("tools.%s.args.%s", ruleName, argName),
					Reason:    err.Error(),
				}
			}
		}
	}

	// Allowed! Record rate-limit timestamps and mark session taint if this tool is a taint source.
	st.globalCalls = append(st.globalCalls, now)
	st.toolCalls[toolName] = append(st.toolCalls[toolName], now)

	if e.Policy.Taint.Enabled {
		for _, tr := range e.Policy.Taint.Rules {
			if matchesAnyPattern(toolName, tr.Sources) {
				st.taintedBy[toolName] = true
			}
		}
	}

	return Decision{
		Allowed: true,
		Action:  "allow",
		Rule:    "tools." + ruleName,
	}
}

// EvaluateToolResponse inspects a tool's output for indirect prompt injection and secret leaks.
// It returns a Decision and a (possibly redacted) copy of the ToolCallResult.
func (e *Engine) EvaluateToolResponse(toolName string, res *mcp.ToolCallResult) (Decision, *mcp.ToolCallResult) {
	if e.Policy == nil || res == nil {
		return Decision{Allowed: true, Action: "allow"}, res
	}
	rg := e.Policy.ResponseGuard
	if !rg.ScanPromptInjection && !rg.ScanSecrets {
		return Decision{Allowed: true, Action: "allow"}, res
	}

	// Clone content items so we never mutate caller memory in place.
	cloned := *res
	cloned.Content = make([]mcp.ContentItem, len(res.Content))
	copy(cloned.Content, res.Content)

	var warnings []string
	redacted := false

	for i, item := range cloned.Content {
		if item.Text == "" {
			continue
		}

		// 1. Indirect Prompt Injection detection inside tool output.
		if rg.ScanPromptInjection {
			if evidence, hit := scanner.DetectPromptInjection(item.Text); hit {
				switch strings.ToLower(rg.OnInjection) {
				case "block":
					return Decision{
						Allowed:   false,
						Action:    "deny",
						ErrorCode: mcp.ErrCodeResponseBlock,
						Rule:      "response_guard.prompt_injection",
						Reason:    fmt.Sprintf("blocked indirect prompt injection in %q response: %s", toolName, evidence),
					}, nil
				case "warn":
					warnings = append(warnings, fmt.Sprintf("indirect prompt injection detected in %q response: %s", toolName, evidence))
				}
			}
		}

		// 2. Secret leakage detection inside tool output.
		if rg.ScanSecrets {
			if secretName, hit := scanner.DetectSecretValue(item.Text); hit {
				switch strings.ToLower(rg.OnSecret) {
				case "block":
					return Decision{
						Allowed:   false,
						Action:    "deny",
						ErrorCode: mcp.ErrCodeResponseBlock,
						Rule:      "response_guard.secret_leak",
						Reason:    fmt.Sprintf("blocked %s leaked in %q response", secretName, toolName),
					}, nil
				case "redact":
					cloned.Content[i].Text = redactSecrets(item.Text)
					redacted = true
					warnings = append(warnings, fmt.Sprintf("redacted %s in %q response", secretName, toolName))
				case "warn":
					warnings = append(warnings, fmt.Sprintf("%s detected in %q response", secretName, toolName))
				}
			}
		}
	}

	action := "allow"
	if redacted {
		action = "redact"
	} else if len(warnings) > 0 {
		action = "warn"
	}

	return Decision{
		Allowed:  true,
		Action:   action,
		Rule:     "response_guard",
		Warnings: warnings,
	}, &cloned
}

func (e *Engine) matchToolRule(toolName string) (string, ToolRule, bool) {
	if tr, ok := e.Policy.Tools[toolName]; ok {
		return toolName, tr, true
	}
	for pattern, tr := range e.Policy.Tools {
		if strings.ContainsAny(pattern, "*?") {
			if ok, _ := path.Match(pattern, toolName); ok {
				return pattern, tr, true
			}
		}
	}
	return "default", ToolRule{}, false
}

func matchesAnyPattern(name string, patterns []string) bool {
	for _, p := range patterns {
		if p == name {
			return true
		}
		if strings.ContainsAny(p, "*?") {
			if ok, _ := path.Match(p, name); ok {
				return true
			}
		}
	}
	return false
}

func pruneTimes(ts []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for _, t := range ts {
		if t.After(cutoff) {
			ts[idx] = t
			idx++
		}
	}
	return ts[:idx]
}

func scanArgsForSecrets(v any, prefix string) (string, string) {
	switch val := v.(type) {
	case string:
		if name, ok := scanner.DetectSecretValue(val); ok {
			return name, prefix
		}
	case map[string]any:
		for k, sub := range val {
			next := k
			if prefix != "" {
				next = prefix + "." + k
			}
			if name, p := scanArgsForSecrets(sub, next); name != "" {
				return name, p
			}
		}
	case []any:
		for i, sub := range val {
			next := fmt.Sprintf("%s[%d]", prefix, i)
			if name, p := scanArgsForSecrets(sub, next); name != "" {
				return name, p
			}
		}
	}
	return "", ""
}

func validateArgValue(argName string, val any, rule ArgRule) error {
	switch v := val.(type) {
	case []any:
		if len(v) == 0 && rule.Required {
			return fmt.Errorf("required array argument %q is empty", argName)
		}
		for i, elem := range v {
			if err := validateArg(fmt.Sprintf("%s[%d]", argName, i), fmt.Sprint(elem), rule); err != nil {
				return err
			}
		}
		return nil
	case []string:
		if len(v) == 0 && rule.Required {
			return fmt.Errorf("required array argument %q is empty", argName)
		}
		for i, elem := range v {
			if err := validateArg(fmt.Sprintf("%s[%d]", argName, i), elem, rule); err != nil {
				return err
			}
		}
		return nil
	default:
		return validateArg(argName, fmt.Sprint(val), rule)
	}
}

func validateArg(argName, val string, rule ArgRule) error {
	if rule.MaxLength > 0 && len(val) > rule.MaxLength {
		return fmt.Errorf("argument %q length %d exceeds max_length %d", argName, len(val), rule.MaxLength)
	}

	if len(rule.Enum) > 0 {
		found := false
		for _, allowed := range rule.Enum {
			if val == allowed {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("argument %q value %q not in allowed enum %v", argName, val, rule.Enum)
		}
	}

	if rule.AllowRegex != "" {
		re, err := regexp.Compile(rule.AllowRegex)
		if err != nil {
			return fmt.Errorf("invalid allow_regex for %q: %w", argName, err)
		}
		if !re.MatchString(val) {
			return fmt.Errorf("argument %q value %q failed allow_regex %q", argName, val, rule.AllowRegex)
		}
	}

	if rule.DenyRegex != "" {
		re, err := regexp.Compile(rule.DenyRegex)
		if err != nil {
			return fmt.Errorf("invalid deny_regex for %q: %w", argName, err)
		}
		if re.MatchString(val) {
			return fmt.Errorf("argument %q value %q matched deny_regex %q", argName, val, rule.DenyRegex)
		}
	}

	if len(rule.DeniedPaths) > 0 || len(rule.AllowedPaths) > 0 {
		cleanVal := normalizePath(val)
		base := filepath.Base(cleanVal)

		for _, dp := range rule.DeniedPaths {
			if pathMatchesRule(cleanVal, base, dp) {
				return fmt.Errorf("argument %q path %q blocked by denied_paths rule %q", argName, val, dp)
			}
		}
		if len(rule.AllowedPaths) > 0 {
			allowed := false
			for _, ap := range rule.AllowedPaths {
				if pathMatchesRule(cleanVal, base, ap) {
					allowed = true
					break
				}
			}
			if !allowed {
				return fmt.Errorf("argument %q path %q is outside allowed_paths %v", argName, val, rule.AllowedPaths)
			}
		}
	}

	if len(rule.DeniedDomains) > 0 || len(rule.AllowedDomains) > 0 {
		host, err := extractDomain(val)
		if err != nil {
			return fmt.Errorf("argument %q is not a valid URL/domain: %w", argName, err)
		}
		for _, dd := range rule.DeniedDomains {
			if domainMatches(host, dd) {
				return fmt.Errorf("argument %q domain %q blocked by denied_domains rule %q", argName, host, dd)
			}
		}
		if len(rule.AllowedDomains) > 0 {
			allowed := false
			for _, ad := range rule.AllowedDomains {
				if domainMatches(host, ad) {
					allowed = true
					break
				}
			}
			if !allowed {
				return fmt.Errorf("argument %q domain %q is not in allowed_domains %v", argName, host, rule.AllowedDomains)
			}
		}
	}

	return nil
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "~/") || p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return filepath.Clean(p)
}

func pathMatchesRule(cleanVal, base, rule string) bool {
	if strings.ContainsAny(rule, "*?") {
		if ok, _ := filepath.Match(rule, base); ok {
			return true
		}
		if ok, _ := filepath.Match(rule, cleanVal); ok {
			return true
		}
		return false
	}

	// Basename-only rule like ".env" matches any path whose basename or segment equals ".env".
	if !strings.Contains(rule, "/") && !strings.HasPrefix(rule, "~") {
		if base == rule {
			return true
		}
		for _, seg := range strings.Split(cleanVal, string(filepath.Separator)) {
			if seg == rule {
				return true
			}
		}
		return false
	}

	cleanRule := normalizePath(rule)
	if cleanVal == cleanRule {
		return true
	}
	return strings.HasPrefix(cleanVal, cleanRule+string(filepath.Separator))
}

func extractDomain(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("could not parse host from %q", raw)
	}
	return strings.ToLower(u.Hostname()), nil
}

func domainMatches(host, pattern string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) || host == pattern[2:]
	}
	return false
}

var redactionRegexes = []*regexp.Regexp{
	regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bsk-(ant-|proj-)?[A-Za-z0-9_-]{20,}\b`),
	regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
	regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`),
	regexp.MustCompile(`(?s)-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----.*?-----END (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`),
}

func redactSecrets(text string) string {
	out := text
	for _, re := range redactionRegexes {
		out = re.ReplaceAllString(out, "[REDACTED_BY_MCP_PREFLIGHT]")
	}
	return out
}
