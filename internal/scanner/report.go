package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// WriteTerminal renders a clean, readable CLI report to w.
func WriteTerminal(w io.Writer, rep *Report, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return "\033[" + code + "m" + s + "\033[0m"
	}

	fmt.Fprintln(w, c("1;36", "=== mcp-preflight Security Report ==="))
	fmt.Fprintf(w, "Servers scanned: %d  |  Tools scanned: %d  |  Findings: %d\n\n",
		rep.Summary.ServersScanned, rep.Summary.ToolsScanned, rep.Summary.TotalFindings)

	for _, s := range rep.Servers {
		status := fmt.Sprintf("%d tools", len(s.Tools))
		if s.ConnectError != "" {
			status = c("33", "connect error: "+s.ConnectError)
		}
		fmt.Fprintf(w, "  • %s (%s) — %s\n", c("1", s.Name), s.Transport, status)
	}
	fmt.Fprintln(w)

	if len(rep.ToxicFlows) > 0 {
		fmt.Fprintln(w, c("1;35", "Cross-Server Toxic Data-Flow Graph:"))
		for _, flow := range rep.ToxicFlows {
			sev := colorSeverity(flow.Severity, color)
			fmt.Fprintf(w, "  %s [%s] %s\n", sev, flow.ID, flow.Title)
			fmt.Fprintf(w, "     %s\n", strings.Join(flow.Chain, "  ──▶  "))
		}
		fmt.Fprintln(w)
	}

	if len(rep.Findings) == 0 {
		fmt.Fprintln(w, c("1;32", "✓ No security issues detected."))
		return
	}

	fmt.Fprintln(w, c("1", "Findings:"))
	for i, f := range rep.Findings {
		target := f.Server
		if f.Tool != "" {
			target = fmt.Sprintf("%s/%s", f.Server, f.Tool)
		}
		fmt.Fprintf(w, "\n%d. %s [%s] (%s) %s\n", i+1, colorSeverity(f.Severity, color), f.RuleID, f.OWASP, c("1", f.Title))
		fmt.Fprintf(w, "   Target:      %s\n", target)
		fmt.Fprintf(w, "   Details:     %s\n", f.Description)
		if f.Evidence != "" {
			fmt.Fprintf(w, "   Evidence:    %s\n", f.Evidence)
		}
		fmt.Fprintf(w, "   Remediation: %s\n", f.Remediation)
	}

	fmt.Fprintf(w, "\nSummary: %s critical, %s high, %s medium, %d low, %d info\n",
		c("1;31", fmt.Sprintf("%d", rep.Summary.Critical)),
		c("31", fmt.Sprintf("%d", rep.Summary.High)),
		c("33", fmt.Sprintf("%d", rep.Summary.Medium)),
		rep.Summary.Low,
		rep.Summary.Info,
	)
}

func colorSeverity(s Severity, color bool) string {
	label := fmt.Sprintf("[%s]", s)
	if !color {
		return label
	}
	switch s {
	case SeverityCritical:
		return "\033[1;41;37m " + string(s) + " \033[0m"
	case SeverityHigh:
		return "\033[1;31m" + label + "\033[0m"
	case SeverityMedium:
		return "\033[1;33m" + label + "\033[0m"
	case SeverityLow:
		return "\033[36m" + label + "\033[0m"
	default:
		return label
	}
}

// WriteJSON serializes the full Report as formatted JSON.
func WriteJSON(w io.Writer, rep *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// WriteSARIF outputs a GitHub Code Scanning compatible SARIF 2.1.0 document.
func WriteSARIF(w io.Writer, rep *Report, artifactURI string) error {
	if artifactURI == "" {
		artifactURI = "mcp-config.json"
	}

	type sarifRule struct {
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		ShortDescription map[string]string `json:"shortDescription"`
		Properties       map[string]any    `json:"properties,omitempty"`
	}
	type sarifResult struct {
		RuleID     string           `json:"ruleId"`
		Level      string           `json:"level"`
		Message    map[string]string `json:"message"`
		Locations  []map[string]any `json:"locations"`
		Properties map[string]any   `json:"properties,omitempty"`
	}

	seenRules := make(map[string]bool)
	var rules []sarifRule
	var results []sarifResult

	for _, f := range rep.Findings {
		if !seenRules[f.RuleID] {
			seenRules[f.RuleID] = true
			rules = append(rules, sarifRule{
				ID:               f.RuleID,
				Name:             f.Title,
				ShortDescription: map[string]string{"text": f.Title},
				Properties:       map[string]any{"tags": []string{"security", "mcp", f.OWASP}},
			})
		}

		level := "note"
		switch f.Severity {
		case SeverityCritical, SeverityHigh:
			level = "error"
		case SeverityMedium:
			level = "warning"
		}

		msg := fmt.Sprintf("[%s] %s — %s", f.Server, f.Title, f.Description)
		if f.Tool != "" {
			msg = fmt.Sprintf("[%s/%s] %s — %s", f.Server, f.Tool, f.Title, f.Description)
		}
		if f.Evidence != "" {
			msg += " (Evidence: " + f.Evidence + ")"
		}

		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   level,
			Message: map[string]string{"text": msg},
			Locations: []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]string{"uri": artifactURI},
					},
				},
			},
			Properties: map[string]any{
				"owasp":       f.OWASP,
				"severity":    string(f.Severity),
				"server":      f.Server,
				"tool":        f.Tool,
				"remediation": f.Remediation,
			},
		})
	}

	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "mcp-preflight",
						"version":        "0.1.0",
						"informationUri": "https://github.com/amrutp24/mcp-preflight",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarif)
}
