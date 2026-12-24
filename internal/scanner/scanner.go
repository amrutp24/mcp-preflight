package scanner

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/amrutp24/mcp-preflight/internal/mcp"
)

// ServerSnapshot holds discovered metadata and tools for a single MCP server.
type ServerSnapshot struct {
	Name         string     `json:"name"`
	Transport    string     `json:"transport"`
	Target       string     `json:"target"`
	ServerInfo   string     `json:"server_info,omitempty"`
	Instructions string     `json:"instructions,omitempty"`
	Tools        []mcp.Tool `json:"tools"`
	ConnectError string     `json:"connect_error,omitempty"`
}

// Report is the complete output of an mcp-preflight scan.
type Report struct {
	ScannedAt  time.Time        `json:"scanned_at"`
	Servers    []ServerSnapshot `json:"servers"`
	Findings   []Finding        `json:"findings"`
	GraphNodes []ToolNode       `json:"graph_nodes,omitempty"`
	ToxicFlows []ToxicFlow      `json:"toxic_flows,omitempty"`
	Summary    Summary          `json:"summary"`
}

// Summary aggregates counts by severity.
type Summary struct {
	ServersScanned int `json:"servers_scanned"`
	ToolsScanned   int `json:"tools_scanned"`
	Critical       int `json:"critical"`
	High           int `json:"high"`
	Medium         int `json:"medium"`
	Low            int `json:"low"`
	Info           int `json:"info"`
	TotalFindings  int `json:"total_findings"`
}

// HasFindingsAtOrAbove returns true if any finding meets or exceeds minSeverity.
func (r *Report) HasFindingsAtOrAbove(minSeverity Severity) bool {
	minRank := SeverityRank(minSeverity)
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= minRank {
			return true
		}
	}
	return false
}

// Options configures a scan run.
type Options struct {
	Live    bool          // If true, connect to stdio/HTTP servers to fetch live tools/list.
	Timeout time.Duration // Per-server connection timeout.
}

// ScanConfigs audits one or more MCP server configurations (static hygiene + inline/live tool inspection).
func ScanConfigs(ctx context.Context, configs []mcp.ServerConfig, opts Options) *Report {
	if opts.Timeout == 0 {
		opts.Timeout = 15 * time.Second
	}

	rep := &Report{
		ScannedAt: time.Now().UTC(),
	}
	serverTools := make(map[string][]mcp.Tool)

	for _, cfg := range configs {
		if cfg.Disabled {
			continue
		}
		target := cfg.URL
		if target == "" {
			target = cfg.Command
		}
		snap := ServerSnapshot{
			Name:      cfg.Name,
			Transport: cfg.Transport,
			Target:    target,
			Tools:     cfg.Tools,
		}

		// Always run static config hygiene checks.
		rep.Findings = append(rep.Findings, AnalyzeServerConfig(cfg)...)

		// Fetch live tools if requested (or if no inline tools exist and live is enabled).
		if opts.Live {
			sCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
			initRes, tools, err := InspectServer(sCtx, cfg)
			cancel()
			if err != nil {
				snap.ConnectError = err.Error()
			} else {
				if initRes != nil {
					snap.ServerInfo = fmt.Sprintf("%s %s", initRes.ServerInfo.Name, initRes.ServerInfo.Version)
					snap.Instructions = initRes.Instructions
					rep.Findings = append(rep.Findings, AnalyzeServerInstructions(cfg.Name, initRes.Instructions)...)
				}
				snap.Tools = tools
			}
		}

		for _, t := range snap.Tools {
			rep.Findings = append(rep.Findings, AnalyzeTool(cfg.Name, t)...)
		}

		serverTools[cfg.Name] = snap.Tools
		rep.Servers = append(rep.Servers, snap)
	}

	// Cross-server checks: shadowing, collisions, and toxic data-flow graph.
	rep.Findings = append(rep.Findings, AnalyzeCrossServer(serverTools)...)
	nodes, flows, flowFindings := AnalyzeToxicFlows(serverTools)
	rep.GraphNodes = nodes
	rep.ToxicFlows = flows
	rep.Findings = append(rep.Findings, flowFindings...)

	finalizeReport(rep)
	return rep
}

// InspectServer connects to a live stdio or Streamable HTTP MCP server and returns initialize + tools/list.
func InspectServer(ctx context.Context, cfg mcp.ServerConfig) (*mcp.InitializeResult, []mcp.Tool, error) {
	var client mcp.Client
	var err error

	if cfg.URL != "" || cfg.Transport == "http" || cfg.Transport == "streamable-http" || cfg.Transport == "sse" {
		client = mcp.NewHTTPClient(cfg.URL, cfg.Headers)
	} else {
		client, err = mcp.NewStdioClient(ctx, cfg.Command, cfg.Args, cfg.Env)
		if err != nil {
			return nil, nil, err
		}
	}
	defer client.Close()

	initRes, err := client.Initialize(ctx)
	if err != nil {
		// MCP 2026-07-28 allows stateless servers where tools/list works without initialize.
		tools, listErr := client.ListTools(ctx)
		if listErr != nil {
			return nil, nil, fmt.Errorf("initialize failed (%v) and tools/list failed (%v)", err, listErr)
		}
		return nil, tools, nil
	}

	tools, err := client.ListTools(ctx)
	if err != nil {
		return initRes, nil, err
	}
	return initRes, tools, nil
}

func finalizeReport(rep *Report) {
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		ri := SeverityRank(rep.Findings[i].Severity)
		rj := SeverityRank(rep.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if rep.Findings[i].Server != rep.Findings[j].Server {
			return rep.Findings[i].Server < rep.Findings[j].Server
		}
		return rep.Findings[i].RuleID < rep.Findings[j].RuleID
	})

	sum := Summary{
		ServersScanned: len(rep.Servers),
		TotalFindings:  len(rep.Findings),
	}
	for _, s := range rep.Servers {
		sum.ToolsScanned += len(s.Tools)
	}
	for _, f := range rep.Findings {
		switch f.Severity {
		case SeverityCritical:
			sum.Critical++
		case SeverityHigh:
			sum.High++
		case SeverityMedium:
			sum.Medium++
		case SeverityLow:
			sum.Low++
		case SeverityInfo:
			sum.Info++
		}
	}
	rep.Summary = sum
}
