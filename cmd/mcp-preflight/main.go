package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/amrutp24/mcp-preflight/internal/audit"
	"github.com/amrutp24/mcp-preflight/internal/demo"
	"github.com/amrutp24/mcp-preflight/internal/lockfile"
	"github.com/amrutp24/mcp-preflight/internal/mcp"
	"github.com/amrutp24/mcp-preflight/internal/policy"
	"github.com/amrutp24/mcp-preflight/internal/proxy"
	"github.com/amrutp24/mcp-preflight/internal/scanner"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	subcmd := os.Args[1]
	args := os.Args[2:]

	var code int
	switch subcmd {
	case "scan":
		code = cmdScan(args)
	case "lock":
		code = cmdLock(args)
	case "verify":
		code = cmdVerify(args)
	case "proxy":
		code = cmdProxy(args)
	case "test":
		code = cmdTest(args)
	case "audit-verify":
		code = cmdAuditVerify(args)
	case "init":
		code = cmdInit(args)
	case "demo-server":
		code = cmdDemoServer(args)
	case "version", "--version", "-v":
		fmt.Printf("mcp-preflight v%s\n", version)
		code = 0
	case "help", "--help", "-h":
		printUsage()
		code = 0
	default:
		fmt.Fprintf(os.Stderr, "Unknown command %q\n\n", subcmd)
		printUsage()
		code = 2
	}
	os.Exit(code)
}

func printUsage() {
	fmt.Print(`mcp-preflight — Offline-first MCP Security Preflight, Lockfile & Runtime Policy Proxy

Usage:
  mcp-preflight <command> [flags]

Commands:
  scan          Audit MCP config files or live stdio/HTTP servers (OWASP ASI01-ASI10 + toxic flows)
  lock          Pin canonical SHA-256 tool hashes into mcp.lock.json (anti-rug-pull)
  verify        Verify live or configured MCP servers against mcp.lock.json
  proxy         Run an out-of-band stdio or Streamable HTTP MCP policy proxy
  test          Run declarative policy preflight tests (must_allow/must_deny) in CI
  audit-verify  Cryptographically verify a hash-chained JSONL audit log
  init          Generate a starter mcp-policy.yaml
  demo-server   Launch a built-in vulnerable or rug-pull demo MCP server (stdio or HTTP)
  version       Print version information

Run "mcp-preflight <command> -h" for command-specific flags.
`)
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	configPath := fs.String("config", "", "Path to MCP client JSON config (Claude Desktop, Cursor, VS Code)")
	stdioCmd := fs.String("stdio", "", "Live stdio MCP server command to inspect (e.g. \"npx -y @org/server\")")
	httpURL := fs.String("url", "", "Live Streamable HTTP MCP server URL to inspect")
	serverName := fs.String("server", "target", "Server name label when using --stdio or --url")
	live := fs.Bool("live", false, "Connect to servers listed in --config to inspect live tools/list")
	format := fs.String("format", "terminal", "Output format: terminal | json | sarif")
	outPath := fs.String("out", "", "Write report to file instead of stdout")
	failOn := fs.String("fail-on", "high", "Exit non-zero on findings at or above: critical | high | medium | low | info | none")
	noColor := fs.Bool("no-color", false, "Disable ANSI colors in terminal output")
	timeout := fs.Duration("timeout", 15*time.Second, "Per-server live inspection timeout")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	configs, artifactURI, shouldLive, err := resolveTargets(*configPath, *stdioCmd, *httpURL, *serverName, *live)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	ctx := context.Background()
	rep := scanner.ScanConfigs(ctx, configs, scanner.Options{
		Live:    shouldLive,
		Timeout: *timeout,
	})

	out := os.Stdout
	if *outPath != "" {
		f, err := os.Create(*outPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating output file: %v\n", err)
			return 1
		}
		defer f.Close()
		out = f
	}

	switch strings.ToLower(*format) {
	case "terminal", "text":
		useColor := !*noColor && *outPath == "" && isTerminal(out)
		scanner.WriteTerminal(out, rep, useColor)
	case "json":
		if err := scanner.WriteJSON(out, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error writing json: %v\n", err)
			return 1
		}
	case "sarif":
		if err := scanner.WriteSARIF(out, rep, artifactURI); err != nil {
			fmt.Fprintf(os.Stderr, "error writing sarif: %v\n", err)
			return 1
		}
	default:
		fmt.Fprintf(os.Stderr, "error: unknown format %q\n", *format)
		return 2
	}

	if strings.EqualFold(*failOn, "none") {
		return 0
	}
	threshold, err := scanner.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if rep.HasFindingsAtOrAbove(threshold) {
		return 1
	}
	return 0
}

func cmdLock(args []string) int {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	configPath := fs.String("config", "", "Path to MCP client JSON config")
	stdioCmd := fs.String("stdio", "", "Live stdio MCP server command to lock")
	httpURL := fs.String("url", "", "Live Streamable HTTP MCP server URL to lock")
	serverName := fs.String("server", "target", "Server name label when using --stdio or --url")
	outPath := fs.String("out", "mcp.lock.json", "Output lockfile path")
	live := fs.Bool("live", true, "Connect to servers listed in --config to fetch live tools/list")
	timeout := fs.Duration("timeout", 15*time.Second, "Per-server inspection timeout")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	configs, _, shouldLive, err := resolveTargets(*configPath, *stdioCmd, *httpURL, *serverName, *live)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	lf := lockfile.New()
	ctx := context.Background()
	totalTools := 0

	for _, cfg := range configs {
		if cfg.Disabled {
			continue
		}
		tools := cfg.Tools
		if shouldLive && len(tools) == 0 {
			sCtx, cancel := context.WithTimeout(ctx, *timeout)
			_, liveTools, err := scanner.InspectServer(sCtx, cfg)
			cancel()
			if err != nil {
				fmt.Fprintf(os.Stderr, "error inspecting server %q: %v\n", cfg.Name, err)
				return 1
			}
			tools = liveTools
		}
		target := cfg.URL
		if target == "" {
			target = cfg.Command
		}
		lf.SetServer(cfg.Name, cfg.Transport, target, tools)
		totalTools += len(tools)
		fmt.Printf("Pinned server %q (%d tools) -> %s\n", cfg.Name, len(tools), lf.Servers[cfg.Name].ServerHash[:19]+"...")
	}

	if err := lf.Save(*outPath); err != nil {
		fmt.Fprintf(os.Stderr, "error writing lockfile: %v\n", err)
		return 1
	}
	fmt.Printf("Wrote %s (%d server(s), %d tool(s)).\n", *outPath, len(lf.Servers), totalTools)
	return 0
}

func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	lockPath := fs.String("lock", "mcp.lock.json", "Path to mcp.lock.json")
	configPath := fs.String("config", "", "Path to MCP client JSON config")
	stdioCmd := fs.String("stdio", "", "Live stdio MCP server command to verify")
	httpURL := fs.String("url", "", "Live Streamable HTTP MCP server URL to verify")
	serverName := fs.String("server", "target", "Server name label when using --stdio or --url")
	live := fs.Bool("live", true, "Connect to servers listed in --config to verify live tools/list")
	timeout := fs.Duration("timeout", 15*time.Second, "Per-server inspection timeout")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	lf, err := lockfile.Load(*lockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	configs, _, shouldLive, err := resolveTargets(*configPath, *stdioCmd, *httpURL, *serverName, *live)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	ctx := context.Background()
	allOK := true

	for _, cfg := range configs {
		if cfg.Disabled {
			continue
		}
		tools := cfg.Tools
		if shouldLive && len(tools) == 0 {
			sCtx, cancel := context.WithTimeout(ctx, *timeout)
			_, liveTools, err := scanner.InspectServer(sCtx, cfg)
			cancel()
			if err != nil {
				fmt.Fprintf(os.Stderr, "error inspecting server %q: %v\n", cfg.Name, err)
				return 1
			}
			tools = liveTools
		}
		res := lf.VerifyServer(cfg.Name, tools)
		fmt.Println(lockfile.FormatDiff(res))
		if !res.OK {
			allOK = false
		}
	}

	if !allOK {
		return 1
	}
	return 0
}

func cmdProxy(args []string) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	policyPath := fs.String("policy", "mcp-policy.yaml", "Path to mcp-policy.yaml")
	lockPath := fs.String("lock", "", "Override lockfile path (defaults to policy.lockfile.path)")
	serverName := fs.String("server", "", "Override server name in lockfile/audit logs")
	auditPath := fs.String("audit-log", "", "Path to tamper-evident JSONL audit log")
	stdioCmd := fs.String("stdio", "", "Upstream stdio MCP server command to wrap")
	listenAddr := fs.String("listen", "", "Listen address for Streamable HTTP proxy (e.g. :8787)")
	upstreamURL := fs.String("upstream", "", "Upstream Streamable HTTP MCP server URL")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	pol, err := policy.Load(*policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading policy: %v\n", err)
		return 1
	}

	lp := *lockPath
	if lp == "" {
		lp = pol.Lockfile.Path
	}
	var lf *lockfile.Lockfile
	if lp != "" {
		lf, err = lockfile.Load(lp)
		if err != nil {
			if pol.Lockfile.Enforce {
				fmt.Fprintf(os.Stderr, "error loading enforced lockfile %q: %v\n", lp, err)
				return 1
			}
			fmt.Fprintf(os.Stderr, "[mcp-preflight] warning: lockfile %q not loaded (%v)\n", lp, err)
		}
	}

	aud, err := audit.NewFileLogger(*auditPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error opening audit log: %v\n", err)
		return 1
	}
	defer aud.Close()

	eng := policy.NewEngine(pol, lf, *serverName)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *stdioCmd != "" {
		parts, err := mcp.SplitCommand(*stdioCmd)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error parsing --stdio command: %v\n", err)
			return 2
		}
		p := proxy.NewStdioProxy(eng, aud, os.Stderr)
		fmt.Fprintf(os.Stderr, "[mcp-preflight] stdio proxy active (server=%s, default_action=%s, lockfile_enforced=%v)\n",
			eng.Server, pol.DefaultAction, pol.Lockfile.Enforce)
		if err := p.Run(ctx, parts[0], parts[1:], os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "proxy error: %v\n", err)
			return 1
		}
		return 0
	}

	if *listenAddr != "" && *upstreamURL != "" {
		hp := proxy.NewHTTPProxy(*upstreamURL, eng, aud, os.Stderr)
		srv := &http.Server{
			Addr:    *listenAddr,
			Handler: hp.Handler(),
		}
		go func() {
			<-ctx.Done()
			shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shCtx)
		}()
		fmt.Fprintf(os.Stderr, "[mcp-preflight] Streamable HTTP proxy listening on %s -> %s (server=%s)\n",
			*listenAddr, *upstreamURL, eng.Server)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "http proxy error: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintln(os.Stderr, "error: specify either --stdio \"<cmd>\" or both --listen and --upstream")
	return 2
}

func cmdTest(args []string) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	policyPath := fs.String("policy", "mcp-policy.yaml", "Path to mcp-policy.yaml")
	suitePath := fs.String("suite", "mcp-tests.yaml", "Path to declarative policy test suite YAML")
	lockPath := fs.String("lock", "", "Optional lockfile to load during policy simulation")
	noColor := fs.Bool("no-color", false, "Disable ANSI colors")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	pol, err := policy.Load(*policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading policy: %v\n", err)
		return 1
	}

	var lf *lockfile.Lockfile
	if *lockPath != "" {
		lf, err = lockfile.Load(*lockPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error loading lockfile: %v\n", err)
			return 1
		}
	}

	suite, err := policy.LoadTestSuite(*suitePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading test suite: %v\n", err)
		return 1
	}

	res := policy.RunTestSuite(pol, lf, suite)
	policy.WriteSuiteReport(os.Stdout, res, !*noColor && isTerminal(os.Stdout))
	if res.Failed > 0 {
		return 1
	}
	return 0
}

func cmdAuditVerify(args []string) int {
	fs := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
	logPath := fs.String("log", "", "Path to JSONL audit log file")
	asJSON := fs.Bool("json", false, "Output verification result as JSON")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *logPath == "" {
		fmt.Fprintln(os.Stderr, "error: --log is required")
		return 2
	}

	res := audit.VerifyFile(*logPath)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else if res.OK {
		fmt.Printf("✓ Audit log %q verified intact (%d hash-chained entries).\n", *logPath, res.Entries)
	} else {
		fmt.Printf("✗ Audit log %q FAILED verification: %s\n", *logPath, res.ErrorDetail)
	}

	if !res.OK {
		return 1
	}
	return 0
}

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	serverName := fs.String("server", "my-mcp-server", "Server name for policy template")
	outPath := fs.String("out", "mcp-policy.yaml", "Output policy YAML path")
	force := fs.Bool("force", false, "Overwrite existing file")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			fmt.Fprintf(os.Stderr, "error: %s already exists (use --force to overwrite)\n", *outPath)
			return 1
		}
	}
	if err := os.WriteFile(*outPath, []byte(policy.StarterYAML(*serverName)), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error writing %s: %v\n", *outPath, err)
		return 1
	}
	fmt.Printf("Created starter policy %s.\n", *outPath)
	return 0
}

func cmdDemoServer(args []string) int {
	fs := flag.NewFlagSet("demo-server", flag.ContinueOnError)
	useStdio := fs.Bool("stdio", false, "Serve MCP over stdio")
	httpAddr := fs.String("http", "", "Serve Streamable HTTP MCP on address (e.g. :9090)")
	mode := fs.String("mode", "vulnerable", "Server mode: vulnerable | clean | sre")
	rugPullAfter := fs.Int64("rug-pull-after", 0, "In clean mode, mutate read_file after N tools/list calls")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	srv := demo.NewServer(demo.Options{
		Mode:         *mode,
		RugPullAfter: *rugPullAfter,
	})

	if *httpAddr != "" {
		fmt.Fprintf(os.Stderr, "[demo-server] Streamable HTTP MCP (%s) listening on %s/mcp\n", *mode, *httpAddr)
		if err := http.ListenAndServe(*httpAddr, srv.HTTPHandler()); err != nil {
			fmt.Fprintf(os.Stderr, "demo http error: %v\n", err)
			return 1
		}
		return 0
	}

	if *useStdio || *httpAddr == "" {
		if err := srv.ServeStdio(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "demo stdio error: %v\n", err)
			return 1
		}
	}
	return 0
}

func resolveTargets(configPath, stdioCmd, httpURL, serverName string, liveFlag bool) ([]mcp.ServerConfig, string, bool, error) {
	if stdioCmd != "" {
		parts, err := mcp.SplitCommand(stdioCmd)
		if err != nil {
			return nil, "", false, err
		}
		return []mcp.ServerConfig{{
			Name:      serverName,
			Transport: "stdio",
			Command:   parts[0],
			Args:      parts[1:],
		}}, stdioCmd, true, nil
	}

	if httpURL != "" {
		return []mcp.ServerConfig{{
			Name:      serverName,
			Transport: "http",
			URL:       httpURL,
		}}, httpURL, true, nil
	}

	if configPath != "" {
		cfgs, err := mcp.ParseConfigFile(configPath)
		if err != nil {
			return nil, "", false, err
		}
		return cfgs, configPath, liveFlag, nil
	}

	return nil, "", false, fmt.Errorf("provide one of --config, --stdio, or --url")
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return (st.Mode() & os.ModeCharDevice) != 0
}
