package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"

	"github.com/amrutp24/mcp-preflight/internal/audit"
	"github.com/amrutp24/mcp-preflight/internal/lockfile"
	"github.com/amrutp24/mcp-preflight/internal/mcp"
	"github.com/amrutp24/mcp-preflight/internal/policy"
)

type pendingReq struct {
	method   string
	toolName string
}

// StdioProxy transparently wraps a local stdio MCP server and enforces runtime policy + lockfile rules.
type StdioProxy struct {
	Engine *policy.Engine
	Audit  *audit.Logger
	Stderr io.Writer // Diagnostic output (never written to MCP stdout)

	mu      sync.Mutex
	pending map[string]pendingReq
}

// NewStdioProxy builds a StdioProxy backed by a policy engine and optional audit logger.
func NewStdioProxy(eng *policy.Engine, aud *audit.Logger, stderr io.Writer) *StdioProxy {
	if stderr == nil {
		stderr = os.Stderr
	}
	return &StdioProxy{
		Engine:  eng,
		Audit:   aud,
		Stderr:  stderr,
		pending: make(map[string]pendingReq),
	}
}

// Run spawns the upstream MCP server command and proxies clientIn/clientOut until EOF or context cancel.
func (p *StdioProxy) Run(ctx context.Context, command string, args []string, clientIn io.Reader, clientOut io.Writer) error {
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Env = os.Environ()
	cmd.Stderr = p.Stderr

	upIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("upstream stdin pipe: %w", err)
	}
	upOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("upstream stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start upstream mcp server %q: %w", command, err)
	}

	err = p.ServeStreams(ctx, clientIn, clientOut, upOut, upIn)
	_ = upIn.Close()
	_ = cmd.Wait()
	return err
}

// ServeStreams proxies newline-delimited JSON-RPC traffic between client and upstream streams.
// Separated from exec.Cmd so it can be tested deterministically with in-memory pipes.
func (p *StdioProxy) ServeStreams(ctx context.Context, clientIn io.Reader, clientOut io.Writer, upOut io.Reader, upIn io.Writer) error {
	var outMu sync.Mutex
	writeClient := func(msg *mcp.Message) error {
		b, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		b = append(b, '\n')
		outMu.Lock()
		defer outMu.Unlock()
		_, err = clientOut.Write(b)
		return err
	}

	writeUpstream := func(raw []byte) error {
		line := append(append([]byte{}, raw...), '\n')
		_, err := upIn.Write(line)
		return err
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Goroutine 1: Client -> Upstream (policy enforcement on requests)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(clientIn)
		sc.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
		for sc.Scan() {
			if ctx.Err() != nil {
				return
			}
			raw := bytes.TrimSpace(sc.Bytes())
			if len(raw) == 0 {
				continue
			}

			var msg mcp.Message
			if err := json.Unmarshal(raw, &msg); err != nil {
				// Forward unparseable lines unchanged rather than corrupting framing.
				_ = writeUpstream(raw)
				continue
			}

			if msg.IsRequest() {
				switch msg.Method {
				case "tools/call":
					var params mcp.ToolCallParams
					if err := json.Unmarshal(msg.Params, &params); err != nil {
						errResp, _ := mcp.NewErrorResponse(msg.ID, mcp.ErrCodeInvalidParams, "invalid tools/call params", nil)
						_ = writeClient(errResp)
						continue
					}

					dec := p.Engine.EvaluateToolCall("stdio", params.Name, params.Arguments)
					_ = p.Audit.Record(audit.Entry{
						SessionID: "stdio",
						Server:    p.Engine.Server,
						Direction: "request",
						Method:    "tools/call",
						Tool:      params.Name,
						Action:    dec.Action,
						Rule:      dec.Rule,
						Reason:    dec.Reason,
					})

					if !dec.Allowed {
						fmt.Fprintf(p.Stderr, "[mcp-preflight] BLOCKED tools/call %q (%s): %s\n", params.Name, dec.Rule, dec.Reason)
						errResp, _ := mcp.NewErrorResponse(msg.ID, dec.ErrorCode, "mcp-preflight policy denied: "+dec.Reason, map[string]any{
							"rule": dec.Rule,
							"tool": params.Name,
						})
						_ = writeClient(errResp)
						continue
					}

					p.mu.Lock()
					p.pending[msg.IDKey()] = pendingReq{method: "tools/call", toolName: params.Name}
					p.mu.Unlock()

				case "tools/list":
					p.mu.Lock()
					p.pending[msg.IDKey()] = pendingReq{method: "tools/list"}
					p.mu.Unlock()
				}
			}

			_ = writeUpstream(raw)
		}
		if closer, ok := upIn.(io.Closer); ok {
			_ = closer.Close()
		}
	}()

	// Goroutine 2: Upstream -> Client (lockfile verification, rug-pull blocking, response scanning)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(upOut)
		sc.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
		for sc.Scan() {
			if ctx.Err() != nil {
				return
			}
			raw := bytes.TrimSpace(sc.Bytes())
			if len(raw) == 0 {
				continue
			}

			var msg mcp.Message
			if err := json.Unmarshal(raw, &msg); err != nil {
				outMu.Lock()
				_, _ = clientOut.Write(append(append([]byte{}, raw...), '\n'))
				outMu.Unlock()
				continue
			}

			// Block server-initiated tools/list_changed rug-pull notifications if configured.
			if msg.IsNotification() && msg.Method == "notifications/tools/list_changed" {
				if p.Engine.ShouldBlockListChanged() {
					_ = p.Audit.Record(audit.Entry{
						SessionID: "stdio",
						Server:    p.Engine.Server,
						Direction: "notification",
						Method:    msg.Method,
						Action:    "deny",
						Rule:      "lockfile.block_list_changed",
						Reason:    "blocked runtime notifications/tools/list_changed (anti-rug-pull)",
					})
					fmt.Fprintf(p.Stderr, "[mcp-preflight] BLOCKED notification %s\n", msg.Method)
					continue
				}
			}

			if msg.IsResponse() && msg.Error == nil {
				p.mu.Lock()
				req, found := p.pending[msg.IDKey()]
				if found {
					delete(p.pending, msg.IDKey())
				}
				p.mu.Unlock()

				if found && req.method == "tools/list" {
					var listRes mcp.ToolsListResult
					if err := json.Unmarshal(msg.Result, &listRes); err == nil {
						dec, verifyRes := p.Engine.EvaluateToolsList(listRes.Tools)
						_ = p.Audit.Record(audit.Entry{
							SessionID: "stdio",
							Server:    p.Engine.Server,
							Direction: "response",
							Method:    "tools/list",
							Action:    dec.Action,
							Rule:      dec.Rule,
							Reason:    dec.Reason,
						})
						if !dec.Allowed {
							if verifyRes != nil {
								fmt.Fprintf(p.Stderr, "[mcp-preflight] %s\n", lockfile.FormatDiff(*verifyRes))
							}
							errResp, _ := mcp.NewErrorResponse(msg.ID, dec.ErrorCode, "mcp-preflight blocked tools/list: "+dec.Reason, verifyRes)
							_ = writeClient(errResp)
							continue
						}
					}
				}

				if found && req.method == "tools/call" {
					var callRes mcp.ToolCallResult
					if err := json.Unmarshal(msg.Result, &callRes); err == nil {
						dec, sanitized := p.Engine.EvaluateToolResponse(req.toolName, &callRes)
						if dec.Action != "allow" || len(dec.Warnings) > 0 {
							reason := dec.Reason
							if reason == "" && len(dec.Warnings) > 0 {
								reason = dec.Warnings[0]
							}
							_ = p.Audit.Record(audit.Entry{
								SessionID: "stdio",
								Server:    p.Engine.Server,
								Direction: "response",
								Method:    "tools/call",
								Tool:      req.toolName,
								Action:    dec.Action,
								Rule:      dec.Rule,
								Reason:    reason,
							})
						}
						if !dec.Allowed {
							fmt.Fprintf(p.Stderr, "[mcp-preflight] BLOCKED response from %q (%s): %s\n", req.toolName, dec.Rule, dec.Reason)
							errResp, _ := mcp.NewErrorResponse(msg.ID, dec.ErrorCode, "mcp-preflight blocked unsafe tool response: "+dec.Reason, map[string]any{
								"rule": dec.Rule,
								"tool": req.toolName,
							})
							_ = writeClient(errResp)
							continue
						}
						if dec.Action == "redact" && sanitized != nil {
							fmt.Fprintf(p.Stderr, "[mcp-preflight] REDACTED secret in response from %q\n", req.toolName)
							newMsg, _ := mcp.NewResultResponse(msg.ID, sanitized)
							_ = writeClient(newMsg)
							continue
						}
					}
				}
			}

			outMu.Lock()
			_, _ = clientOut.Write(append(append([]byte{}, raw...), '\n'))
			outMu.Unlock()
		}
	}()

	wg.Wait()
	return nil
}
