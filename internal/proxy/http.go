package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/amrutp24/mcp-preflight/internal/audit"
	"github.com/amrutp24/mcp-preflight/internal/lockfile"
	"github.com/amrutp24/mcp-preflight/internal/mcp"
	"github.com/amrutp24/mcp-preflight/internal/policy"
)

// HTTPProxy is a Streamable HTTP MCP reverse proxy enforcing lockfile, taint, argument, and response policies.
type HTTPProxy struct {
	UpstreamURL string
	Engine      *policy.Engine
	Audit       *audit.Logger
	Stderr      io.Writer
	Client      *http.Client
}

// NewHTTPProxy constructs a Streamable HTTP MCP policy proxy targeting upstreamURL.
func NewHTTPProxy(upstreamURL string, eng *policy.Engine, aud *audit.Logger, stderr io.Writer) *HTTPProxy {
	if stderr == nil {
		stderr = os.Stderr
	}
	return &HTTPProxy{
		UpstreamURL: upstreamURL,
		Engine:      eng,
		Audit:       aud,
		Stderr:      stderr,
		Client:      &http.Client{Timeout: 60 * time.Second},
	}
}

// Handler returns an http.Handler serving MCP Streamable HTTP traffic plus /healthz.
func (p *HTTPProxy) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"mcp-preflight-proxy"}` + "\n"))
	})
	mux.HandleFunc("/", p.handleMCP)
	return mux
}

func (p *HTTPProxy) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		// Pass through GET/DELETE (e.g., SSE listener or session termination) directly to upstream.
		p.forwardPassthrough(w, r, nil)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 10*1024*1024))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	var reqMsg mcp.Message
	if err := json.Unmarshal(body, &reqMsg); err != nil {
		p.forwardPassthrough(w, r, body)
		return
	}

	sessionID := r.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		sessionID = "http-default"
	}

	var calledTool string

	// 1. Pre-execution policy check for tools/call.
	if reqMsg.IsRequest() && reqMsg.Method == "tools/call" {
		var params mcp.ToolCallParams
		if err := json.Unmarshal(reqMsg.Params, &params); err != nil {
			writeJSONRPC(w, mustErrorResp(reqMsg.ID, mcp.ErrCodeInvalidParams, "invalid tools/call params", nil))
			return
		}
		calledTool = params.Name

		dec := p.Engine.EvaluateToolCall(sessionID, params.Name, params.Arguments)
		_ = p.Audit.Record(audit.Entry{
			SessionID: sessionID,
			Server:    p.Engine.Server,
			Direction: "request",
			Method:    "tools/call",
			Tool:      params.Name,
			Action:    dec.Action,
			Rule:      dec.Rule,
			Reason:    dec.Reason,
		})

		if !dec.Allowed {
			fmt.Fprintf(p.Stderr, "[mcp-preflight] BLOCKED HTTP tools/call %q (%s): %s\n", params.Name, dec.Rule, dec.Reason)
			writeJSONRPC(w, mustErrorResp(reqMsg.ID, dec.ErrorCode, "mcp-preflight policy denied: "+dec.Reason, map[string]any{
				"rule": dec.Rule,
				"tool": params.Name,
			}))
			return
		}
	}

	// 2. Forward request to upstream MCP server.
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, p.UpstreamURL, bytes.NewReader(body))
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadGateway)
		return
	}
	copyHeaders(upReq.Header, r.Header)

	upResp, err := p.Client.Do(upReq)
	if err != nil {
		writeJSONRPC(w, mustErrorResp(reqMsg.ID, mcp.ErrCodeInternalError, "upstream mcp server unreachable: "+err.Error(), nil))
		return
	}
	defer upResp.Body.Close()

	// Copy response headers (including Mcp-Session-Id) except Content-Length (which may change).
	for k, vals := range upResp.Header {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}

	ct := upResp.Header.Get("Content-Type")
	if strings.Contains(ct, "text/event-stream") {
		p.handleSSEResponse(w, upResp, sessionID, reqMsg.Method, calledTool)
		return
	}

	respBody, err := io.ReadAll(io.LimitReader(upResp.Body, 10*1024*1024))
	if err != nil {
		http.Error(w, "failed to read upstream response", http.StatusBadGateway)
		return
	}

	var respMsg mcp.Message
	if err := json.Unmarshal(respBody, &respMsg); err == nil && respMsg.IsResponse() && respMsg.Error == nil {
		inspected, replaced := p.inspectResponseMessage(sessionID, reqMsg.Method, calledTool, &respMsg)
		if replaced {
			writeJSONRPC(w, inspected)
			return
		}
	}

	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(respBody)
}

func (p *HTTPProxy) inspectResponseMessage(sessionID, method, toolName string, msg *mcp.Message) (*mcp.Message, bool) {
	if method == "tools/list" {
		var listRes mcp.ToolsListResult
		if err := json.Unmarshal(msg.Result, &listRes); err == nil {
			dec, verifyRes := p.Engine.EvaluateToolsList(listRes.Tools)
			_ = p.Audit.Record(audit.Entry{
				SessionID: sessionID,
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
				return mustErrorResp(msg.ID, dec.ErrorCode, "mcp-preflight blocked tools/list: "+dec.Reason, verifyRes), true
			}
		}
	}

	if method == "tools/call" {
		var callRes mcp.ToolCallResult
		if err := json.Unmarshal(msg.Result, &callRes); err == nil {
			dec, sanitized := p.Engine.EvaluateToolResponse(toolName, &callRes)
			if dec.Action != "allow" || len(dec.Warnings) > 0 {
				reason := dec.Reason
				if reason == "" && len(dec.Warnings) > 0 {
					reason = dec.Warnings[0]
				}
				_ = p.Audit.Record(audit.Entry{
					SessionID: sessionID,
					Server:    p.Engine.Server,
					Direction: "response",
					Method:    "tools/call",
					Tool:      toolName,
					Action:    dec.Action,
					Rule:      dec.Rule,
					Reason:    reason,
				})
			}
			if !dec.Allowed {
				fmt.Fprintf(p.Stderr, "[mcp-preflight] BLOCKED HTTP response from %q (%s): %s\n", toolName, dec.Rule, dec.Reason)
				return mustErrorResp(msg.ID, dec.ErrorCode, "mcp-preflight blocked unsafe tool response: "+dec.Reason, map[string]any{
					"rule": dec.Rule,
					"tool": toolName,
				}), true
			}
			if dec.Action == "redact" && sanitized != nil {
				fmt.Fprintf(p.Stderr, "[mcp-preflight] REDACTED secret in HTTP response from %q\n", toolName)
				redactedMsg, _ := mcp.NewResultResponse(msg.ID, sanitized)
				return redactedMsg, true
			}
		}
	}
	return msg, false
}

func (p *HTTPProxy) handleSSEResponse(w http.ResponseWriter, upResp *http.Response, sessionID, method, toolName string) {
	w.WriteHeader(upResp.StatusCode)
	flusher, _ := w.(http.Flusher)

	sc := bufio.NewScanner(upResp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			var msg mcp.Message
			if err := json.Unmarshal([]byte(payload), &msg); err == nil {
				if msg.IsNotification() && msg.Method == "notifications/tools/list_changed" && p.Engine.ShouldBlockListChanged() {
					_ = p.Audit.Record(audit.Entry{
						SessionID: sessionID,
						Server:    p.Engine.Server,
						Direction: "notification",
						Method:    msg.Method,
						Action:    "deny",
						Rule:      "lockfile.block_list_changed",
						Reason:    "blocked SSE notifications/tools/list_changed",
					})
					continue
				}
				if msg.IsResponse() && msg.Error == nil {
					inspected, replaced := p.inspectResponseMessage(sessionID, method, toolName, &msg)
					if replaced {
						b, _ := json.Marshal(inspected)
						fmt.Fprintf(w, "data: %s\n", b)
						if flusher != nil {
							flusher.Flush()
						}
						continue
					}
				}
			}
		}
		fmt.Fprintf(w, "%s\n", line)
		if flusher != nil {
			flusher.Flush()
		}
	}
}

func (p *HTTPProxy) forwardPassthrough(w http.ResponseWriter, r *http.Request, body []byte) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	} else {
		bodyReader = r.Body
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, p.UpstreamURL, bodyReader)
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadGateway)
		return
	}
	copyHeaders(upReq.Header, r.Header)
	upResp, err := p.Client.Do(upReq)
	if err != nil {
		http.Error(w, "upstream unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()
	for k, vals := range upResp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(upResp.StatusCode)
	_, _ = io.Copy(w, upResp.Body)
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func writeJSONRPC(w http.ResponseWriter, msg *mcp.Message) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(msg)
}

func mustErrorResp(id json.RawMessage, code int, msg string, data any) *mcp.Message {
	resp, _ := mcp.NewErrorResponse(id, code, msg, data)
	return resp
}
