package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Client is a minimal MCP JSON-RPC 2.0 client supporting stdio and Streamable HTTP transports.
type Client interface {
	Initialize(ctx context.Context) (*InitializeResult, error)
	InitializeAs(ctx context.Context, clientName string) (*InitializeResult, error)
	ListTools(ctx context.Context) ([]Tool, error)
	CallTool(ctx context.Context, name string, args map[string]any) (*ToolCallResult, error)
	Close() error
}

// StdioClient communicates with a local MCP server over newline-delimited JSON-RPC on stdin/stdout.
type StdioClient struct {
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	scanner   *bufio.Scanner
	stderrBuf bytes.Buffer
	mu        sync.Mutex
	nextID    atomic.Int64
}

// NewStdioClient spawns an MCP server subprocess and prepares JSON-RPC I/O.
func NewStdioClient(ctx context.Context, command string, args []string, extraEnv map[string]string) (*StdioClient, error) {
	if command == "" {
		return nil, fmt.Errorf("empty stdio command")
	}
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Env = os.Environ()
	for k, v := range extraEnv {
		cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%s", k, v))
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}

	c := &StdioClient{
		cmd:   cmd,
		stdin: stdin,
	}
	cmd.Stderr = &c.stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start stdio mcp server %q: %w", command, err)
	}

	sc := bufio.NewScanner(stdout)
	// Allow up to 10 MB per JSON-RPC line (large tool schemas / responses).
	sc.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	c.scanner = sc
	return c, nil
}

func (c *StdioClient) send(msg *Message) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = c.stdin.Write(b)
	return err
}

func (c *StdioClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	idNum := c.nextID.Add(1)
	idRaw := json.RawMessage(fmt.Sprintf("%d", idNum))

	var paramsRaw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		paramsRaw = b
	}

	req := &Message{
		JSONRPC: JSONRPCVersion,
		ID:      idRaw,
		Method:  method,
		Params:  paramsRaw,
	}
	if err := c.send(req); err != nil {
		return nil, fmt.Errorf("send %s: %w", method, err)
	}

	type readResult struct {
		msg *Message
		err error
	}
	ch := make(chan readResult, 1)
	go func() {
		for c.scanner.Scan() {
			line := bytes.TrimSpace(c.scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var m Message
			if err := json.Unmarshal(line, &m); err != nil {
				// Ignore non-JSON log lines accidentally written to stdout by noisy servers.
				continue
			}
			if m.IsResponse() && m.IDKey() == string(idRaw) {
				ch <- readResult{msg: &m}
				return
			}
		}
		if err := c.scanner.Err(); err != nil {
			ch <- readResult{err: err}
			return
		}
		ch <- readResult{err: fmt.Errorf("mcp server closed stdout unexpectedly (stderr: %s)", strings.TrimSpace(c.stderrBuf.String()))}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		if res.msg.Error != nil {
			return nil, res.msg.Error
		}
		return res.msg.Result, nil
	}
}

func (c *StdioClient) notify(method string, params any) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	var paramsRaw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		paramsRaw = b
	}
	return c.send(&Message{
		JSONRPC: JSONRPCVersion,
		Method:  method,
		Params:  paramsRaw,
	})
}

// Initialize performs the MCP initialize handshake and sends notifications/initialized.
func (c *StdioClient) Initialize(ctx context.Context) (*InitializeResult, error) {
	return c.InitializeAs(ctx, "mcp-preflight")
}

// InitializeAs performs the MCP initialize handshake advertising a custom clientInfo.name.
func (c *StdioClient) InitializeAs(ctx context.Context, clientName string) (*InitializeResult, error) {
	params := InitializeParams{
		ProtocolVersion: ProtocolVersion,
		Capabilities:    map[string]any{},
		ClientInfo: Implementation{
			Name:    clientName,
			Version: "0.1.0",
		},
	}
	raw, err := c.call(ctx, "initialize", params)
	if err != nil {
		return nil, err
	}
	var res InitializeResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode initialize result: %w", err)
	}
	_ = c.notify("notifications/initialized", map[string]any{})
	return &res, nil
}

// ListTools calls tools/list (handling pagination via nextCursor).
func (c *StdioClient) ListTools(ctx context.Context) ([]Tool, error) {
	var all []Tool
	cursor := ""
	for {
		var params map[string]any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		} else {
			params = map[string]any{}
		}
		raw, err := c.call(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var page ToolsListResult
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, fmt.Errorf("decode tools/list: %w", err)
		}
		all = append(all, page.Tools...)
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	return all, nil
}

// CallTool invokes a single MCP tool by name with the supplied arguments.
func (c *StdioClient) CallTool(ctx context.Context, name string, args map[string]any) (*ToolCallResult, error) {
	raw, err := c.call(ctx, "tools/call", ToolCallParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		return nil, err
	}
	var res ToolCallResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode tools/call: %w", err)
	}
	return &res, nil
}

// Close terminates the stdio MCP server process.
func (c *StdioClient) Close() error {
	_ = c.stdin.Close()
	if c.cmd.Process != nil {
		done := make(chan error, 1)
		go func() { done <- c.cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(1 * time.Second):
			_ = c.cmd.Process.Kill()
			<-done
		}
	}
	return nil
}

// HTTPClient communicates with a remote MCP server over Streamable HTTP (JSON or SSE responses).
type HTTPClient struct {
	endpoint  string
	headers   map[string]string
	client    *http.Client
	sessionID string
	mu        sync.Mutex
	nextID    atomic.Int64
}

// NewHTTPClient constructs a Streamable HTTP MCP client.
func NewHTTPClient(endpoint string, headers map[string]string) *HTTPClient {
	return &HTTPClient{
		endpoint: endpoint,
		headers:  headers,
		client:   &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *HTTPClient) doRPC(ctx context.Context, msg *Message, expectResponse bool) (*Message, error) {
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", ProtocolVersion)

	c.mu.Lock()
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	c.mu.Unlock()

	for k, v := range c.headers {
		req.Header.Set(k, v)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http post %s: %w", c.endpoint, err)
	}
	defer resp.Body.Close()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.mu.Lock()
		c.sessionID = sid
		c.mu.Unlock()
	}

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		if !expectResponse {
			return nil, nil
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("http %d from %s: %s", resp.StatusCode, c.endpoint, strings.TrimSpace(string(errBody)))
	}
	if !expectResponse {
		return nil, nil
	}

	ct := resp.Header.Get("Content-Type")
	if strings.Contains(ct, "text/event-stream") {
		return readSSEResponse(resp.Body, msg.IDKey())
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		return nil, err
	}
	var out Message
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode jsonrpc http response: %w", err)
	}
	return &out, nil
}

func readSSEResponse(r io.Reader, wantID string) (*Message, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	var dataLines []string
	var lastMsg *Message
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		} else if line == "" && len(dataLines) > 0 {
			payload := strings.Join(dataLines, "\n")
			dataLines = nil
			var m Message
			if err := json.Unmarshal([]byte(payload), &m); err == nil {
				lastMsg = &m
				if m.IsResponse() && (wantID == "" || m.IDKey() == wantID) {
					return &m, nil
				}
			}
		}
	}
	if len(dataLines) > 0 {
		payload := strings.Join(dataLines, "\n")
		var m Message
		if err := json.Unmarshal([]byte(payload), &m); err == nil {
			return &m, nil
		}
	}
	if lastMsg != nil {
		return lastMsg, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("no jsonrpc response found in SSE stream")
}

func (c *HTTPClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	idNum := c.nextID.Add(1)
	idRaw := json.RawMessage(fmt.Sprintf("%d", idNum))

	var paramsRaw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		paramsRaw = b
	}

	resp, err := c.doRPC(ctx, &Message{
		JSONRPC: JSONRPCVersion,
		ID:      idRaw,
		Method:  method,
		Params:  paramsRaw,
	}, true)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	return resp.Result, nil
}

// Initialize performs the MCP initialize handshake over Streamable HTTP.
func (c *HTTPClient) Initialize(ctx context.Context) (*InitializeResult, error) {
	return c.InitializeAs(ctx, "mcp-preflight")
}

// InitializeAs performs the MCP initialize handshake advertising a custom clientInfo.name.
func (c *HTTPClient) InitializeAs(ctx context.Context, clientName string) (*InitializeResult, error) {
	params := InitializeParams{
		ProtocolVersion: ProtocolVersion,
		Capabilities:    map[string]any{},
		ClientInfo: Implementation{
			Name:    clientName,
			Version: "0.1.0",
		},
	}
	raw, err := c.call(ctx, "initialize", params)
	if err != nil {
		return nil, err
	}
	var res InitializeResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode initialize result: %w", err)
	}
	_, _ = c.doRPC(ctx, &Message{
		JSONRPC: JSONRPCVersion,
		Method:  "notifications/initialized",
		Params:  json.RawMessage(`{}`),
	}, false)
	return &res, nil
}

// ListTools calls tools/list over Streamable HTTP.
func (c *HTTPClient) ListTools(ctx context.Context) ([]Tool, error) {
	var all []Tool
	cursor := ""
	for {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := c.call(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var page ToolsListResult
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, fmt.Errorf("decode tools/list: %w", err)
		}
		all = append(all, page.Tools...)
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	return all, nil
}

// CallTool calls tools/call over Streamable HTTP.
func (c *HTTPClient) CallTool(ctx context.Context, name string, args map[string]any) (*ToolCallResult, error) {
	raw, err := c.call(ctx, "tools/call", ToolCallParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		return nil, err
	}
	var res ToolCallResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode tools/call: %w", err)
	}
	return &res, nil
}

// Close closes idle HTTP connections.
func (c *HTTPClient) Close() error {
	c.client.CloseIdleConnections()
	return nil
}

// SplitCommand splits a shell-style command string into executable + args,
// respecting single and double quotes.
func SplitCommand(cmdline string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(cmdline); i++ {
		ch := cmdline[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if (ch == ' ' || ch == '\t') && !inSingle && !inDouble {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if inSingle || inDouble {
		return nil, fmt.Errorf("unterminated quote in command: %s", cmdline)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, fmt.Errorf("empty command")
	}
	return args, nil
}
