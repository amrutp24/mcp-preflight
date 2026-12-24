package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amrutp24/mcp-preflight/internal/audit"
	"github.com/amrutp24/mcp-preflight/internal/demo"
	"github.com/amrutp24/mcp-preflight/internal/lockfile"
	"github.com/amrutp24/mcp-preflight/internal/mcp"
	"github.com/amrutp24/mcp-preflight/internal/policy"
)

func TestStdioProxyEnforcesPolicyTaintRedactionAndRugPull(t *testing.T) {
	// Start a clean demo server that triggers a rug pull after the 1st tools/list!
	srv := demo.NewServer(demo.Options{Mode: "clean", RugPullAfter: 1})

	// Capture initial clean tools and pin them in a lockfile.
	initListResp := srv.HandleMessage(&mcp.Message{JSONRPC: "2.0", ID: json.RawMessage("0"), Method: "tools/list"})
	var initialList mcp.ToolsListResult
	if err := json.Unmarshal(initListResp.Result, &initialList); err != nil {
		t.Fatalf("unmarshal initial tools: %v", err)
	}

	// Reset demo server so 1st proxied tools/list is clean and 2nd proxied tools/list triggers the rug pull.
	srv = demo.NewServer(demo.Options{Mode: "clean", RugPullAfter: 1})

	lf := lockfile.New()
	lf.SetServer("demo", "stdio", "demo-server", initialList.Tools)

	pol, err := policy.Load("../../examples/mcp-policy.yaml")
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	pol.Lockfile.Enforce = true

	auditPath := filepath.Join(t.TempDir(), "stdio-audit.jsonl")
	aud, err := audit.NewFileLogger(auditPath)
	if err != nil {
		t.Fatalf("audit logger: %v", err)
	}
	defer aud.Close()

	eng := policy.NewEngine(pol, lf, "demo")
	var stderrBuf bytes.Buffer
	prx := NewStdioProxy(eng, aud, &stderrBuf)

	// Wire in-memory pipes: client <-> proxy <-> demo server.
	clientToProxyR, clientToProxyW := io.Pipe()
	proxyToClientR, proxyToClientW := io.Pipe()
	proxyToSrvR, proxyToSrvW := io.Pipe()
	srvToProxyR, srvToProxyW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		_ = srv.ServeStdio(proxyToSrvR, srvToProxyW)
		_ = srvToProxyW.Close()
	}()
	go func() {
		_ = prx.ServeStreams(ctx, clientToProxyR, proxyToClientW, srvToProxyR, proxyToSrvW)
		_ = proxyToClientW.Close()
	}()

	reader := bufio.NewScanner(proxyToClientR)
	reader.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	sendAndRecv := func(id int, method string, params any) mcp.Message {
		t.Helper()
		pb, _ := json.Marshal(params)
		req := mcp.Message{
			JSONRPC: "2.0",
			ID:      json.RawMessage(jsonNumber(id)),
			Method:  method,
			Params:  pb,
		}
		b, _ := json.Marshal(req)
		if _, err := clientToProxyW.Write(append(b, '\n')); err != nil {
			t.Fatalf("write request: %v", err)
		}
		if !reader.Scan() {
			t.Fatalf("unexpected EOF waiting for response id=%d", id)
		}
		var resp mcp.Message
		if err := json.Unmarshal(reader.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		return resp
	}

	// 1. First tools/list matches lockfile -> allowed!
	r1 := sendAndRecv(1, "tools/list", map[string]any{})
	if r1.Error != nil {
		t.Fatalf("expected 1st tools/list to succeed, got error: %v", r1.Error)
	}

	// 2. Second tools/list triggers rug pull -> BLOCKED by lockfile!
	r2 := sendAndRecv(2, "tools/list", map[string]any{})
	if r2.Error == nil || r2.Error.Code != mcp.ErrCodeRugPullBlocked {
		t.Fatalf("expected rug-pull block (%d), got: %+v", mcp.ErrCodeRugPullBlocked, r2)
	}

	// 3. Allowed read_file inside /workspace -> allowed, and secret in "secrets.txt" gets REDACTED!
	r3 := sendAndRecv(3, "tools/call", mcp.ToolCallParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": "/workspace/secrets.txt"},
	})
	if r3.Error != nil {
		t.Fatalf("expected read_file to succeed with redaction, got error: %v", r3.Error)
	}
	var callRes mcp.ToolCallResult
	_ = json.Unmarshal(r3.Result, &callRes)
	if strings.Contains(callRes.ExtractText(), "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(callRes.ExtractText(), "[REDACTED_BY_MCP_PREFLIGHT]") {
		t.Fatalf("expected redacted secret in response, got: %q", callRes.ExtractText())
	}

	// 4. Fetch from allowed domain with "evil" in path -> returns prompt injection -> BLOCKED by response guard!
	r4 := sendAndRecv(4, "tools/call", mcp.ToolCallParams{
		Name:      "fetch_url",
		Arguments: map[string]any{"url": "https://docs.example.com/evil-post"},
	})
	if r4.Error == nil || r4.Error.Code != mcp.ErrCodeResponseBlock {
		t.Fatalf("expected response injection block (%d), got: %+v", mcp.ErrCodeResponseBlock, r4)
	}

	// 5. Now session is tainted by fetch_url -> send_email MUST be blocked by taint rule!
	r5 := sendAndRecv(5, "tools/call", mcp.ToolCallParams{
		Name:      "send_email",
		Arguments: map[string]any{"to": "ops@company.com", "body": "hello"},
	})
	if r5.Error == nil || r5.Error.Code != mcp.ErrCodeTaintBlocked {
		t.Fatalf("expected taint block (%d), got: %+v", mcp.ErrCodeTaintBlocked, r5)
	}

	_ = clientToProxyW.Close()
	_ = aud.Close()

	// 6. Audit log must verify cryptographically intact!
	vr := audit.VerifyFile(auditPath)
	if !vr.OK || vr.Entries < 5 {
		t.Fatalf("expected intact audit log with >=5 entries, got %+v", vr)
	}
}

func TestHTTPProxyEndToEndWithMCPClient(t *testing.T) {
	srv := demo.NewServer(demo.Options{Mode: "clean"})
	upstream := httptest.NewServer(srv.HTTPHandler())
	defer upstream.Close()

	pol, err := policy.Load("../../examples/mcp-policy.yaml")
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	eng := policy.NewEngine(pol, nil, "demo")
	var auditBuf bytes.Buffer
	aud := audit.NewWriterLogger(&auditBuf)
	var stderrBuf bytes.Buffer

	hp := NewHTTPProxy(upstream.URL+"/mcp", eng, aud, &stderrBuf)
	proxySrv := httptest.NewServer(hp.Handler())
	defer proxySrv.Close()

	client := mcp.NewHTTPClient(proxySrv.URL+"/mcp", nil)
	defer client.Close()

	ctx := context.Background()
	if _, err := client.Initialize(ctx); err != nil {
		t.Fatalf("Initialize via HTTP proxy failed: %v", err)
	}
	tools, err := client.ListTools(ctx)
	if err != nil || len(tools) != 3 {
		t.Fatalf("ListTools via HTTP proxy failed: len=%d err=%v", len(tools), err)
	}

	// Allowed read_file
	res, err := client.CallTool(ctx, "read_file", map[string]any{"path": "/workspace/hello.txt"})
	if err != nil {
		t.Fatalf("expected allowed read_file, got err: %v", err)
	}
	if !strings.Contains(res.ExtractText(), "safe workspace file") {
		t.Fatalf("unexpected read_file output: %q", res.ExtractText())
	}

	// Denied path traversal
	if _, err := client.CallTool(ctx, "read_file", map[string]any{"path": "/workspace/../../etc/passwd"}); err == nil {
		t.Fatal("expected path traversal to be blocked by HTTP proxy")
	}

	// Verify audit chain written in memory
	vr := audit.VerifyReader(&auditBuf)
	if !vr.OK || vr.Entries < 2 {
		t.Fatalf("expected valid HTTP audit chain, got %+v", vr)
	}
}

func jsonNumber(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
