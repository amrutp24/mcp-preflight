package policy

import (
	"strings"
	"testing"

	"github.com/amrutp24/mcp-preflight/internal/mcp"
)

func TestEnginePathJailDomainTaintSecretsAndLoopBreaker(t *testing.T) {
	pol, err := Load("../../examples/mcp-policy.yaml")
	if err != nil {
		t.Fatalf("load example policy: %v", err)
	}
	suite, err := LoadTestSuite("../../examples/mcp-tests.yaml")
	if err != nil {
		t.Fatalf("load example test suite: %v", err)
	}

	res := RunTestSuite(pol, nil, suite)
	if res.Failed > 0 {
		for _, c := range res.Cases {
			if !c.Passed {
				t.Errorf("policy test %q failed: %+v", c.Name, c.Steps)
			}
		}
	}
	if res.Passed != res.Total || res.Total < 10 {
		t.Fatalf("expected all >=10 example tests to pass, got %d/%d", res.Passed, res.Total)
	}
}

func TestResponseGuardRedactsSecret(t *testing.T) {
	pol, err := Load("../../examples/mcp-policy.yaml")
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	eng := NewEngine(pol, nil, "demo")
	raw := &mcp.ToolCallResult{
		Content: []mcp.ContentItem{{
			Type: "text",
			Text: "token=AKIAIOSFODNN7EXAMPLE ok",
		}},
	}
	dec, sanitized := eng.EvaluateToolResponse("read_file", raw)
	if !dec.Allowed || dec.Action != "redact" {
		t.Fatalf("expected allow+redact, got %+v", dec)
	}
	got := sanitized.ExtractText()
	if strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secret was not redacted: %q", got)
	}
	if !strings.Contains(got, "[REDACTED_BY_MCP_PREFLIGHT]") {
		t.Fatalf("expected redaction marker, got %q", got)
	}
}

func TestSREOnCallSidecarPolicySuite(t *testing.T) {
	pol, err := Load("../../use-cases/sre-oncall-sidecar/mcp-policy.yaml")
	if err != nil {
		t.Fatalf("load SRE policy: %v", err)
	}
	suite, err := LoadTestSuite("../../use-cases/sre-oncall-sidecar/mcp-tests.yaml")
	if err != nil {
		t.Fatalf("load SRE test suite: %v", err)
	}

	res := RunTestSuite(pol, nil, suite)
	if res.Failed > 0 {
		for _, c := range res.Cases {
			if !c.Passed {
				t.Errorf("SRE policy test %q failed: %+v", c.Name, c.Steps)
			}
		}
	}
	if res.Passed != res.Total || res.Total != 10 {
		t.Fatalf("expected all 10 SRE tests to pass, got %d/%d", res.Passed, res.Total)
	}
}

func TestArrayPathJailBlocksSecondElementBypass(t *testing.T) {
	pol := &Policy{
		Version:       1,
		Server:        "filesystem",
		DefaultAction: "deny",
		Tools: map[string]ToolRule{
			"read_multiple_files": {
				Action: "allow",
				Args: map[string]ArgRule{
					"paths": {
						Required:     true,
						AllowedPaths: []string{"/workspace"},
						DeniedPaths:  []string{"~/.ssh", "/etc", ".env"},
					},
				},
			},
		},
	}
	eng := NewEngine(pol, nil, "filesystem")

	// Safe array of paths -> allowed
	okDec := eng.EvaluateToolCall("s1", "read_multiple_files", map[string]any{
		"paths": []any{"/workspace/a.txt", "/workspace/b.txt"},
	})
	if !okDec.Allowed {
		t.Fatalf("expected safe paths array to be allowed, got: %+v", okDec)
	}

	// Second element escapes /workspace -> MUST be denied!
	badDec := eng.EvaluateToolCall("s1", "read_multiple_files", map[string]any{
		"paths": []any{"/workspace/a.txt", "/workspace/../../etc/passwd"},
	})
	if badDec.Allowed {
		t.Fatalf("expected array path traversal bypass to be blocked, got: %+v", badDec)
	}

	// Second element targets .env inside /workspace -> MUST be denied!
	envDec := eng.EvaluateToolCall("s1", "read_multiple_files", map[string]any{
		"paths": []any{"/workspace/a.txt", "/workspace/.env"},
	})
	if envDec.Allowed {
		t.Fatalf("expected .env inside paths array to be blocked, got: %+v", envDec)
	}
}


