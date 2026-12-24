package policy

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/amrutp24/mcp-preflight/internal/demo"
	"github.com/amrutp24/mcp-preflight/internal/mcp"
)

func TestSuggestGeneratesPassingPolicyAndTestsForSREServer(t *testing.T) {
	srv := demo.NewServer(demo.Options{Mode: "sre"})
	resp := srv.HandleMessage(&mcp.Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list"})
	var list mcp.ToolsListResult
	if err := json.Unmarshal(resp.Result, &list); err != nil {
		t.Fatalf("unmarshal tools: %v", err)
	}

	tmp := t.TempDir()
	polPath := filepath.Join(tmp, "mcp-policy.yaml")
	testsPath := filepath.Join(tmp, "mcp-tests.yaml")

	sug := Suggest("sre-tools", list.Tools, "")
	if sug.Summary.ToolsDenied < 1 {
		t.Fatalf("expected terraform_apply to be denied, got summary %+v", sug.Summary)
	}
	if !sug.Policy.Taint.Enabled || len(sug.Policy.Taint.Rules) == 0 {
		t.Fatalf("expected auto-wired taint rules for SRE tools")
	}

	if err := sug.SaveYAML(polPath, testsPath); err != nil {
		t.Fatalf("SaveYAML: %v", err)
	}

	// Reload from disk and verify 100% of generated tests pass against the generated policy!
	loadedPol, err := Load(polPath)
	if err != nil {
		t.Fatalf("reload policy: %v", err)
	}
	loadedSuite, err := LoadTestSuite(testsPath)
	if err != nil {
		t.Fatalf("reload suite: %v", err)
	}

	res := RunTestSuite(loadedPol, nil, loadedSuite)
	if res.Failed > 0 || res.Total < 10 {
		for _, c := range res.Cases {
			if !c.Passed {
				t.Errorf("generated test %q failed: %+v", c.Name, c.Steps)
			}
		}
		t.Fatalf("expected all >=10 generated tests to pass, got %d/%d", res.Passed, res.Total)
	}
}
