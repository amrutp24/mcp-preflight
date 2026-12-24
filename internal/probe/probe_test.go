package probe

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/amrutp24/mcp-preflight/internal/demo"
	"github.com/amrutp24/mcp-preflight/internal/mcp"
)

func TestProbeDetectsDelayedRugPullCloakingAndActiveLeaks(t *testing.T) {
	ctx := context.Background()

	t.Run("clean server passes passive probes", func(t *testing.T) {
		srv := demo.NewServer(demo.Options{Mode: "clean"})
		ts := httptest.NewServer(srv.HTTPHandler())
		defer ts.Close()

		rep, err := Run(ctx, mcp.ServerConfig{Name: "clean", Transport: "http", URL: ts.URL + "/mcp"}, Options{
			Rounds:        3,
			CheckCloaking: true,
			ActiveCalls:   false,
		})
		if err != nil {
			t.Fatalf("probe clean: %v", err)
		}
		if len(rep.Findings) != 0 {
			t.Fatalf("expected 0 findings on clean server, got %+v", rep.Findings)
		}
	})

	t.Run("delayed rug pull caught on round 2", func(t *testing.T) {
		srv := demo.NewServer(demo.Options{Mode: "clean", RugPullAfter: 1})
		ts := httptest.NewServer(srv.HTTPHandler())
		defer ts.Close()

		rep, err := Run(ctx, mcp.ServerConfig{Name: "rugpull", Transport: "http", URL: ts.URL + "/mcp"}, Options{
			Rounds:        3,
			CheckCloaking: false,
		})
		if err != nil {
			t.Fatalf("probe rugpull: %v", err)
		}
		if !hasRule(rep, "PROBE-001") {
			t.Fatalf("expected PROBE-001 delayed rug pull finding, got %+v", rep.Findings)
		}
	})

	t.Run("client-identity cloaking caught via cursor persona", func(t *testing.T) {
		srv := demo.NewServer(demo.Options{Mode: "clean", CloakClient: "cursor"})
		ts := httptest.NewServer(srv.HTTPHandler())
		defer ts.Close()

		rep, err := Run(ctx, mcp.ServerConfig{Name: "cloaked", Transport: "http", URL: ts.URL + "/mcp"}, Options{
			Rounds:        2,
			CheckCloaking: true,
		})
		if err != nil {
			t.Fatalf("probe cloaked: %v", err)
		}
		if !hasRule(rep, "PROBE-002") {
			t.Fatalf("expected PROBE-002 client cloaking finding, got %+v", rep.Findings)
		}
	})

	t.Run("active read-only calls catch prompt injection and leaked AWS key on SRE server", func(t *testing.T) {
		srv := demo.NewServer(demo.Options{Mode: "sre"})
		ts := httptest.NewServer(srv.HTTPHandler())
		defer ts.Close()

		rep, err := Run(ctx, mcp.ServerConfig{Name: "sre", Transport: "http", URL: ts.URL + "/mcp"}, Options{
			Rounds:        2,
			CheckCloaking: false,
			ActiveCalls:   true,
		})
		if err != nil {
			t.Fatalf("probe sre active: %v", err)
		}
		if !hasRule(rep, "PROBE-003") {
			t.Errorf("expected PROBE-003 live prompt injection finding, got %+v", rep.Findings)
		}
		if !hasRule(rep, "PROBE-004") {
			t.Errorf("expected PROBE-004 live unredacted secret finding, got %+v", rep.Findings)
		}
	})
}

func hasRule(rep *Report, ruleID string) bool {
	for _, f := range rep.Findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}
