package policy

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/amrutp24/mcp-preflight/internal/lockfile"
	"github.com/amrutp24/mcp-preflight/internal/mcp"
	"gopkg.in/yaml.v3"
)

// TestSuite is a declarative security test file (inspired by scp-preflight) that verifies
// mcp-policy.yaml against expected allow/deny scenarios in CI without calling any LLM.
type TestSuite struct {
	Version int        `yaml:"version"`
	Tests   []TestCase `yaml:"tests"`
}

// TestCase defines a single isolated session scenario (single call or multi-step attack chain).
type TestCase struct {
	Name        string     `yaml:"name"`
	Description string     `yaml:"description,omitempty"`
	Steps       []TestStep `yaml:"steps"`
}

// TestStep represents one tool call or tool response evaluation inside a test case.
type TestStep struct {
	Tool         string         `yaml:"tool"`
	Args         map[string]any `yaml:"args,omitempty"`
	MockResponse string         `yaml:"mock_response,omitempty"` // If set, also evaluates ResponseGuard
	Expect       string         `yaml:"expect"`                  // allow | deny | redact | warn
	ExpectRule   string         `yaml:"expect_rule,omitempty"`   // Optional substring match against Decision.Rule
}

// StepResult captures the outcome of executing one TestStep.
type StepResult struct {
	StepIndex int
	Tool      string
	Expected  string
	Actual    string
	Rule      string
	Reason    string
	Passed    bool
}

// CaseResult captures the outcome of one TestCase.
type CaseResult struct {
	Name   string
	Passed bool
	Steps  []StepResult
}

// SuiteResult aggregates all TestCase results.
type SuiteResult struct {
	Total  int
	Passed int
	Failed int
	Cases  []CaseResult
}

// LoadTestSuite parses a YAML test suite file.
func LoadTestSuite(path string) (*TestSuite, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read test suite %s: %w", path, err)
	}
	var s TestSuite
	if err := yaml.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("parse test suite yaml: %w", err)
	}
	if len(s.Tests) == 0 {
		return nil, fmt.Errorf("test suite %s contains no tests", path)
	}
	return &s, nil
}

// RunTestSuite executes every test case in an isolated policy engine session.
func RunTestSuite(p *Policy, lf *lockfile.Lockfile, suite *TestSuite) *SuiteResult {
	res := &SuiteResult{Total: len(suite.Tests)}

	for idx, tc := range suite.Tests {
		eng := NewEngine(p, lf, p.Server)
		sessionID := fmt.Sprintf("test-%d", idx)

		cr := CaseResult{
			Name:   tc.Name,
			Passed: true,
		}

		for sIdx, step := range tc.Steps {
			want := strings.ToLower(strings.TrimSpace(step.Expect))
			var dec Decision

			if step.MockResponse != "" {
				// First check the tool call is allowed unless we're directly testing response guard.
				callDec := eng.EvaluateToolCall(sessionID, step.Tool, step.Args)
				if !callDec.Allowed {
					dec = callDec
				} else {
					mockRes := &mcp.ToolCallResult{
						Content: []mcp.ContentItem{{Type: "text", Text: step.MockResponse}},
					}
					dec, _ = eng.EvaluateToolResponse(step.Tool, mockRes)
				}
			} else {
				dec = eng.EvaluateToolCall(sessionID, step.Tool, step.Args)
			}

			actual := strings.ToLower(dec.Action)
			ok := actual == want
			if ok && step.ExpectRule != "" && !strings.Contains(dec.Rule, step.ExpectRule) {
				ok = false
			}
			if !ok {
				cr.Passed = false
			}

			cr.Steps = append(cr.Steps, StepResult{
				StepIndex: sIdx + 1,
				Tool:      step.Tool,
				Expected:  want,
				Actual:    actual,
				Rule:      dec.Rule,
				Reason:    dec.Reason,
				Passed:    ok,
			})
		}

		if cr.Passed {
			res.Passed++
		} else {
			res.Failed++
		}
		res.Cases = append(res.Cases, cr)
	}

	return res
}

// WriteSuiteReport prints a clean PASS/FAIL summary of the preflight policy tests.
func WriteSuiteReport(w io.Writer, res *SuiteResult, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return "\033[" + code + "m" + s + "\033[0m"
	}

	fmt.Fprintln(w, c("1;36", "=== mcp-preflight Policy Test Results ==="))
	for _, tc := range res.Cases {
		badge := c("1;32", "PASS")
		if !tc.Passed {
			badge = c("1;31", "FAIL")
		}
		fmt.Fprintf(w, "  %s  %s\n", badge, tc.Name)
		if !tc.Passed {
			for _, st := range tc.Steps {
				if !st.Passed {
					fmt.Fprintf(w, "        step %d (%s): expected=%s got=%s (rule=%s, reason=%s)\n",
						st.StepIndex, st.Tool, st.Expected, st.Actual, st.Rule, st.Reason)
				}
			}
		}
	}
	fmt.Fprintf(w, "\nTotal: %d  |  Passed: %d  |  Failed: %d\n", res.Total, res.Passed, res.Failed)
}
