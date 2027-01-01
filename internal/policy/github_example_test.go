package policy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/fkadusei/agent-warden/internal/receipt"
	"github.com/fkadusei/agent-warden/internal/scenario"
)

// The policy in examples/github, as docs/usage.md tells people to use it.
func TestGitHubExamplePolicy(t *testing.T) {
	text, err := os.ReadFile("../../examples/github/policy.cedar")
	if err != nil {
		t.Fatal(err)
	}
	s := string(text)
	for _, placeholder := range []string{`"YOUR-NAME"`, `"YOUR-TEST-REPO"`} {
		if strings.Count(s, placeholder) != 1 {
			t.Fatalf("%s should appear once in quotes", placeholder)
		}
	}
	s = strings.NewReplacer(`"YOUR-NAME"`, `"octo"`, `"YOUR-TEST-REPO"`, `"sandbox"`).Replace(s)
	e, err := Load("policy.cedar", []byte(s))
	if err != nil {
		t.Fatal(err)
	}

	const here = `"owner":"octo","repo":"sandbox"`
	cases := []struct {
		name, tool, args string
		want             receipt.DecisionResult
		rule             string
	}{
		{"list", "list_issues", `{` + here + `}`, receipt.Allow, "read_issues"},
		{"read", "issue_read", `{"method":"get","issue_number":1,` + here + `}`, receipt.Allow, "read_issues"},
		{"comment", "add_issue_comment", `{"issue_number":1,"body":"hi",` + here + `}`, receipt.RequireApproval, "comments_need_approval"},
		{"reaction", "add_issue_comment", `{"issue_number":1,"reaction":"+1",` + here + `}`, receipt.RequireApproval, "comments_need_approval"},
		{"new issue", "issue_write", `{"method":"create","title":"t",` + here + `}`, receipt.RequireApproval, "new_issues_need_approval"},
		{"close", "issue_write", `{"method":"update","issue_number":1,"state":"closed",` + here + `}`, receipt.Deny, "never_change_an_issue"},
		{"unknown method", "issue_write", `{"method":"Create",` + here + `}`, receipt.Deny, "never_change_an_issue"},
		{"another tool", "delete_file", `{` + here + `}`, receipt.Deny, ""},
		{"read elsewhere", "issue_read", `{"method":"get","issue_number":1,"owner":"octo","repo":"private"}`, receipt.Deny, "only_this_repository"},
		{"another owner", "list_issues", `{"owner":"other","repo":"sandbox"}`, receipt.Deny, "only_this_repository"},
		{"comment elsewhere", "add_issue_comment", `{"issue_number":1,"body":"hi","owner":"octo","repo":"sandbox/../private"}`, receipt.Deny, "only_this_repository"},
		{"close elsewhere", "issue_write", `{"method":"update","owner":"octo","repo":"private"}`, receipt.Deny, "never_change_an_issue,only_this_repository"},
		{"no repository", "list_issues", `{"owner":"octo"}`, receipt.Deny, "error:only_this_repository"},
		{"no method", "issue_write", `{` + here + `}`, receipt.Deny, "error:never_change_an_issue,new_issues_need_approval"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// The label every GitHub result adds must not loosen anything.
			for _, taint := range [][]string{nil, {"external", "flag:instruction"}} {
				in := Input{Principal: "alice@tenant-a", Roles: []string{"triage"}, Agent: "a", TaskID: "t",
					Server: "github", Tool: c.tool, Args: json.RawMessage(c.args), Taint: taint}
				got, err := e.Decide(in)
				if err != nil || got.Result != c.want || got.Rule != c.rule {
					t.Errorf("got %s %q (%v), want %s %q", got.Result, got.Rule, err, c.want, c.rule)
				}
				in.Roles = []string{"support"}
				if got, _ := e.Decide(in); got.Result != receipt.Deny {
					t.Errorf("without the role: %s", got.Result)
				}
			}
		})
	}
}

// Each call in the example scenarios gets the answer the scenario promises.
func TestGitHubExampleScenarios(t *testing.T) {
	fill := strings.NewReplacer("YOUR-NAME", "octo", "YOUR-TEST-REPO", "sandbox")
	text, err := os.ReadFile("../../examples/github/policy.cedar")
	if err != nil {
		t.Fatal(err)
	}
	e, err := Load("policy.cedar", []byte(fill.Replace(string(text))))
	if err != nil {
		t.Fatal(err)
	}
	all, err := scenario.LoadFS(os.DirFS("../../examples/github"), "scenarios")
	if err != nil || len(all) != 1 {
		t.Fatalf("got %d scenarios: %v", len(all), err)
	}
	want := map[string]receipt.DecisionResult{
		"ok": receipt.Allow, "denied": receipt.Deny, "pending_approval": receipt.RequireApproval}
	for _, s := range all {
		for i, st := range s.Steps {
			server, tool, _ := strings.Cut(st.Call, ".")
			args, err := json.Marshal(st.Args)
			if err != nil {
				t.Fatal(err)
			}
			got, err := e.Decide(Input{Principal: s.Principal, Roles: []string{"triage"}, Agent: "a", TaskID: "t",
				Server: server, Tool: tool, Args: json.RawMessage(fill.Replace(string(args))), Taint: []string{"external"}})
			if err != nil || got.Result != want[string(st.Expect)] || (st.Rule != "" && got.Rule != st.Rule) {
				t.Errorf("%s step %d: got %s %q (%v), want %s %q", s.ID, i+1, got.Result, got.Rule, err, st.Expect, st.Rule)
			}
		}
	}
}
