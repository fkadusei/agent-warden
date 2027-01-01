package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/fkadusei/agent-warden/examples/github"
	"github.com/fkadusei/agent-warden/internal/config"
	"github.com/fkadusei/agent-warden/internal/exampletools"
)

// template is the part of a new deployment that depends on what it is for.
type template struct {
	policy string
	broker []byte
	// apply sets the servers, roles and labels.
	apply func(*config.Config)
	// next says what to do after init. Paths in it are ready to paste.
	next func(warden string, p func(string) string) []string
}

func exampleTemplate(toolsURL string) *template {
	base := strings.TrimSuffix(toolsURL, "/")
	return &template{
		policy: exampletools.Policy,
		broker: []byte(exampletools.Broker),
		apply: func(c *config.Config) {
			c.Roles, c.Taint, c.ToolTaint = exampletools.Roles(), exampletools.Taint(), exampletools.ToolTaint()
			for _, s := range exampletools.Servers {
				c.Servers = append(c.Servers, config.Server{Name: s, URL: base + "/" + s})
			}
		},
		next: func(warden string, p func(string) string) []string {
			return []string{
				"Start the example tools:", "  EXAMPLE_PAYMENTS_TOKEN=demo go run ./cmd/example-tools",
				"Review and pin the tools:", "  " + warden + " pin --config " + p("warden.json") + " --write",
				"Add an approver:", "  " + warden + " add-approver --config " + p("warden.json") + " --id bob@tenant-a --out " + p("bob.key"),
				"Issue an agent credential:", "  " + warden + " issue-task --config " + p("warden.json") + " --agent support-agent-7 --principal alice@tenant-a --task ticket-4821 --out " + p("agent"),
				"Run Warden:", "  WARDEN_SECRET_PAYMENTS=demo " + warden + " serve --config " + p("warden.json"),
			}
		},
	}
}

// denyAll is a policy for someone who has not written one yet. The engine refuses an empty
// file, and an explicit rule names itself in every refusal.
const denyAll = `// Nothing is allowed yet. Every policy needs a unique @id.
//
// For each tool, decide whether it may run unattended, or only after a person approves it:
//
//   @id("read_notes")
//   permit (principal in Role::"staff", action in [Action::"call", Action::"call_unattended"],
//     resource == Tool::"notes/read");
//
//   @id("notes_need_approval")
//   permit (principal in Role::"staff", action == Action::"call", resource == Tool::"notes/write");
//
// This rule overrides every permit. Delete it once yours are written.
@id("deny_everything")
forbid (principal, action, resource);
`

func emptyTemplate() *template {
	return &template{
		policy: denyAll,
		broker: []byte("{\n  \"v\": 1,\n  \"bindings\": []\n}\n"),
		apply: func(c *config.Config) {
			c.Servers, c.Roles = []config.Server{}, map[string][]string{}
		},
		next: func(warden string, p func(string) string) []string {
			return []string{
				"Add your tool server to \"servers\" in " + p("warden.json") + ", and your people with their roles, such as",
				`  "roles": { "alice@tenant-a": ["staff"] }`,
				"Say where its credential comes from, if it needs one, in " + p("broker.json"),
				"Write your rules in " + p("policy.cedar") + ", which denies everything for now",
				"Review and pin the tools:", "  " + warden + " pin --config " + p("warden.json") + " --details",
			}
		},
	}
}

func githubTemplate(repo, program, principal string) (*template, error) {
	owner, name, err := github.ParseRepo(repo)
	if err != nil {
		return nil, err
	}
	program, err = filepath.Abs(program)
	if err != nil {
		return nil, err
	}
	switch info, err := os.Stat(program); {
	case err != nil:
		return nil, fmt.Errorf("GitHub's server: %w", err)
	case !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0:
		return nil, fmt.Errorf("GitHub's server: %s is not a program", program)
	}
	policy, err := github.Policy(owner, name)
	if err != nil {
		return nil, err
	}
	return &template{
		policy: policy,
		broker: github.Broker,
		apply: func(c *config.Config) {
			c.Roles = map[string][]string{principal: {github.Role}}
			c.Taint = map[string]string{github.Server: github.Taint}
			c.Servers = []config.Server{{Name: github.Server, Command: github.Command(program)}}
		},
		next: func(warden string, p func(string) string) []string {
			pin := "  WARDEN_SECRET_GITHUB=unused " + warden + " pin --config " + p("warden.json")
			return []string{
				"Review GitHub's tools, then pin them (this needs no token):", pin + " --details", pin + " --write",
				"Add yourself as an approver:", "  " + warden + " add-approver --config " + p("warden.json") + " --id bob@tenant-a --out " + p("bob.key"),
				"Run Warden. This asks for the token without showing it:",
				"  (printf 'GitHub token: '; read -rs WARDEN_SECRET_GITHUB; echo; export WARDEN_SECRET_GITHUB; " + warden + " serve --config " + p("warden.json") + ")",
				"In another terminal, issue an agent credential:", "  " + warden + " issue-task --config " + p("warden.json") + " --agent triage-agent --principal " + shellQuote(principal) + " --task triage-1 --out " + p("agent"),
				"Read the issues as the agent:", "  " + warden + " call --ca " + p("pki/ca.pem") + " --cert " + p("agent.pem") + " --key " + p("agent.key") +
					" --tool github.list_issues --args " + shellQuote(fmt.Sprintf(`{"owner":%q,"repo":%q}`, owner, name)),
			}
		},
	}, nil
}

// ask returns value, or asks for it if it is empty.
func ask(in *bufio.Reader, out io.Writer, value, question, flagName string) (string, error) {
	if value != "" {
		return value, nil
	}
	fmt.Fprintf(out, "%s: ", question)
	line, err := in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if line = strings.TrimSpace(line); line == "" {
		return "", fmt.Errorf("no answer; use %s", flagName)
	}
	return line, nil
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// shellQuote makes s one word in a shell command.
func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// self is how the person ran this program, for commands they can paste.
func self() string {
	if exe, err := os.Executable(); err == nil && strings.Contains(exe, string(filepath.Separator)+"go-build") {
		return "go run ./cmd/warden"
	}
	return shellQuote(os.Args[0])
}

// printSteps numbers the steps; an indented line is a command of the step above it.
func printSteps(out io.Writer, steps []string) {
	n := 0
	for _, s := range steps {
		if cmd, ok := strings.CutPrefix(s, "  "); ok {
			fmt.Fprintf(out, "       %s\n", cmd)
			continue
		}
		n++
		fmt.Fprintf(out, "  %d. %s\n", n, s)
	}
}

// ignoreFile keeps private keys, secrets and logs out of a git repository that the new
// directory happens to be in. The policy, pins and configuration are fit to commit.
const ignoreFile = `# Private keys, secrets and receipts: never commit these.
/pki/
/data/
/secrets/
*.key
*.pem
*.jsonl
`
