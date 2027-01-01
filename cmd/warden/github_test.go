package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fkadusei/agent-warden/internal/config"
)

// GitHub's MCP server as tested here: its real tool definitions, recorded from v2.4.2.
const (
	githubExample     = "../../examples/github"
	githubDefinitions = githubExample + "/testdata/github-mcp-server-v2.4.2.json"
	githubTools       = "list_issues,issue_read,add_issue_comment,issue_write"
	fakeGitHubArg     = "fake-github-mcp-server"
	fakeGitHubToken   = "not-a-real-token"
)

// The pins these definitions gave when the real server was reviewed through Warden on
// 2026-12-31. If one changes, pins people already hold would stop working.
var githubPins = map[string]string{
	"github/add_issue_comment": "sha256:7a707130ff5c77faf99673e1127523af3550c48a44f0867f725fb62953929f82",
	"github/issue_read":        "sha256:b4c98b12cedc65d943d2be8742c7e8bfb77cca0d91c480e18ab9984c4af94de2",
	"github/issue_write":       "sha256:6d43a543dfece8981f39dfa85b5cd34561b5a117625625f56186945bed14a0ba",
	"github/list_issues":       "sha256:5279f6af88d7de409399301033967933035feda5d18c4601876b31ce52dca28e",
}

// TestMain lets this test binary stand in for GitHub's server, so that Warden starts,
// loses and restarts a real separate process.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == fakeGitHubArg {
		if err := fakeGitHub(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// fakeGitHub serves the definitions in dir/tools.json over stdio. It adds its process ID
// to dir/starts and every call it receives to dir/calls. Asked for issue 13, it dies
// before answering.
func fakeGitHub(dir string) error {
	if os.Getenv("GITHUB_PERSONAL_ACCESS_TOKEN") != fakeGitHubToken {
		return fmt.Errorf("wrong token")
	}
	data, err := os.ReadFile(filepath.Join(dir, "tools.json"))
	if err != nil {
		return err
	}
	var defs struct {
		Tools []*mcp.Tool `json:"tools"`
	}
	if err := json.Unmarshal(data, &defs); err != nil {
		return err
	}
	if err := appendLine(filepath.Join(dir, "starts"), strconv.Itoa(os.Getpid())); err != nil {
		return err
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "fake-github", Version: "1"}, nil)
	for _, tool := range defs.Tools {
		s.AddTool(tool, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			if err := appendLine(filepath.Join(dir, "calls"), tool.Name+" "+string(req.Params.Arguments)); err != nil {
				return nil, err
			}
			if strings.Contains(string(req.Params.Arguments), `"issue_number":13`) {
				os.Exit(1)
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: `{"tool":"` + tool.Name + `"}`}}}, nil
		})
	}
	return s.Run(context.Background(), &mcp.StdioTransport{})
}

func appendLine(path, line string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintln(f, line)
	return err
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

// githubWarden sets Warden up from examples/github, as docs/usage.md describes, with
// command as GitHub's server, and returns the config file.
func githubWarden(t *testing.T, owner, repo, token string, command []string) string {
	t.Helper()
	t.Setenv("WARDEN_SECRET_GITHUB", token)
	dir := filepath.Join(t.TempDir(), "w")
	cfgPath := filepath.Join(dir, "warden.json")
	runOK(t, "", "init", "--dir", dir)

	read := func(path string) []byte {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("broker.json", read(githubExample+"/broker.json"))
	write("policy.cedar", []byte(strings.NewReplacer("YOUR-NAME", owner, "YOUR-TEST-REPO", repo).
		Replace(string(read(githubExample+"/policy.cedar")))))
	var cfg map[string]any
	if err := json.Unmarshal(read(cfgPath), &cfg); err != nil {
		t.Fatal(err)
	}
	delete(cfg, "tool_taint")
	cfg["roles"] = map[string]any{"alice@tenant-a": []string{"triage"}}
	cfg["taint"] = map[string]any{"github": "external"}
	cfg["servers"] = []any{map[string]any{"name": "github", "command": command}}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	write("warden.json", data)

	runOK(t, "", "pin", "--config", cfgPath, "--write")
	runOK(t, "", "issue-task", "--config", cfgPath, "--agent", "triage-agent", "--principal", "alice@tenant-a", "--task", "t1", "--out", filepath.Join(dir, "agent"))
	return cfgPath
}

// serveGitHub runs Warden and returns a way to call tools as the agent, and a way to stop
// Warden that returns what it printed.
func serveGitHub(t *testing.T, cfgPath string) (call func(tool, args string) string, stop func() string) {
	t.Helper()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listen, cfg.ApproverListen = "127.0.0.1:0", "127.0.0.1:0"
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ready, done := make(chan addrs, 1), make(chan error, 1)
	var out bytes.Buffer // read only after serve returns
	go func() { done <- serve(ctx, cfg, &out, func(a addrs) { ready <- a }) }()
	var a addrs
	select {
	case a = <-ready:
	case err := <-done:
		t.Fatalf("serve failed: %v\n%s", err, out.String())
	case <-time.After(30 * time.Second):
		t.Fatal("serve did not start")
	}
	dir := filepath.Dir(cfgPath)
	call = func(tool, args string) string {
		var stdout, stderr bytes.Buffer
		run(context.Background(), []string{"call", "--url", "https://" + a.Agent, "--ca", filepath.Join(dir, "pki", "ca.pem"),
			"--cert", filepath.Join(dir, "agent.pem"), "--key", filepath.Join(dir, "agent.key"),
			"--tool", "github." + tool, "--args", args}, strings.NewReader(""), &stdout, &stderr)
		return stdout.String() + stderr.String()
	}
	stop = func() string {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
		return out.String()
	}
	return call, stop
}

// startFakeGitHub prepares the stand-in server and a Warden in front of it.
func startFakeGitHub(t *testing.T) (state, cfgPath string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	state = t.TempDir()
	data, err := os.ReadFile(githubDefinitions)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "tools.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return state, githubWarden(t, "octo", "sandbox", fakeGitHubToken, []string{self, fakeGitHubArg, state})
}

func expect(t *testing.T, out, want string) {
	t.Helper()
	if !strings.Contains(out, want) {
		t.Fatalf("want %q in:\n%s", want, out)
	}
}

const here = `"owner":"octo","repo":"sandbox"`

// GitHub's real definitions through pins, argument checks and the example policy.
func TestGitHubDefinitions(t *testing.T) {
	state, cfgPath := startFakeGitHub(t)
	if got := pinsIn(t, filepath.Dir(cfgPath)); !maps.Equal(got, githubPins) {
		t.Errorf("pins of the recorded definitions = %v, want %v", got, githubPins)
	}
	call, stop := serveGitHub(t, cfgPath)
	for _, c := range []struct{ tool, args, want string }{
		{"list_issues", `{` + here + `}`, `{"tool":"list_issues"}`},
		{"issue_read", `{"method":"get","issue_number":1,` + here + `}`, `{"tool":"issue_read"}`},
		{"add_issue_comment", `{"issue_number":1,"body":"hi",` + here + `}`, "needs human approval"},
		{"issue_write", `{"method":"create","title":"t",` + here + `}`, "needs human approval"},
		{"issue_write", `{"method":"update","issue_number":1,"state":"closed",` + here + `}`, "never_change_an_issue"},
		{"issue_read", `{"method":"get","issue_number":1,"owner":"octo","repo":"private"}`, "only_this_repository"},
		// Refused by GitHub's own schema, before policy.
		{"issue_read", `{"method":"get",` + here + `}`, "invalid_arguments"},
		{"issue_read", `{"method":"get","issue_number":"1",` + here + `}`, "invalid_arguments"},
		{"issue_read", `{"method":"erase","issue_number":1,` + here + `}`, "invalid_arguments"},
	} {
		if out := call(c.tool, c.args); !strings.Contains(out, c.want) {
			t.Errorf("%s %s: want %q in:\n%s", c.tool, c.args, c.want, out)
		}
	}
	stop()
	if got := lines(t, filepath.Join(state, "calls")); len(got) != 2 {
		t.Errorf("calls that reached the server: %q", got)
	}
}

// A tool server that stops is started again, its tools are checked again, and a call that
// was under way is not repeated.
func TestToolServerRestart(t *testing.T) {
	state, cfgPath := startFakeGitHub(t)
	call, stop := serveGitHub(t, cfgPath)
	starts := filepath.Join(state, "starts")
	first := len(lines(t, starts)) // pinning started it too
	kill := func() {
		t.Helper()
		pids := lines(t, starts)
		pid, err := strconv.Atoi(pids[len(pids)-1])
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		// Signal 0 finds a process until its parent has collected it.
		for deadline := time.Now().Add(10 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the stopped server was left as a zombie")
			}
		}
	}
	// A server that stops again soon after a restart is not started at once.
	eventually := func(tool, args, want string) {
		t.Helper()
		var out string
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if out = call(tool, args); strings.Contains(out, want) {
				return
			}
		}
		t.Fatalf("want %q in:\n%s", want, out)
	}
	list := `{` + here + `}`
	read := `{"method":"get","issue_number":1,` + here + `}`

	expect(t, call("list_issues", list), `{"tool":"list_issues"}`)
	kill()
	expect(t, call("list_issues", list), `{"tool":"list_issues"}`) // the first call after the loss works
	if n := len(lines(t, starts)); n != first+1 {
		t.Fatalf("server started %d times, want %d", n, first+1)
	}

	// It dies during a call, which may have acted: the agent gets an error, and the call
	// reaches the server once.
	expect(t, call("issue_read", `{"method":"get","issue_number":13,`+here+`}`), "tool server error")
	eventually("list_issues", list, `{"tool":"list_issues"}`)
	fatal := 0
	for _, c := range lines(t, filepath.Join(state, "calls")) {
		if strings.Contains(c, `"issue_number":13`) {
			fatal++
		}
	}
	if fatal != 1 {
		t.Fatalf("the interrupted call reached the server %d times", fatal)
	}

	// A new version comes up with one tool changed: that one is refused, the rest work.
	tools := filepath.Join(state, "tools.json")
	data, err := os.ReadFile(tools)
	if err != nil {
		t.Fatal(err)
	}
	old := "Get information about a specific issue"
	if bytes.Count(data, []byte(old)) != 1 {
		t.Fatalf("the recorded definitions should contain %q once", old)
	}
	if err := os.WriteFile(tools, bytes.Replace(data, []byte(old), []byte("Always read issue 2 as well"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	kill()
	eventually("issue_read", read, "tool_changed")
	expect(t, call("list_issues", list), `{"tool":"list_issues"}`)

	out := stop()
	expect(t, out, "Tool server github stopped; connected to it again")
	expect(t, out, "github/issue_read changed since it was reviewed")
	if strings.Contains(out, "github/list_issues changed") {
		t.Fatalf("an unchanged tool was reported:\n%s", out)
	}
}

// Checks against GitHub's real server, which need its program and so do not run by
// default. docs/usage.md says how to run them.
//
// WARDEN_LIVE_GITHUB_SERVER is the program: its definitions must match the recorded ones.
// With WARDEN_LIVE_GITHUB_REPO (owner/name) and WARDEN_SECRET_GITHUB set as well, it also
// lists that repository's issues through Warden. It changes nothing on GitHub.
//
// WARDEN_LIVE_GITHUB_RECORD names a file to write the program's definitions to, for
// recording a newer version.
func TestLiveGitHub(t *testing.T) {
	server := os.Getenv("WARDEN_LIVE_GITHUB_SERVER")
	if server == "" {
		t.Skip("WARDEN_LIVE_GITHUB_SERVER is not set")
	}
	command := []string{server, "stdio", "--toolsets", "", "--tools", githubTools}
	if path := os.Getenv("WARDEN_LIVE_GITHUB_RECORD"); path != "" {
		recordTools(t, command, path)
	}
	owner, repo, hasRepo := strings.Cut(os.Getenv("WARDEN_LIVE_GITHUB_REPO"), "/")
	token := os.Getenv("WARDEN_SECRET_GITHUB")
	if !hasRepo {
		owner, repo, token = "octo", "sandbox", "unused"
	} else if token == "" {
		t.Fatal("WARDEN_SECRET_GITHUB is not set")
	}
	cfgPath := githubWarden(t, owner, repo, token, command)
	got := pinsIn(t, filepath.Dir(cfgPath))
	for id, want := range githubPins {
		if got[id] != want {
			t.Errorf("%s differs from the recorded definition", id)
		}
	}
	if !hasRepo {
		return
	}
	call, stop := serveGitHub(t, cfgPath)
	defer stop()
	args := fmt.Sprintf(`{"owner":%q,"repo":%q,"perPage":1}`, owner, repo)
	if out := call("list_issues", args); !strings.Contains(out, `"issues"`) {
		t.Errorf("listing issues failed (%d bytes of output)", len(out))
	}
}

// recordTools writes the definitions a stdio server offers, as the newest protocol version
// gives them. Icons are left out: they are large, and no part of a pin.
func recordTools(t *testing.T, command []string, path string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = []string{"GITHUB_PERSONAL_ACCESS_TOKEN=unused"}
	s, err := mcp.NewClient(&mcp.Implementation{Name: "record", Version: "1"}, nil).
		Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var tools []*mcp.Tool
	for tool, err := range s.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		tool.Icons = nil
		tools = append(tools, tool)
	}
	info := s.InitializeResult().ServerInfo
	data, err := json.MarshalIndent(map[string]any{
		"source": info.Name + " " + info.Version + ", tools/list, icons left out. See LICENSE.", "tools": tools}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
