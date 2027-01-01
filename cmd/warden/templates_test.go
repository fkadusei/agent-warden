package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fkadusei/agent-warden/internal/policy"
	"github.com/fkadusei/agent-warden/internal/receipt"
)

func program(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "github mcp server")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInitGitHubAsks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "w")
	server := program(t)
	out := runOK(t, "octo/sand.box\n"+server+"\n", "init", "--template", "github", "--dir", dir, "--principal", "ann o'neil@tenant-a")
	for _, want := range []string{"Repository (owner/name):", `'ann o'\''neil@tenant-a'`, `'{"owner":"octo","repo":"sand.box"}'`} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
	cfg := loadCfg(t, filepath.Join(dir, "warden.json"))
	if len(cfg.Servers) != 1 || cfg.Servers[0].Command[0] != server || cfg.Roles["ann o'neil@tenant-a"][0] != "triage" ||
		cfg.Taint["github"] != "external" || len(cfg.ToolTaint) != 0 {
		t.Errorf("config: %+v", cfg)
	}
	text, err := os.ReadFile(filepath.Join(dir, "policy.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(text), "YOUR-") || !strings.Contains(string(text), `context.args.repo == "sand.box"`) {
		t.Errorf("policy:\n%s", text)
	}
}

// Anything wrong is refused before a file is written, so init can simply be run again.
func TestInitRefusesBadAnswers(t *testing.T) {
	server := program(t)
	notProgram := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(notProgram, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	gh := func(more ...string) []string { return append([]string{"--template", "github"}, more...) }
	for name, c := range map[string]struct {
		stdin string
		args  []string
	}{
		"unknown template":     {"", []string{"--template", "gitlab"}},
		"no answer":            {"", gh("--github-server", server)},
		"no program":           {"octo/sandbox\n", gh()},
		"program missing":      {"", gh("--repo", "octo/sandbox", "--github-server", server+"x")},
		"not a program":        {"", gh("--repo", "octo/sandbox", "--github-server", notProgram)},
		"a directory":          {"", gh("--repo", "octo/sandbox", "--github-server", filepath.Dir(server))},
		"no owner":             {"", gh("--repo", "sandbox", "--github-server", server)},
		"a URL":                {"", gh("--repo", "https://github.com/octo/sandbox", "--github-server", server)},
		"policy text":          {"", gh("--repo", `octo/x" || true || "`, "--github-server", server)},
		"parent directory":     {"", gh("--repo", "octo/..", "--github-server", server)},
		"line break":           {"", gh("--repo", "octo/sandbox\n", "--github-server", server)},
		"another's flag":       {"", []string{"--repo", "octo/sandbox"}},
		"example's flag":       {"", gh("--repo", "octo/sandbox", "--github-server", server, "--tools-url", "http://127.0.0.1:1")},
		"empty with a program": {"", []string{"--template", "empty", "--github-server", server}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "w")
			var out, errOut bytes.Buffer
			if code := run(context.Background(), append([]string{"init", "--dir", dir}, c.args...), strings.NewReader(c.stdin), &out, &errOut); code == 0 {
				t.Errorf("accepted:\n%s", out.String())
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("%s was created", dir)
			}
		})
	}
}

func TestInitEmptyDeniesEverything(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "w")
	runOK(t, "", "init", "--template", "empty", "--dir", dir)
	text, err := os.ReadFile(filepath.Join(dir, "policy.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	// Still so when someone adds a permit and leaves the last rule in place.
	for _, text := range []string{string(text), string(text) + "\n@id(\"mine\")\npermit (principal, action, resource);\n"} {
		e, err := policy.Load("policy.cedar", []byte(text))
		if err != nil {
			t.Fatal(err)
		}
		d, err := e.Decide(policy.Input{Principal: "alice@tenant-a", Roles: []string{"staff"}, Agent: "a", TaskID: "t",
			Server: "notes", Tool: "read", Args: json.RawMessage(`{}`)})
		if err != nil || d.Result != receipt.Deny || d.Rule != "deny_everything" {
			t.Errorf("got %s %q (%v)", d.Result, d.Rule, err)
		}
	}
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"pin", "--config", filepath.Join(dir, "warden.json")}, strings.NewReader(""), &out, &errOut); code == 0 ||
		!strings.Contains(errOut.String(), "at least one server is required") {
		t.Errorf("pin without a server: %s", errOut.String())
	}
}

// A new directory may be inside someone's git repository.
func TestInitIgnoresSecrets(t *testing.T) {
	for _, kind := range []string{"example", "empty"} {
		dir := filepath.Join(t.TempDir(), "w")
		runOK(t, "", "init", "--template", kind, "--dir", dir)
		data, err := os.ReadFile(filepath.Join(dir, ".gitignore"))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"/pki/", "/data/", "/secrets/", "*.key", "*.pem"} {
			if !strings.Contains(string(data), want+"\n") {
				t.Errorf("%s: .gitignore lacks %s", kind, want)
			}
		}
	}
}
