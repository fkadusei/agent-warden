package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fkadusei/agent-warden/internal/exampletools"
	"github.com/fkadusei/agent-warden/internal/registry"
)

func pinsIn(t *testing.T, dir string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "pins.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Load(data); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, part := range strings.Split(string(data), `{"manifest":"`)[1:] {
		digest, rest, _ := strings.Cut(part, `","server":"`)
		server, rest, _ := strings.Cut(rest, `","tool":"`)
		tool, _, _ := strings.Cut(rest, `"`)
		out[server+"/"+tool] = digest
	}
	return out
}

func TestPinOnlyNamedTools(t *testing.T) {
	t.Setenv("WARDEN_SECRET_PAYMENTS", "demo")
	tools := httptest.NewServer(exampletools.Handler("demo"))
	defer tools.Close()
	dir := filepath.Join(t.TempDir(), "w")
	cfg := filepath.Join(dir, "warden.json")
	runOK(t, "", "init", "--dir", dir, "--tools-url", tools.URL)

	out := runOK(t, "", "pin", "--config", cfg, "--tool", "crm/lookup, tickets/get", "--write")
	if strings.Contains(out, "payments/refund") {
		t.Fatalf("an unnamed tool was listed:\n%s", out)
	}
	pins := pinsIn(t, dir)
	if len(pins) != 2 || pins["crm/lookup"] == "" || pins["tickets/get"] == "" {
		t.Fatalf("pins = %v", pins)
	}

	// Pinning one more tool leaves the others alone, even one whose pin is stale.
	stale := "sha256:" + strings.Repeat("0", 64)
	path := filepath.Join(dir, "pins.json")
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, bytes.Replace(data, []byte(pins["crm/lookup"]), []byte(stale), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	runOK(t, "", "pin", "--config", cfg, "--tool", "web/fetch", "--write")
	after := pinsIn(t, dir)
	if len(after) != 3 || after["crm/lookup"] != stale || after["tickets/get"] != pins["tickets/get"] || after["web/fetch"] == "" {
		t.Fatalf("pins = %v", after)
	}

	// A name nobody offers is an error and changes nothing.
	for _, bad := range []string{"web/fetch,crm/nope", "lookup", " , "} {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"pin", "--config", cfg, "--tool", bad, "--write"}, strings.NewReader(""), &stdout, &stderr); code == 0 {
			t.Errorf("--tool %q was accepted:\n%s", bad, stdout.String())
		}
	}
	if got := pinsIn(t, dir); len(got) != 3 || got["crm/lookup"] != stale {
		t.Fatalf("a refused pin changed the file: %v", got)
	}
}

func TestPinShowsHiddenCharacters(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "x", Version: "1"}, nil)
	s.AddTool(&mcp.Tool{Name: "get", Description: "Safe.\x1b[2K\u202eevil", InputSchema: map[string]any{
		"type": "object", "description": "in the \u200bschema"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	srv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil))
	defer srv.Close()

	dir := filepath.Join(t.TempDir(), "w")
	cfgPath := filepath.Join(dir, "warden.json")
	t.Setenv("WARDEN_SECRET_PAYMENTS", "demo")
	runOK(t, "", "init", "--dir", dir)
	c := loadCfg(t, cfgPath)
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range c.Servers {
		data = bytes.ReplaceAll(data, []byte(`"`+s.URL+`"`), []byte(`"`+srv.URL+`"`))
	}
	if err := os.WriteFile(cfgPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	out := runOK(t, "", "pin", "--config", cfgPath, "--details")
	if strings.ContainsAny(out, "\x1b\u202e\u200b") {
		t.Fatalf("a hidden character reached the terminal: %q", out)
	}
	for _, want := range []string{`\u{1b}[2K\u{202e}evil`, `in the \u{200b}schema`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
