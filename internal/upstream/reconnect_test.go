package upstream

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fkadusei/agent-warden/internal/broker"
)

// An HTTP tool server goes away and comes back at the same address.
func TestReconnectOverHTTP(t *testing.T) {
	for name, stateless := range map[string]bool{"with sessions": false, "stateless": true} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			start := func(addr string) (*http.Server, string) {
				t.Helper()
				s := mcp.NewServer(&mcp.Implementation{Name: "x", Version: "1"}, nil)
				s.AddTool(&mcp.Tool{Name: "get", InputSchema: map[string]any{"type": "object"}},
					func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
						calls.Add(1)
						return &mcp.CallToolResult{}, nil
					})
				ln, err := net.Listen("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				srv := &http.Server{Handler: mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s },
					&mcp.StreamableHTTPOptions{Stateless: stateless})}
				go srv.Serve(ln)
				t.Cleanup(func() { srv.Close() })
				return srv, ln.Addr().String()
			}
			srv, addr := start("127.0.0.1:0")
			brk, err := broker.Load([]byte(`{"v":1,"bindings":[]}`), broker.Sources{})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			u, err := Connect(ctx, []Server{{Name: "x", URL: "http://" + addr}}, brk, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()

			srv.Close()
			if _, err := u.Call(ctx, "x", "get", nil, nil); err == nil {
				t.Fatal("a call to a stopped server succeeded")
			}
			if _, err := u.Tools(ctx, "x"); err == nil {
				t.Fatal("a stopped server listed its tools")
			}

			// Back at the same address, it works from the first try. One that keeps sessions
			// has forgotten Warden's, so that needs a new connection; the other does not.
			start(addr)
			reconnects := 0
			u.OnReconnect(func(string, error) { reconnects++ })
			if ms, err := u.Tools(ctx, "x"); err != nil || len(ms) != 1 {
				t.Fatalf("after the server came back: %d tools, %v", len(ms), err)
			}
			if want := map[bool]int{false: 1, true: 0}[stateless]; reconnects != want {
				t.Errorf("connected again %d times, want %d", reconnects, want)
			}
			if _, err := u.Call(ctx, "x", "get", nil, nil); err != nil {
				t.Fatal(err)
			}
			if n := calls.Load(); n != 1 {
				t.Fatalf("the tool ran %d times, want 1", n)
			}
			u.Close()
			if _, err := u.Tools(ctx, "x"); err == nil {
				t.Fatal("connected again after Close")
			}
		})
	}
}

// Attempts to reach a server that stays down are spaced out, further each time, so
// agents' calls cannot make Warden start it over and over.
func TestReconnectAttemptsAreSpacedOut(t *testing.T) {
	brk, err := broker.Load([]byte(`{"v":1,"bindings":[]}`), broker.Sources{})
	if err != nil {
		t.Fatal(err)
	}
	u, err := Connect(context.Background(), nil, brk, nil)
	if err != nil {
		t.Fatal(err)
	}
	var failures int
	u.OnReconnect(func(_ string, err error) {
		if err != nil {
			failures++
		}
	})
	c := &conn{server: Server{Name: "x", Command: []string{"/nonexistent/tool-server"}}}
	u.conns["x"] = c
	for i, want := range []time.Duration{firstWait, 2 * firstWait, 4 * firstWait} {
		if _, err := u.Tools(context.Background(), "x"); err == nil || strings.Contains(err.Error(), "next attempt") {
			t.Fatalf("attempt %d was not made: %v", i+1, err)
		}
		if _, err := u.Tools(context.Background(), "x"); err == nil || !strings.Contains(err.Error(), "next attempt") {
			t.Fatalf("no wait after attempt %d: %v", i+1, err)
		}
		if c.wait != want || failures != i+1 {
			t.Fatalf("attempt %d: wait %s, want %s; %d failures reported", i+1, c.wait, want, failures)
		}
		c.notBefore = time.Now() // as if the wait had passed
	}
	c.wait = lastWait
	u.Tools(context.Background(), "x")
	if c.wait != lastWait {
		t.Fatalf("the wait grew to %s", c.wait)
	}
}
