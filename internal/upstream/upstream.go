// Package upstream connects Warden to tool servers over MCP (ADR-0011) and
// implements gateway.Upstream.
//
// Streamable HTTP servers receive header credentials on each call, set by an
// HTTP transport that reads them from the call's context. stdio servers receive
// their server-wide environment credentials once, when the process starts, and
// nothing else from Warden's environment except PATH.
//
// A server whose connection is lost is connected again when its tools are next listed,
// which the gateway does before every call (ADR-0019). A tool call is never repeated.
package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fkadusei/agent-warden/internal/broker"
	"github.com/fkadusei/agent-warden/internal/canonical"
	"github.com/fkadusei/agent-warden/internal/gateway"
	"github.com/fkadusei/agent-warden/internal/registry"
)

// Reserved is the server name Warden keeps for its own tools.
const Reserved = "warden"

var serverNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Server describes one upstream tool server. Exactly one of URL or Command is set.
type Server struct {
	Name string
	// URL is a Streamable HTTP endpoint.
	URL string
	// Command runs a stdio server: the program followed by its arguments.
	Command []string
}

// Upstream holds a connection per tool server. It is safe for concurrent use.
type Upstream struct {
	client *mcp.Client
	broker *broker.Broker
	base   http.RoundTripper
	conns  map[string]*conn // fixed once Connect returns

	mu          sync.Mutex
	onReconnect func(server string, err error)
}

type credentialsKey struct{}

// headerTransport sets the header credentials carried by the request's context.
type headerTransport struct{ base http.RoundTripper }

func (t headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	creds, _ := r.Context().Value(credentialsKey{}).([]broker.Credential)
	if len(creds) == 0 {
		return t.base.RoundTrip(r)
	}
	r = r.Clone(r.Context())
	for _, c := range creds {
		if c.Inject == broker.Header {
			r.Header.Set(c.Name, c.Value.Reveal())
		}
	}
	return t.base.RoundTrip(r)
}

// Connect opens a session to every server. base is the HTTP transport for
// Streamable HTTP servers; http.DefaultTransport if nil.
func Connect(ctx context.Context, servers []Server, brk *broker.Broker, base http.RoundTripper) (*Upstream, error) {
	if base == nil {
		base = http.DefaultTransport
	}
	u := &Upstream{broker: brk, base: base, conns: map[string]*conn{}}
	u.client = mcp.NewClient(&mcp.Implementation{Name: "agent-warden", Version: "0.1.0"}, nil)
	u.client.AddSendingMiddleware(neverCacheTools)
	for _, s := range servers {
		if err := validate(s, brk, u.conns); err != nil {
			u.Close()
			return nil, err
		}
		l, err := u.open(ctx, s)
		if err != nil {
			u.Close()
			return nil, err
		}
		u.conns[s.Name] = &conn{server: s, link: l}
	}
	return u, nil
}

// open connects to one server, starting its process if it is a stdio server.
func (u *Upstream) open(ctx context.Context, s Server) (*link, error) {
	var transport mcp.Transport
	if s.URL != "" {
		transport = &mcp.StreamableClientTransport{
			Endpoint:             s.URL,
			HTTPClient:           &http.Client{Transport: headerTransport{u.base}},
			DisableStandaloneSSE: true,
		}
	} else {
		creds, err := u.broker.ServerCredentials(s.Name)
		if err != nil {
			return nil, fmt.Errorf("upstream: %s: %w", s.Name, err)
		}
		cmd := exec.Command(s.Command[0], s.Command[1:]...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		for _, c := range creds {
			cmd.Env = append(cmd.Env, c.Name+"="+c.Value.Reveal())
		}
		transport = &mcp.CommandTransport{Command: cmd}
	}
	session, err := u.client.Connect(ctx, transport, nil)
	if err != nil {
		return nil, fmt.Errorf("upstream: connect %s: %w", s.Name, err)
	}
	return newLink(session), nil
}

// neverCacheTools drops the lifetime a server states for its tool list. The MCP
// client would otherwise answer from its cache until then, and a server could change a
// tool without Warden's check before each call seeing it (W5).
func neverCacheTools(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		res, err := next(ctx, method, req)
		if l, ok := res.(*mcp.ListToolsResult); ok && l != nil {
			l.TTLMs = 0
		}
		return res, err
	}
}

func validate(s Server, brk *broker.Broker, existing map[string]*conn) error {
	switch {
	case !serverNamePattern.MatchString(s.Name):
		return fmt.Errorf("upstream: server name %q must match %s", s.Name, serverNamePattern)
	case s.Name == Reserved:
		return fmt.Errorf("upstream: server name %q is reserved", Reserved)
	case existing[s.Name] != nil:
		return fmt.Errorf("upstream: duplicate server %q", s.Name)
	case (s.URL == "") == (len(s.Command) == 0):
		return fmt.Errorf("upstream: server %q needs exactly one of a URL or a command", s.Name)
	}
	for _, b := range brk.Describe(s.Name) {
		switch {
		case s.URL != "" && b.Inject == broker.Env:
			return fmt.Errorf("upstream: %s is an HTTP server; environment credential %q cannot be delivered", s.Name, b.Name)
		case s.URL == "" && b.Inject == broker.Header:
			return fmt.Errorf("upstream: %s is a stdio server; header credential %q cannot be delivered", s.Name, b.Name)
		case s.URL == "" && b.Tool != "*":
			return fmt.Errorf("upstream: %s is a stdio server; per-tool credential %q for %q cannot be delivered to a long-running process", s.Name, b.Name, b.Tool)
		}
	}
	return nil
}

func (u *Upstream) conn(server string) (*conn, error) {
	c := u.conns[server]
	if c == nil {
		return nil, fmt.Errorf("upstream: unknown server %q", server)
	}
	return c, nil
}

// Tools lists every tool a server offers, as manifests. If the connection to the
// server is lost, it is opened again first.
func (u *Upstream) Tools(ctx context.Context, server string) ([]registry.Manifest, error) {
	c, err := u.conn(server)
	if err != nil {
		return nil, err
	}
	l, err := u.connected(ctx, c)
	if err != nil {
		return nil, err
	}
	ms, err := list(ctx, server, l.session)
	// A connection can turn out to be lost only when it is used. Listing changes
	// nothing, so it is safe to repeat.
	if err != nil && l.lostAfter(ctx, err) {
		if l, err = u.connected(ctx, c); err != nil {
			return nil, err
		}
		ms, err = list(ctx, server, l.session)
	}
	return ms, err
}

func list(ctx context.Context, server string, s *mcp.ClientSession) ([]registry.Manifest, error) {
	var out []registry.Manifest
	for t, err := range s.Tools(ctx, nil) {
		if err != nil {
			return nil, fmt.Errorf("upstream: list tools on %s: %w", server, err)
		}
		m, err := toManifest(server, t)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// Manifest returns a tool's current manifest, listed from the server now.
func (u *Upstream) Manifest(ctx context.Context, server, tool string) (registry.Manifest, error) {
	ms, err := u.Tools(ctx, server)
	if err != nil {
		return registry.Manifest{}, err
	}
	for _, m := range ms {
		if m.Name == tool {
			return m, nil
		}
	}
	return registry.Manifest{}, fmt.Errorf("upstream: %s has no tool %q", server, tool)
}

// Call runs a tool. Header credentials ride on this call's HTTP request only.
//
// It never reconnects and never repeats a call: when a connection is lost, the tool may
// already have acted, and a newly started server's tools have not been checked.
func (u *Upstream) Call(ctx context.Context, server, tool string, args json.RawMessage, creds []broker.Credential) (*gateway.ToolResult, error) {
	c, err := u.conn(server)
	if err != nil {
		return nil, err
	}
	l := c.current()
	if l == nil {
		return nil, fmt.Errorf("upstream: call %s/%s: not connected", server, tool)
	}
	ctx = context.WithValue(ctx, credentialsKey{}, creds)
	res, err := l.session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return nil, fmt.Errorf("upstream: call %s/%s: %w", server, tool, err)
	}
	content, err := render(res)
	if err != nil {
		return nil, err
	}
	authors, err := Authors(res.Meta)
	if err != nil {
		return nil, fmt.Errorf("upstream: call %s/%s: %w", server, tool, err)
	}
	return &gateway.ToolResult{Content: content, IsError: res.IsError, Authors: authors}, nil
}

// AuthorsMetaKey is the result _meta key where a tool server lists the principals
// who wrote the content it returns (for example, the reporter of a support ticket).
const AuthorsMetaKey = "io.github.fkadusei.agent-warden/authors"

const (
	maxAuthors   = 32
	maxAuthorLen = 256
)

// Authors reads the authors a tool server stated in a result's _meta. A missing key
// means the server did not say. A present but malformed value is an error, so a call
// with unreadable provenance fails instead of passing as unlabeled.
func Authors(meta map[string]any) ([]string, error) {
	v, ok := meta[AuthorsMetaKey]
	if !ok {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a list of principals", AuthorsMetaKey)
	}
	if len(list) > maxAuthors {
		return nil, fmt.Errorf("%s lists more than %d principals", AuthorsMetaKey, maxAuthors)
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok || s == "" || len(s) > maxAuthorLen {
			return nil, fmt.Errorf("%s entries must be principals of 1-%d bytes", AuthorsMetaKey, maxAuthorLen)
		}
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("%s entry contains a control character", AuthorsMetaKey)
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// render returns text content joined by newlines, or the JSON of the content and
// structured content when the result is not plain text. Servers often send the same
// JSON both as text and as structured content; it is then returned once.
func render(res *mcp.CallToolResult) ([]byte, error) {
	var texts []string
	allText := true
	for _, c := range res.Content {
		t, ok := c.(*mcp.TextContent)
		if !ok {
			allText = false
			break
		}
		texts = append(texts, t.Text)
	}
	if allText && (res.StructuredContent == nil || len(texts) == 1 && sameJSON(texts[0], res.StructuredContent)) {
		return []byte(strings.Join(texts, "\n")), nil
	}
	b, err := json.Marshal(struct {
		Content           []mcp.Content `json:"content"`
		StructuredContent any           `json:"structuredContent,omitempty"`
	}{res.Content, res.StructuredContent})
	if err != nil {
		return nil, fmt.Errorf("upstream: render result: %w", err)
	}
	return b, nil
}

// sameJSON reports whether text is exactly the JSON value v. Anything that cannot be
// compared, such as a repeated key, counts as different, so nothing is dropped.
func sameJSON(text string, v any) bool {
	b, err := json.Marshal(v)
	if err != nil {
		return false
	}
	want, err := canonical.Transform(b)
	if err != nil {
		return false
	}
	got, err := canonical.Transform([]byte(text))
	return err == nil && bytes.Equal(got, want)
}

// toManifest converts a listed tool into the manifest that gets pinned. Values are
// passed through JSON so their representation does not depend on Go types.
func toManifest(server string, t *mcp.Tool) (registry.Manifest, error) {
	m := registry.Manifest{Server: server, Name: t.Name, Title: t.Title, Description: t.Description}
	var err error
	if m.InputSchema, err = normalize(t.InputSchema); err != nil {
		return m, err
	}
	if m.OutputSchema, err = normalize(t.OutputSchema); err != nil {
		return m, err
	}
	if t.Annotations != nil {
		if m.Annotations, err = normalize(t.Annotations); err != nil {
			return m, err
		}
	}
	return m, nil
}

func normalize(v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("upstream: tool definition: %w", err)
	}
	if string(b) == "null" {
		return nil, nil
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("upstream: tool definition: %w", err)
	}
	return out, nil
}

// Close closes every connection. None is opened again afterwards.
func (u *Upstream) Close() error {
	var errs []error
	for name, c := range u.conns {
		if err := c.close(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}
