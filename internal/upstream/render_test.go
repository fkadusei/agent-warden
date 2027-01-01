package upstream

import (
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRenderReturnsRepeatedJSONOnce(t *testing.T) {
	structured := map[string]any{"title": "a < b", "n": 1}
	result := func(texts ...string) *mcp.CallToolResult {
		r := &mcp.CallToolResult{StructuredContent: structured}
		for _, s := range texts {
			r.Content = append(r.Content, &mcp.TextContent{Text: s})
		}
		return r
	}
	same := `{"n": 1, "title": "a \u003c b"}`
	if b, err := render(result(same)); err != nil || string(b) != same {
		t.Fatalf("render() = %s, %v", b, err)
	}
	// Anything that differs is kept in full, so a server cannot show the inspector
	// one thing and hide another.
	for _, texts := range [][]string{
		{`{"n":2,"title":"a < b"}`}, {`{"n":1,"n":1,"title":"a < b"}`}, {"Two things."}, {same, "and more"}, {},
	} {
		b, err := render(result(texts...))
		if err != nil || !strings.Contains(string(b), `"structuredContent"`) {
			t.Errorf("render(%q) = %s, %v", texts, b, err)
		}
	}
}
