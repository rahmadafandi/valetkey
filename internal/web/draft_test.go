package web

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

func TestTokenDraftTool(t *testing.T) {
	e := newEnv(t)
	d := &TokenDraft{Web: e.web}
	e.web.Integrations = append(e.web.Integrations, d)
	e.web.UserTools = func(_ context.Context, userID string) ([]tools.Integration, error) {
		if userID == e.user.ID {
			return []tools.Integration{proxiedInt{"github"}}, nil
		}
		return nil, nil
	}
	tool := d.Tools()[0]
	if tool.Name != "valetkey_token_draft" || tool.Destructive || !tool.Unscoped {
		t.Fatalf("tool: %+v", tool)
	}
	ctx := tools.WithUser(context.Background(), e.user.ID)
	run := func(ctx context.Context, args map[string]any) (string, error) {
		raw, _ := json.Marshal(args)
		return tool.Run(ctx, nil, raw)
	}

	out, err := run(ctx, map[string]any{"name": "atlas", "tools": []string{"loki_query", "github__echo"},
		"scope": map[string]any{"fake": []string{"a", "b"}, "github": map[string]any{"repo": "acme/web"}}, "expiry_days": 7})
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(out, e.url+"/tokens?")
	if i < 0 || strings.Contains(out, "vk_") {
		t.Fatalf("output: %s", out)
	}
	link := strings.Fields(out[i+len(e.url):])[0]
	code, body := e.get(t, link, true)
	for _, want := range []string{`value="atlas"`, `value="loki_query" checked`, `value="github__echo" checked`, "a\nb", "acme/web",
		`<option value="7" selected>`, "No tokens yet."} {
		if code != 200 || !strings.Contains(body, want) {
			t.Errorf("drafted page misses %q (status %d)", want, code)
		}
	}
	if strings.Contains(body, `class="error" role="alert"`) {
		t.Error("a draft the tool accepted shows an error on the page")
	}

	for name, args := range map[string]map[string]any{
		"no name":          {"tools": []string{"loki_query"}},
		"no tools":         {"name": "x"},
		"unknown tool":     {"name": "x", "tools": []string{"rm_rf"}},
		"someone's server": {"name": "x", "tools": []string{"other__echo"}},
		"bad scope key":    {"name": "x", "tools": []string{"loki_query"}, "scope": map[string]any{"jenkin": "x"}},
		"foreign server":   {"name": "x", "tools": []string{"loki_query"}, "scope": map[string]any{"other": map[string]any{"a": "b"}}},
		"bad expiry":       {"name": "x", "tools": []string{"loki_query"}, "expiry_days": 365},
		"bad write limit":  {"name": "x", "tools": []string{"loki_query"}, "max_writes_per_hour": 1001},
	} {
		if out, err := run(ctx, args); err == nil {
			t.Errorf("%s: accepted: %s", name, out)
		}
	}
	if _, err := run(context.Background(), map[string]any{"name": "x", "tools": []string{"loki_query"}}); err == nil {
		t.Error("a call without a user was accepted")
	}
}
