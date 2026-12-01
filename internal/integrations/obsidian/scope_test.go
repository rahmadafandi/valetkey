package obsidian

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

func TestParseScope(t *testing.T) {
	o := &Obsidian{}
	for raw, want := range map[string][]string{
		`"projects/halwa"`:      {"projects/halwa/"},
		`["a/", "b.md", "c/d"]`: {"a/", "b.md", "c/d/"},
		`"/"`:                   {"/"},
	} {
		got, err := o.ParseScope(json.RawMessage(raw))
		if err != nil || !slices.Equal(got.([]string), want) {
			t.Errorf("ParseScope(%s) = %v, %v; want %v", raw, got, err, want)
		}
	}
	for _, raw := range []string{`"../x"`, `5`, `""`, `[".obsidian/"]`} {
		if _, err := o.ParseScope(json.RawMessage(raw)); err == nil {
			t.Errorf("ParseScope(%s) accepted", raw)
		}
	}
}

func TestCheckScope(t *testing.T) {
	o := &Obsidian{}
	s := []string{"work/"}
	ok := map[string]string{
		"obsidian_read":   `{"path":"work/a.md"}`,
		"obsidian_search": `{"query":"x"}`,
		"obsidian_list":   `{}`,
	}
	for tool, args := range ok {
		if err := o.CheckScope(s, tool, json.RawMessage(args)); err != nil {
			t.Errorf("%s %s: %v", tool, args, err)
		}
	}
	if err := o.CheckScope(s, "obsidian_list", json.RawMessage(`{"path":"work"}`)); err != nil {
		t.Errorf("list work: %v", err)
	}
	if err := o.CheckScope([]string{"work/notes/"}, "obsidian_list", json.RawMessage(`{"path":"work"}`)); err != nil {
		t.Errorf("list a folder leading into the scope: %v", err)
	}
	// "/" is the whole vault, and still not its hidden folders.
	whole := []string{"/"}
	for tool, args := range map[string]string{
		"obsidian_read":   `{"path":"home/a.md"}`,
		"obsidian_create": `{"path":"top.md","content":"x"}`,
		"obsidian_search": `{"query":"x","path":"home"}`,
		"obsidian_list":   `{"path":"home/deep"}`,
	} {
		if err := o.CheckScope(whole, tool, json.RawMessage(args)); err != nil {
			t.Errorf("whole vault: %s %s: %v", tool, args, err)
		}
	}
	if err := o.CheckScope(whole, "obsidian_read", json.RawMessage(`{"path":".git/config"}`)); err == nil {
		t.Error("whole vault reached .git")
	}
	refused := []struct{ tool, args string }{
		{"obsidian_read", `{"path":"home/a.md"}`},
		{"obsidian_replace", `{"path":"home/a.md","content":"x","expected_hash":"aaaaaaaaaaaa"}`},
		{"obsidian_search", `{"query":"x","path":"home"}`},
		{"obsidian_list", `{"path":"home"}`},
	}
	for _, c := range refused {
		if err := o.CheckScope(s, c.tool, json.RawMessage(c.args)); !tools.IsRefusal(err) {
			t.Errorf("%s %s: got %v, want a refusal", c.tool, c.args, err)
		}
	}
}
