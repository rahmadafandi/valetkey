package web

import (
	"net/http"
	"strings"
	"testing"
)

func TestDraftLinkFillsTheCreateFormWithoutCreating(t *testing.T) {
	e := newEnv(t)
	const link = "/tokens?draft=1&name=atlas&tools=loki_query&scope.fake=x&expiry=7&max_writes=5&dry_run=on"
	if code, _ := e.get(t, link, false); code != http.StatusFound {
		t.Errorf("signed out: %d", code)
	}
	code, body := e.get(t, link, true)
	for _, want := range []string{"Nothing is created until you press Create token", `value="atlas"`, `value="loki_query" checked`,
		`<option value="7" selected>`, `value="5"`, "No tokens yet."} {
		if code != 200 || !strings.Contains(body, want) {
			t.Errorf("draft page misses %q (status %d)", want, code)
		}
	}
	if strings.Contains(body, `value="jenkins_deploy" checked`) {
		t.Error("a tool the draft did not name is ticked")
	}
	if _, body := e.get(t, "/tokens", true); strings.Contains(body, "Nothing is created until") {
		t.Error("the plain tokens page shows the draft notice")
	}
	if _, body := e.get(t, "/tokens?draft=1&name=x&tools=rm_rf", true); !strings.Contains(body, "Unknown tool rm_rf.") {
		t.Error("a draft naming an unknown tool does not say so")
	}
}
