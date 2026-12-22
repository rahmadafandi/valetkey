package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahmadafandi/valetkey/internal/auth"
)

// hookFake is a webhook receiver that records the token digests it is sent.
type hookFake struct {
	*httptest.Server
	mu      sync.Mutex
	digests []string
	status  int
}

func newHookFake(t *testing.T) *hookFake {
	f := &hookFake{status: http.StatusAccepted}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Token string `json:"token_sha256"`
		}
		json.NewDecoder(r.Body).Decode(&b)
		f.mu.Lock()
		f.digests = append(f.digests, b.Token)
		code := f.status
		f.mu.Unlock()
		w.WriteHeader(code)
		io.WriteString(w, "receiver-private-body")
	}))
	t.Cleanup(f.Close)
	return f
}

// got waits for n events and returns every digest seen so far.
func (f *hookFake) got(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		f.mu.Lock()
		d := append([]string(nil), f.digests...)
		f.mu.Unlock()
		if len(d) >= n || time.Now().After(deadline) {
			if len(d) < n {
				t.Fatalf("got %d events, want %d", len(d), n)
			}
			time.Sleep(80 * time.Millisecond) // let a stray extra event show up
			f.mu.Lock()
			defer f.mu.Unlock()
			return append([]string(nil), f.digests...)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func digest(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

var secretRE = regexp.MustCompile(`whsec_[A-Z0-9]+`)

func TestWebhookPage(t *testing.T) {
	e := newEnv(t)
	f := newHookFake(t)
	if code, _ := e.get(t, "/webhook", false); code != http.StatusFound {
		t.Errorf("signed out: %d", code)
	}
	if code, body := e.get(t, "/webhook", true); code != 200 || !strings.Contains(body, `name="url"`) || strings.Contains(body, `value="test"`) {
		t.Errorf("empty page: %d", code)
	}
	if _, body := e.get(t, "/tokens", true); !strings.Contains(body, `href="/webhook"`) {
		t.Error("the tokens page does not link to the webhook page")
	}
	save := url.Values{"action": {"save"}, "url": {f.URL + "/hooks/x"}}
	if code, _ := e.post(t, "/webhook", save, "https://evil.example"); code != http.StatusForbidden {
		t.Errorf("foreign Origin: %d", code)
	}
	for _, bad := range []string{"", "ftp://example.com/x", "http://example.com/x", "https://u:p@example.com/x"} {
		if code, body := e.post(t, "/webhook", url.Values{"action": {"save"}, "url": {bad}}, e.url); code != 400 || !strings.Contains(body, `class="error" role="alert"`) {
			t.Errorf("save %q: %d", bad, code)
		}
	}
	code, body := e.post(t, "/webhook", save, e.url)
	secret := secretRE.FindString(body)
	if code != 200 || secret == "" {
		t.Fatalf("save: %d\n%s", code, body)
	}
	_, page := e.get(t, "/webhook", true)
	if !strings.Contains(page, f.URL+"/hooks/x") || strings.Contains(page, "whsec_") || !strings.Contains(page, `value="test"`) {
		t.Errorf("page after save shows the URL but never the secret:\n%s", page)
	}

	code, body = e.post(t, "/webhook", url.Values{"action": {"test"}}, e.url)
	if code != 200 || !strings.Contains(body, "answered 202") || strings.Contains(body, "receiver-private-body") {
		t.Errorf("test: %d\n%s", code, body)
	}
	if d := f.got(t, 1); d[0] != strings.Repeat("0", 64) {
		t.Errorf("test without a token sent %q", d[0])
	}

	token, _ := e.as.CreatePersonalToken(context.Background(), e.user.ID, auth.NewToken{Name: "bot", Tools: []string{"loki_query"}, TTL: time.Hour})
	_, page = e.get(t, "/webhook", true)
	id := regexp.MustCompile(`<option value="([^"]+)">bot</option>`).FindStringSubmatch(page)
	if id == nil {
		t.Fatalf("the test form does not list the token:\n%s", page)
	}
	f.mu.Lock()
	f.status = http.StatusUnauthorized
	f.mu.Unlock()
	code, body = e.post(t, "/webhook", url.Values{"action": {"test"}, "token": {id[1]}}, e.url)
	if code != 200 || !strings.Contains(body, "answered 401") {
		t.Errorf("test with a token: %d\n%s", code, body)
	}
	if d := f.got(t, 2); d[1] != digest(token) {
		t.Errorf("test with a token sent %q", d[1])
	}
	if code, _ := e.post(t, "/webhook", url.Values{"action": {"test"}, "token": {"someone-elses"}}, e.url); code != http.StatusNotFound {
		t.Errorf("test with an unknown token: %d", code)
	}

	if code, _ := e.post(t, "/webhook", url.Values{"action": {"remove"}}, e.url); code != http.StatusSeeOther {
		t.Errorf("remove: %d", code)
	}
	if _, page := e.get(t, "/webhook", true); strings.Contains(page, f.URL) {
		t.Error("the URL is still there after remove")
	}
}

func TestWebhookTestSaysWhyItFailed(t *testing.T) {
	e := newEnv(t)
	dead := httptest.NewServer(nil)
	dead.Close()
	e.post(t, "/webhook", url.Values{"action": {"save"}, "url": {dead.URL}}, e.url)
	code, body := e.post(t, "/webhook", url.Values{"action": {"test"}}, e.url)
	if code != 200 || !strings.Contains(body, "could not be reached") || strings.Contains(body, "127.0.0.1:") && strings.Contains(body, "dial tcp") {
		t.Errorf("dead receiver: %d\n%s", code, body)
	}
	e.post(t, "/webhook", url.Values{"action": {"save"}, "url": {"https://hook.internal.example/hook"}}, e.url)
	if _, body := e.post(t, "/webhook", url.Values{"action": {"test"}}, e.url); !strings.Contains(body, "not on the public internet") {
		t.Errorf("private address:\n%s", body)
	}
}

func TestSavingATokenSendsItsEvent(t *testing.T) {
	e := newEnv(t)
	f := newHookFake(t)
	ctx := context.Background()
	e.post(t, "/webhook", url.Values{"action": {"save"}, "url": {f.URL}}, e.url)
	token, _ := e.as.CreatePersonalToken(ctx, e.user.ID, auth.NewToken{Name: "bot", Tools: []string{"loki_query"}, TTL: time.Hour})
	e.as.CreatePersonalToken(ctx, e.user.ID, auth.NewToken{Name: "other", Tools: []string{"loki_query"}, TTL: time.Hour})
	list, _ := e.as.Store.ListPersonalTokens(ctx, e.user.ID)
	var id string
	for _, p := range list {
		if p.Name == "bot" {
			id = p.ID
		}
	}
	form := url.Values{"name": {"bot"}, "tools": {"loki_query", "jenkins_deploy"}, "scope.fake": {"x"}}
	if code, body := e.post(t, "/tokens/"+id, form, e.url); code != http.StatusSeeOther {
		t.Fatalf("edit: %d\n%s", code, body)
	}
	if d := f.got(t, 1); len(d) != 1 || d[0] != digest(token) {
		t.Errorf("events = %v, want only %s", d, digest(token))
	}
	if code, _ := e.post(t, "/tokens/"+id, url.Values{"name": {"bot"}}, e.url); code != 400 {
		t.Fatalf("a refused edit: %d", code)
	}
	if d := f.got(t, 1); len(d) != 1 {
		t.Errorf("a refused edit sent an event: %v", d)
	}
}

func TestChangedMCPServerSendsAnEventForEachToken(t *testing.T) {
	e := newEnv(t)
	hook := newHookFake(t)
	ctx := context.Background()
	other, otherCookie := e.sessionFor(t, "bob@example.com")
	e.do(t, "POST", "/webhook", url.Values{"action": {"save"}, "url": {hook.URL}}, otherCookie)
	bobs, _ := e.as.CreatePersonalToken(ctx, other.ID, auth.NewToken{Name: "bobs", Tools: []string{"loki_query"}, TTL: time.Hour})

	e.post(t, "/webhook", url.Values{"action": {"save"}, "url": {hook.URL}}, e.url)
	a, _ := e.as.CreatePersonalToken(ctx, e.user.ID, auth.NewToken{Name: "a", Tools: []string{"loki_query"}, TTL: time.Hour})
	b, _ := e.as.CreatePersonalToken(ctx, e.user.ID, auth.NewToken{Name: "b", Tools: []string{"loki_query"}, TTL: time.Hour})
	mine := map[string]bool{digest(a): true, digest(b): true}
	want := func(step string, n int) {
		t.Helper()
		d := hook.got(t, n)
		if len(d) != n {
			t.Fatalf("%s: %d events, want %d: %v", step, len(d), n, d)
		}
		for _, x := range d {
			if !mine[x] || x == digest(bobs) {
				t.Fatalf("%s: event for a token that is not the owner's: %s", step, x)
			}
		}
	}

	f := newMCPFake(t, &mcpFake{})
	f.set(tool("search", "Finds notes.", true), tool("old", "Going away.", true))
	id, body := e.addNone(t, "notes", f.URL)
	want("adding a server sends nothing", 0)
	e.do(t, "POST", "/upstreams/"+id+"/approve", url.Values{"digest": {digestOf(t, body)}}, e.cookie)
	want("approve", 2)
	time.Sleep(60 * time.Millisecond) // past the coalescing window

	e.do(t, "POST", "/upstreams/"+id+"/refresh", nil, e.cookie)
	want("a refresh that removes nothing", 2)
	f.set(tool("search", "Finds notes.", true))
	e.do(t, "POST", "/upstreams/"+id+"/refresh", nil, e.cookie)
	want("a refresh that removes a tool", 4)
	time.Sleep(60 * time.Millisecond)

	e.do(t, "POST", "/upstreams/"+id+"/delete", nil, e.cookie)
	want("delete", 6)
}

func TestSecretPageIsNotCached(t *testing.T) {
	e := newEnv(t)
	resp, body := e.do(t, "POST", "/webhook", url.Values{"action": {"save"}, "url": {"https://agents.example.com/hook"}}, e.cookie)
	if resp.StatusCode != 200 || !strings.Contains(body, "whsec_") || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("%d Cache-Control=%q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
}
