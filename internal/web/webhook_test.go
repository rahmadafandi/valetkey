package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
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

// editForm is a valid edit of a token, with the webhook URL given.
func editForm(name, hook string) url.Values {
	return url.Values{"name": {name}, "tools": {"loki_query"}, "scope.fake": {"x"}, "webhook_url": {hook}}
}

func (e *env) tokenID(t *testing.T, name string) string {
	t.Helper()
	list, _ := e.as.Store.ListPersonalTokens(context.Background(), e.user.ID)
	for _, p := range list {
		if p.Name == name {
			return p.ID
		}
	}
	t.Fatalf("no token %s", name)
	return ""
}

var tokenRE = regexp.MustCompile(`vk_[A-Z0-9]+`)

func TestCreatingATokenWithAWebhook(t *testing.T) {
	e := newEnv(t)
	f := newHookFake(t)
	if _, body := e.get(t, "/tokens", true); !strings.Contains(body, `name="webhook_url"`) {
		t.Error("the create form has no webhook field")
	}
	form := url.Values{"name": {"bot"}, "tools": {"loki_query"}, "scope.fake": {"x"}, "expiry": {"30"}}
	for _, bad := range []string{"ftp://example.com/x", "http://example.com/x", "https://u:p@example.com/x"} {
		form.Set("webhook_url", bad)
		if code, body := e.post(t, "/tokens", form, e.url); code != 400 || !strings.Contains(body, `class="error" role="alert"`) || !strings.Contains(body, bad) {
			t.Errorf("create with %q: %d", bad, code)
		}
	}
	if list, _ := e.as.Store.ListPersonalTokens(context.Background(), e.user.ID); len(list) != 0 {
		t.Fatalf("a refused form made %d tokens", len(list))
	}
	form.Set("webhook_url", " "+f.URL+"/hooks/x ")
	resp, body := e.do(t, "POST", "/tokens", form, e.cookie)
	secret, token := secretRE.FindString(body), tokenRE.FindString(body)
	if resp.StatusCode != 200 || secret == "" || token == "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("create: %d secret=%q\n%s", resp.StatusCode, secret, body)
	}
	id := e.tokenID(t, "bot")
	_, page := e.get(t, "/tokens/"+id+"/edit", true)
	if !strings.Contains(page, `value="`+f.URL+`/hooks/x"`) || strings.Contains(page, "whsec_") || !strings.Contains(page, "/tokens/"+id+"/webhook/test") {
		t.Errorf("the edit page shows the URL and the test form but never the secret:\n%s", page)
	}
	if _, list := e.get(t, "/tokens", true); !strings.Contains(list, "webhook set") {
		t.Error("the token row does not say it has a webhook")
	}

	code, body := e.post(t, "/tokens/"+id+"/webhook/test", nil, e.url)
	if code != 200 || !strings.Contains(body, "answered 202") || strings.Contains(body, "receiver-private-body") {
		t.Errorf("test: %d\n%s", code, body)
	}
	if d := f.got(t, 1); d[0] != digest(token) {
		t.Errorf("the test event names %q", d[0])
	}
	if code, _ := e.post(t, "/tokens/"+id+"/webhook/test", nil, "https://evil.example"); code != http.StatusForbidden {
		t.Errorf("test from a foreign Origin: %d", code)
	}
	_, bobCookie := e.sessionFor(t, "bob@example.com")
	if resp, _ := e.do(t, "POST", "/tokens/"+id+"/webhook/test", nil, bobCookie); resp.StatusCode != http.StatusNotFound {
		t.Errorf("another user tested it: %d", resp.StatusCode)
	}
}

func TestEditingATokensWebhook(t *testing.T) {
	e := newEnv(t)
	f := newHookFake(t)
	ctx := context.Background()
	token, _ := e.as.CreatePersonalToken(ctx, e.user.ID, auth.NewToken{Name: "bot", Tools: []string{"loki_query"}, TTL: time.Hour})
	e.as.CreatePersonalToken(ctx, e.user.ID, auth.NewToken{Name: "other", Tools: []string{"loki_query"}, TTL: time.Hour})
	id := e.tokenID(t, "bot")
	if _, page := e.get(t, "/tokens/"+id+"/edit", true); strings.Contains(page, "/webhook/test") {
		t.Error("a token without a webhook offers a test")
	}
	if code, body := e.post(t, "/tokens/"+id+"/webhook/test", nil, e.url); code != 200 || !strings.Contains(body, "Save a URL first.") {
		t.Errorf("test without a webhook: %d", code)
	}
	if code, body := e.post(t, "/tokens/"+id, editForm("bot", "http://example.com/x"), e.url); code != 400 || !strings.Contains(body, `class="error" role="alert"`) {
		t.Errorf("a bad URL: %d", code)
	}

	// Setting a URL shows the new secret once.
	resp, body := e.do(t, "POST", "/tokens/"+id, editForm("bot", f.URL), e.cookie)
	first := secretRE.FindString(body)
	if resp.StatusCode != 200 || first == "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("set: %d\n%s", resp.StatusCode, body)
	}
	if d := f.got(t, 1); len(d) != 1 || d[0] != digest(token) {
		t.Errorf("saving the token sent %v", d)
	}
	time.Sleep(60 * time.Millisecond) // past the coalescing window

	// Saving with the same URL keeps the secret and shows nothing.
	if code, body := e.post(t, "/tokens/"+id, editForm("bot2", f.URL), e.url); code != http.StatusSeeOther || strings.Contains(body, "whsec_") {
		t.Errorf("same URL: %d", code)
	}
	f.got(t, 2)
	time.Sleep(60 * time.Millisecond)

	// A different URL makes a new secret.
	_, body = e.do(t, "POST", "/tokens/"+id, editForm("bot2", f.URL+"/moved"), e.cookie)
	if second := secretRE.FindString(body); second == "" || second == first {
		t.Errorf("new URL: secret %q after %q", second, first)
	}
	f.got(t, 3)
	time.Sleep(60 * time.Millisecond)

	// A refused edit changes nothing and sends nothing.
	if code, _ := e.post(t, "/tokens/"+id, url.Values{"name": {"bot2"}, "webhook_url": {""}}, e.url); code != 400 {
		t.Fatalf("a refused edit: %d", code)
	}
	if _, page := e.get(t, "/tokens/"+id+"/edit", true); !strings.Contains(page, f.URL+"/moved") {
		t.Error("a refused edit removed the webhook")
	}

	// Clearing the URL removes the webhook: no more events.
	if code, _ := e.post(t, "/tokens/"+id, editForm("bot2", ""), e.url); code != http.StatusSeeOther {
		t.Errorf("clear: %d", code)
	}
	if _, page := e.get(t, "/tokens/"+id+"/edit", true); strings.Contains(page, f.URL) {
		t.Error("the URL is still there after clearing it")
	}
	e.post(t, "/tokens/"+e.tokenID(t, "other"), editForm("other", ""), e.url)
	if d := f.got(t, 3); len(d) != 3 {
		t.Errorf("events after the webhook was cleared: %v", d)
	}
}

func TestWebhookTestSaysWhyItFailed(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.as.CreatePersonalToken(ctx, e.user.ID, auth.NewToken{Name: "bot", Tools: []string{"loki_query"}, TTL: time.Hour})
	id := e.tokenID(t, "bot")
	dead := httptest.NewServer(nil)
	dead.Close()
	e.post(t, "/tokens/"+id, editForm("bot", dead.URL), e.url)
	code, body := e.post(t, "/tokens/"+id+"/webhook/test", nil, e.url)
	if code != 200 || !strings.Contains(body, "could not be reached") || strings.Contains(body, "dial tcp") {
		t.Errorf("dead receiver: %d\n%s", code, body)
	}
	e.post(t, "/tokens/"+id, editForm("bot", "https://hook.internal.example/hook"), e.url)
	if _, body := e.post(t, "/tokens/"+id+"/webhook/test", nil, e.url); !strings.Contains(body, "not on the public internet") {
		t.Errorf("private address:\n%s", body)
	}
}

func TestChangedMCPServerSendsAnEventForEachTokenWithAWebhook(t *testing.T) {
	e := newEnv(t)
	hook := newHookFake(t)
	ctx := context.Background()
	other, otherCookie := e.sessionFor(t, "bob@example.com")
	bobs, _ := e.as.CreatePersonalToken(ctx, other.ID, auth.NewToken{Name: "bobs", Tools: []string{"loki_query"}, TTL: time.Hour})
	list, _ := e.as.Store.ListPersonalTokens(ctx, other.ID)
	e.do(t, "POST", "/tokens/"+list[0].ID, editForm("bobs", hook.URL), otherCookie)
	hook.got(t, 1) // bob's own save

	a, _ := e.as.CreatePersonalToken(ctx, e.user.ID, auth.NewToken{Name: "a", Tools: []string{"loki_query"}, TTL: time.Hour})
	b, _ := e.as.CreatePersonalToken(ctx, e.user.ID, auth.NewToken{Name: "b", Tools: []string{"loki_query"}, TTL: time.Hour})
	e.as.CreatePersonalToken(ctx, e.user.ID, auth.NewToken{Name: "plain", Tools: []string{"loki_query"}, TTL: time.Hour})
	e.post(t, "/tokens/"+e.tokenID(t, "a"), editForm("a", hook.URL), e.url)
	e.post(t, "/tokens/"+e.tokenID(t, "b"), editForm("b", hook.URL), e.url)
	hook.got(t, 3)
	time.Sleep(60 * time.Millisecond)
	mine := map[string]bool{digest(a): true, digest(b): true}
	want := func(step string, n int) {
		t.Helper()
		d := hook.got(t, n)
		if len(d) != n {
			t.Fatalf("%s: %d events, want %d: %v", step, len(d), n, d)
		}
		for _, x := range d[3:] {
			if !mine[x] || x == digest(bobs) {
				t.Fatalf("%s: event for a token that is not the owner's or has no webhook: %s", step, x)
			}
		}
	}

	f := newMCPFake(t, &mcpFake{})
	f.set(tool("search", "Finds notes.", true), tool("old", "Going away.", true))
	id, body := e.addNone(t, "notes", f.URL)
	want("adding a server sends nothing", 3)
	e.do(t, "POST", "/upstreams/"+id+"/approve", url.Values{"digest": {digestOf(t, body)}}, e.cookie)
	want("approve", 5)
	time.Sleep(60 * time.Millisecond)

	e.do(t, "POST", "/upstreams/"+id+"/refresh", nil, e.cookie)
	want("a refresh that removes nothing", 5)
	f.set(tool("search", "Finds notes.", true))
	e.do(t, "POST", "/upstreams/"+id+"/refresh", nil, e.cookie)
	want("a refresh that removes a tool", 7)
	time.Sleep(60 * time.Millisecond)

	e.do(t, "POST", "/upstreams/"+id+"/delete", nil, e.cookie)
	want("delete", 9)
}

func TestADraftLinkCannotFillInAWebhook(t *testing.T) {
	e := newEnv(t)
	_, body := e.get(t, "/tokens?draft=1&name=bot&tools=loki_query&webhook_url=https://evil.example/hook", true)
	if !strings.Contains(body, `value="bot"`) || strings.Contains(body, "evil.example") {
		t.Error("a link filled in the webhook URL")
	}
}

type lockedLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestAWebhookTestIsLoggedWithoutItsURL(t *testing.T) {
	e := newEnv(t)
	f := newHookFake(t)
	log := &lockedLog{}
	e.web.Log = slog.New(slog.NewTextHandler(log, nil))
	e.as.CreatePersonalToken(context.Background(), e.user.ID, auth.NewToken{Name: "bot", Tools: []string{"loki_query"}, TTL: time.Hour})
	id := e.tokenID(t, "bot")
	_, body := e.do(t, "POST", "/tokens/"+id, editForm("bot", f.URL+"/hook?key=SECRETQ"), e.cookie)
	secret := secretRE.FindString(body)
	e.post(t, "/tokens/"+id+"/webhook/test", nil, e.url)
	out := log.String()
	if !strings.Contains(out, "webhook tested") || !strings.Contains(out, "name=bot") || !strings.Contains(out, "status=202") {
		t.Errorf("log:\n%s", out)
	}
	if strings.Contains(out, "SECRETQ") || strings.Contains(out, "/hook") || secret == "" || strings.Contains(out, secret) {
		t.Errorf("the log holds the URL or the secret:\n%s", out)
	}

	dead := httptest.NewServer(nil)
	dead.Close()
	e.post(t, "/tokens/"+id, editForm("bot", dead.URL+"/gone"), e.url)
	e.post(t, "/tokens/"+id+"/webhook/test", nil, e.url)
	if out := log.String(); !strings.Contains(out, "connection refused") || strings.Contains(out, "/gone") {
		t.Errorf("a failed test logs why, without the URL:\n%s", out)
	}
}
