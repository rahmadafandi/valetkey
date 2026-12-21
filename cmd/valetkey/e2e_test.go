package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"

	"github.com/rahmadafandi/valetkey/internal/auth"
	"github.com/rahmadafandi/valetkey/internal/config"
	"github.com/rahmadafandi/valetkey/internal/proxy"
	"github.com/rahmadafandi/valetkey/internal/store"
)

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func TestEndToEnd(t *testing.T) {
	ctx := context.Background()
	st := store.OpenTest(t)

	jenkins := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "alice" || p != "tok" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/me/api/json":
			w.Write([]byte(`{"id":"alice"}`))
		case "/job/app/api/json":
			w.Write([]byte(`{"builds":[{"number":7,"result":"SUCCESS","timestamp":1760396400000,"changeSet":{"items":[]}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer jenkins.Close()

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "catalog.json"), []byte(`[{"name":"valetkey","description":"this server"}]`), 0o600)

	ts := httptest.NewUnstartedServer(nil)
	pub := "http://" + ts.Listener.Addr().String()
	cfg := config.Config{
		PublicURL: pub, OIDCIssuer: "https://idp.example.com", OIDCClientID: "cid", AllowedDomains: []string{"example.com"},
		VaultKey: bytes.Repeat([]byte{1}, 32), SessionKey: []byte(strings.Repeat("s", 32)),
		AccessTTL: time.Hour, RefreshTTL: time.Hour, SessionTTL: time.Hour,
		Upstreams:   map[string]config.Upstream{"jenkins": {URL: jenkins.URL}},
		CatalogFile: filepath.Join(dir, "catalog.json"),
	}
	h, _, err := buildHandler(cfg, st, oauth2.Endpoint{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = h
	ts.Start()
	defer ts.Close()

	// 1. An unauthenticated client is pointed at the OAuth metadata.
	resp, err := http.Post(pub+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), pub+"/.well-known/oauth-protected-resource") {
		t.Fatalf("unauthenticated: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}

	// 2. A signed-in user. The token is issued directly; internal/auth tests the OAuth flow itself.
	u, _ := st.UpsertUser(ctx, "rahmad@example.com")
	st.CreateClient(ctx, store.Client{ID: "c1", RedirectURIs: []string{"https://x/cb"}})
	sum := sha256.Sum256([]byte("e2e-access"))
	st.SaveToken(ctx, store.Token{Hash: sum[:], Kind: "access", ClientID: "c1", UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour)})
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "0"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: pub + "/mcp", HTTPClient: &http.Client{Transport: bearer("e2e-access")}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	call := func(name string, args map[string]any) (string, bool) {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return res.Content[0].(*mcp.TextContent).Text, res.IsError
	}

	// 3. Jenkins is not connected yet.
	builds := map[string]any{"jobURL": jenkins.URL + "/job/app"}
	if text, isErr := call("jenkins_builds", builds); !isErr || text != "Jenkins is not connected. Connect it at "+pub+"/connect/jenkins" {
		t.Fatalf("before connect: %q", text)
	}

	// 4. Connect Jenkins through the web form.
	rec := httptest.NewRecorder()
	(&auth.Server{Signer: auth.NewSigner(cfg.SessionKey), PublicURL: pub, SessionTTL: time.Hour}).SetSession(rec, u)
	req, _ := http.NewRequest("POST", pub+"/connect/jenkins", strings.NewReader(url.Values{"username": {"alice"}, "token": {"tok"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", pub)
	req.AddCookie(rec.Result().Cookies()[0])
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err = noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("connect: %d", resp.StatusCode)
	}

	// 5. The same tool call now reaches Jenkins with the user's credentials.
	if text, isErr := call("jenkins_builds", builds); isErr || !strings.Contains(text, "#7 SUCCESS") {
		t.Fatalf("after connect: %q", text)
	}

	// 6. Destructive tools are annotated.
	tl, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range tl.Tools {
		if x.Name == "jenkins_deploy" && (x.Annotations.DestructiveHint == nil || !*x.Annotations.DestructiveHint) {
			t.Error("jenkins_deploy is not marked destructive")
		}
		if strings.HasPrefix(x.Name, "argocd_") {
			t.Errorf("%s listed although ARGOCD_URL is unset", x.Name)
		}
	}

	// 7. A personal access token created on /tokens sees only its tools and acts
	// as its owner (with the Jenkins credentials connected above) within its scope.
	req, _ = http.NewRequest("POST", pub+"/tokens", strings.NewReader(url.Values{
		"name": {"atlas"}, "tools": {"jenkins_builds"}, "scope.jenkins": {"app"}, "expiry": {"7"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", pub)
	req.AddCookie(rec.Result().Cookies()[0])
	resp, err = noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := regexp.MustCompile(`<pre class="key">(vk_[A-Z0-9]+)</pre>`).FindSubmatch(page)
	if resp.StatusCode != 200 || m == nil {
		t.Fatalf("create token: %d", resp.StatusCode)
	}
	pat, err := mcp.NewClient(&mcp.Implementation{Name: "atlas", Version: "0"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: pub + "/mcp", HTTPClient: &http.Client{Transport: bearer(string(m[1]))}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pat.Close()
	ptl, err := pat.ListTools(ctx, nil)
	if err != nil || len(ptl.Tools) != 1 {
		t.Fatalf("token tools/list: %v %v", ptl, err)
	}
	res, err := pat.CallTool(ctx, &mcp.CallToolParams{Name: "jenkins_builds", Arguments: builds})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "#7 SUCCESS") {
		t.Fatalf("token in scope: %+v %v", res, err)
	}
	res, err = pat.CallTool(ctx, &mcp.CallToolParams{Name: "jenkins_builds", Arguments: map[string]any{"jobURL": jenkins.URL + "/job/other"}})
	if err != nil || !res.IsError || !strings.HasPrefix(res.Content[0].(*mcp.TextContent).Text, "refused:") {
		t.Fatalf("token out of scope: %+v %v", res, err)
	}
	if res, err := pat.CallTool(ctx, &mcp.CallToolParams{Name: "jenkins_deploy", Arguments: builds}); err == nil && !res.IsError {
		t.Fatal("token called a tool it was not given")
	}

	calls, err := st.ListCalls(ctx, store.CallFilter{UserID: u.ID, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	var refused, ok bool
	for _, c := range calls {
		refused = refused || (c.TokenName == "atlas" && c.Outcome == "refused")
		ok = ok || (c.TokenName == "atlas" && c.Outcome == "ok" && c.Tool == "jenkins_builds")
	}
	if !refused || !ok {
		t.Errorf("audit log misses token calls: %+v", calls)
	}

	// 8. An agent drafts a token. A token that lists the draft tool may call it;
	// it gets a link, and the link fills the create form without creating anything.
	req, _ = http.NewRequest("POST", pub+"/tokens", strings.NewReader(url.Values{
		"name": {"drafter"}, "tools": {"valetkey_token_draft"}, "expiry": {"7"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", pub)
	req.AddCookie(rec.Result().Cookies()[0])
	resp, err = noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	page, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if m = regexp.MustCompile(`<pre class="key">(vk_[A-Z0-9]+)</pre>`).FindSubmatch(page); m == nil {
		t.Fatalf("create drafter token: %d", resp.StatusCode)
	}
	drafter, err := mcp.NewClient(&mcp.Implementation{Name: "drafter", Version: "0"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: pub + "/mcp", HTTPClient: &http.Client{Transport: bearer(string(m[1]))}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer drafter.Close()
	draft := map[string]any{"name": "pru", "tools": []string{"jenkins_builds"}, "scope": map[string]any{"jenkins": "app"}}
	res, err = drafter.CallTool(ctx, &mcp.CallToolParams{Name: "valetkey_token_draft", Arguments: draft})
	if err != nil || res.IsError {
		t.Fatalf("draft by token: %+v %v", res, err)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	link := text[strings.Index(text, pub+"/tokens?"):]
	if strings.Contains(text, "vk_") || !strings.HasPrefix(link, pub+"/tokens?") {
		t.Fatalf("draft answer: %q", text)
	}
	req, _ = http.NewRequest("GET", link, nil)
	req.AddCookie(rec.Result().Cookies()[0])
	resp, err = noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	page, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{`value="pru"`, `value="jenkins_builds" checked`, "Nothing is created until you press Create token"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("drafted form misses %q", want)
		}
	}
	if strings.Contains(string(page), "<strong>pru</strong>") {
		t.Error("opening the draft link created the token")
	}
	if text, isErr := call("valetkey_token_draft", draft); isErr || !strings.Contains(text, pub+"/tokens?") {
		t.Errorf("draft by a signed-in client: %q", text)
	}
	if text, isErr := call("valetkey_token_draft", map[string]any{"name": "pru", "tools": []string{"rm_rf"}}); !isErr || !strings.Contains(text, "Unknown tool rm_rf.") {
		t.Errorf("draft naming an unknown tool: %q", text)
	}

	// 9. Health check.
	resp, _ = http.Get(pub + "/healthz")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("healthz: %d", resp.StatusCode)
	}
}

// A user's own MCP server: its approved tool is offered on /tokens, a token
// holding it calls it through /mcp, and the call shows up on /activity.
func TestProxiedToolEndToEnd(t *testing.T) {
	ctx := context.Background()
	st := store.OpenTest(t)

	upstream := mcp.NewServer(&mcp.Implementation{Name: "upstream", Version: "0"}, nil)
	upstream.AddTool(&mcp.Tool{Name: "echo", InputSchema: map[string]any{"type": "object"}, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "upstream says " + string(req.Params.Arguments)}}}, nil
		})
	up := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return upstream }, &mcp.StreamableHTTPOptions{Stateless: true}))
	defer up.Close()

	ts := httptest.NewUnstartedServer(nil)
	pub := "http://" + ts.Listener.Addr().String()
	cfg := config.Config{
		PublicURL: pub, OIDCIssuer: "https://idp.example.com", OIDCClientID: "cid", AllowedDomains: []string{"example.com"},
		VaultKey: bytes.Repeat([]byte{1}, 32), SessionKey: []byte(strings.Repeat("s", 32)),
		AccessTTL: time.Hour, RefreshTTL: time.Hour, SessionTTL: time.Hour, Upstreams: map[string]config.Upstream{},
		UpstreamAllowHosts: []string{"127.0.0.1"}, CatalogFile: filepath.Join(t.TempDir(), "none.json"),
		GoogleClientID: "cid.apps.googleusercontent.com", GoogleClientSecret: "gsecret",
	}
	h, _, err := buildHandler(cfg, st, oauth2.Endpoint{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = h
	ts.Start()
	defer ts.Close()

	u, _ := st.UpsertUser(ctx, "rahmad@example.com")
	gh, err := st.CreateUpstream(ctx, store.Upstream{UserID: u.ID, Name: "github", URL: up.URL, Auth: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ApproveTools(ctx, u.ID, gh.ID, []store.UpstreamTool{{Name: "echo", Description: "Echo back.", InputSchema: `{"type":"object"}`}}); err != nil {
		t.Fatal(err)
	}
	// A server whose name does not resolve: the DNS error names the resolver.
	db, err := st.CreateUpstream(ctx, store.Upstream{UserID: u.ID, Name: "db", URL: "https://db.invalid/mcp", Auth: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ApproveTools(ctx, u.ID, db.ID, []store.UpstreamTool{{Name: "echo", InputSchema: `{"type":"object"}`}}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	(&auth.Server{Signer: auth.NewSigner(cfg.SessionKey), PublicURL: pub, SessionTTL: time.Hour}).SetSession(rec, u)
	cookie := rec.Result().Cookies()[0]
	do := func(method, path string, form url.Values) (int, string) {
		req, _ := http.NewRequest(method, pub+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", pub)
		req.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, page := do("GET", "/tokens", nil); code != 200 || !strings.Contains(page, `value="github__echo"`) {
		t.Fatalf("token form does not offer github__echo: %d", code)
	}
	// Google Drive is on: its own connect page, its tools and its scope field.
	if code, page := do("GET", "/connect/google", nil); code != 200 || !strings.Contains(page, "Sign in with Google") {
		t.Fatalf("Google connect page: %d", code)
	}
	if _, page := do("GET", "/tokens", nil); !strings.Contains(page, `value="google_drive_read"`) || !strings.Contains(page, `name="scope.google"`) ||
		!strings.Contains(page, "Google Drive folders and files") {
		t.Fatal("token form does not offer the Google Drive tools with their scope field")
	}
	if _, page := do("GET", "/", nil); !strings.Contains(page, `href="/connect/google"`) {
		t.Fatal("home does not link to the Google connect page")
	}
	code, page := do("POST", "/tokens", url.Values{"name": {"bot"}, "tools": {"github__echo", "db__echo"}, "expiry": {"7"}})
	m := regexp.MustCompile(`<pre class="key">(vk_[A-Z0-9]+)</pre>`).FindStringSubmatch(page)
	if code != 200 || m == nil {
		t.Fatalf("create token: %d", code)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "bot", Version: "0"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: pub + "/mcp", HTTPClient: &http.Client{Transport: bearer(m[1])}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "github__echo", Arguments: map[string]any{"q": "hi"}})
	if err != nil || res.IsError || res.Content[0].(*mcp.TextContent).Text != `upstream says {"q":"hi"}` {
		t.Fatalf("proxied call: %+v %v", res, err)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "db__echo", Arguments: map[string]any{}})
	if err != nil || !res.IsError || res.Content[0].(*mcp.TextContent).Text != "db: "+proxy.Reason(&net.DNSError{}) {
		t.Fatalf("unreachable call: %+v %v", res.Content[0], err)
	}
	code, page = do("GET", "/activity", nil)
	if code != 200 || !strings.Contains(page, "<code>github__echo</code>") || !strings.Contains(page, "token bot") {
		t.Errorf("activity does not list the proxied call: %d", code)
	}
	if !strings.Contains(page, "<code>db__echo</code>") || strings.Contains(page, "lookup") || strings.Contains(page, "no such host") {
		t.Errorf("activity shows the raw DNS error or lacks the failed call:\n%s", page)
	}
}
