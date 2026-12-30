package google

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rahmadafandi/valetkey/internal/tools"
	"github.com/rahmadafandi/valetkey/internal/upstream"
)

const (
	refreshTok = "refresh-SECRET"
	accessTok  = "access-SECRET"
)

// fake is Google's token endpoint, revoke endpoint and Drive in one server.
type fake struct {
	*httptest.Server
	refreshes, revokes atomic.Int32
	tokenStatus        int               // 0 means 200
	tokenBody          string            // overrides the refresh answer
	codeAnswer         string            // overrides the code exchange answer
	lastForm           url.Values        // the last form posted to the token endpoint
	drive              http.HandlerFunc  // handles /drive/ once the bearer token is checked
	endless            bool              // every files.list page says there is another
	calls              map[string]int    // Drive requests by path
	write              http.HandlerFunc  // handles every request but a Drive GET, once the bearer token is checked
	bodies             map[string]string // last such request by path: method, content type, then the body
	queries            map[string]string // last raw query by path
}

func newFake(t *testing.T) (*fake, *Google) {
	f := &fake{calls: map[string]int{}, queries: map[string]string{}, bodies: map[string]string{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			r.ParseForm()
			f.lastForm = r.PostForm
			w.Header().Set("Content-Type", "application/json")
			if r.PostForm.Get("grant_type") == "authorization_code" {
				body := f.codeAnswer
				if body == "" {
					body = `{"access_token":"` + accessTok + `","refresh_token":"` + refreshTok + `","expires_in":3600,"token_type":"Bearer"}`
				}
				w.Write([]byte(body))
				return
			}
			f.refreshes.Add(1)
			if f.tokenStatus != 0 {
				w.WriteHeader(f.tokenStatus)
			}
			body := f.tokenBody
			if body == "" {
				body = `{"access_token":"` + accessTok + `","expires_in":3600,"token_type":"Bearer"}`
			}
			w.Write([]byte(body))
		case r.URL.Path == "/revoke":
			r.ParseForm()
			f.lastForm = r.PostForm
			f.revokes.Add(1)
		case strings.HasPrefix(r.URL.Path, "/drive/") && r.Method == http.MethodGet:
			if r.Header.Get("Authorization") != "Bearer "+accessTok {
				http.Error(w, `{"error":{"message":"bad token"}}`, http.StatusUnauthorized)
				return
			}
			p := strings.TrimPrefix(r.URL.Path, "/drive")
			f.calls[p]++
			f.queries[p] = r.URL.RawQuery
			if p == "/about" {
				w.Write([]byte(`{"user":{"emailAddress":"rahmad@example.com"}}`))
				return
			}
			if f.drive != nil {
				f.drive(w, r)
				return
			}
			http.NotFound(w, r)
		case slices.Contains([]string{"drive", "upload", "docs", "sheets", "slides", "calendar"}, strings.Split(r.URL.Path, "/")[1]):
			if r.Header.Get("Authorization") != "Bearer "+accessTok {
				http.Error(w, `{"error":{"message":"bad token"}}`, http.StatusUnauthorized)
				return
			}
			body, _ := io.ReadAll(r.Body)
			f.calls[r.URL.Path]++
			f.queries[r.URL.Path] = r.URL.RawQuery
			f.bodies[r.URL.Path] = r.Method + " " + r.Header.Get("Content-Type") + "\n" + string(body)
			if f.write != nil {
				f.write(w, r)
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Close)
	g := New("cid", "csecret", "https://valet.example.com")
	g.APIBase, g.AuthURL, g.TokenURL, g.RevokeURL = f.URL+"/drive", f.URL+"/auth", f.URL+"/token", f.URL+"/revoke"
	g.UploadBase, g.DocsBase, g.SheetsBase, g.SlidesBase = f.URL+"/upload", f.URL+"/docs", f.URL+"/sheets", f.URL+"/slides"
	g.CalendarBase = f.URL + "/calendar"
	return f, g
}

var creds = tools.Creds{"refresh_token": refreshTok}

func TestSignInURL(t *testing.T) {
	_, g := newFake(t)
	u, err := url.Parse(g.SignInURL("st", "verifier"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for k, want := range map[string]string{
		"scope": "https://www.googleapis.com/auth/drive https://www.googleapis.com/auth/calendar.events https://www.googleapis.com/auth/calendar.calendarlist.readonly https://www.googleapis.com/auth/calendar.freebusy", "access_type": "offline", "prompt": "consent",
		"code_challenge_method": "S256", "redirect_uri": "https://valet.example.com/connect/google/callback",
		"state": "st", "client_id": "cid", "response_type": "code",
	} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge") == "verifier" {
		t.Errorf("code_challenge = %q", q.Get("code_challenge"))
	}
}

func TestExchange(t *testing.T) {
	f, g := newFake(t)
	c, err := g.Exchange(context.Background(), "the-code", "the-verifier")
	if err != nil {
		t.Fatal(err)
	}
	if c["refresh_token"] != refreshTok || c["email"] != "rahmad@example.com" || len(c) != 2 {
		t.Errorf("creds keys: %d, email %q", len(c), c["email"])
	}
	if f.lastForm.Get("code") != "the-code" || f.lastForm.Get("code_verifier") != "the-verifier" {
		t.Errorf("exchange form: %v", f.lastForm)
	}
	if f.refreshes.Load() != 0 {
		t.Error("the access token from the exchange was not reused for the first call")
	}
	f.codeAnswer = `{"access_token":"` + accessTok + `","expires_in":3600,"token_type":"Bearer"}`
	if _, err := g.Exchange(context.Background(), "c", "v"); !errors.Is(err, ErrNoRefreshToken) {
		t.Errorf("no refresh token: %v", err)
	}
}

func TestAccessTokenIsCached(t *testing.T) {
	f, g := newFake(t)
	now := time.Now()
	g.now = func() time.Time { return now }
	ctx := context.Background()
	for range 2 {
		if err := g.Validate(ctx, creds); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.refreshes.Load(); n != 1 {
		t.Errorf("refreshes after two calls: %d", n)
	}
	now = now.Add(time.Hour)
	if err := g.Validate(ctx, creds); err != nil {
		t.Fatal(err)
	}
	if n := f.refreshes.Load(); n != 2 {
		t.Errorf("refreshes after the token expired: %d", n)
	}
	if !strings.Contains(f.queries["/about"], "supportsAllDrives=true") {
		t.Errorf("query: %s", f.queries["/about"])
	}
}

func TestRefreshFailures(t *testing.T) {
	f, g := newFake(t)
	f.tokenStatus, f.tokenBody = 400, `{"error":"invalid_grant","error_description":"Token `+refreshTok+` has been expired or revoked."}`
	err := g.Validate(context.Background(), creds)
	if !errors.Is(err, upstream.ErrUnauthorized) {
		t.Errorf("invalid_grant: %v", err)
	}
	noToken(t, err)
	f.tokenStatus, f.tokenBody = 500, `oops `+refreshTok
	err = g.Validate(context.Background(), creds)
	if err == nil || errors.Is(err, upstream.ErrUnauthorized) {
		t.Errorf("token endpoint 500: %v", err)
	}
	noToken(t, err)
}

func TestDriveErrors(t *testing.T) {
	f, g := newFake(t)
	status := 0
	f.drive = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "nope " + r.Header.Get("Authorization")}})
	}
	for code, want := range map[int]error{404: errNotFound, 403: errForbidden} {
		status = code
		err := g.get(context.Background(), creds, "/files/x", nil, nil)
		if !errors.Is(err, want) {
			t.Errorf("%d: %v", code, err)
		}
		noToken(t, err)
	}
	status = 500
	err := g.get(context.Background(), creds, "/files/x", nil, nil)
	if err == nil {
		t.Error("500 was accepted")
	}
	noToken(t, err)
}

// A 401 from Drive means the cached access token died early: one fresh token, one retry.
func TestDrive401RefreshesOnce(t *testing.T) {
	f, g := newFake(t)
	n := 0
	f.drive = func(w http.ResponseWriter, r *http.Request) {
		if n++; n == 1 {
			http.Error(w, `{}`, http.StatusUnauthorized)
			return
		}
		w.Write([]byte(`{"id":"x"}`))
	}
	var out struct{ ID string }
	if err := g.get(context.Background(), creds, "/files/x", nil, &out); err != nil || out.ID != "x" {
		t.Fatalf("after one 401: %v", err)
	}
	if f.refreshes.Load() != 2 {
		t.Errorf("refreshes: %d", f.refreshes.Load())
	}
	f.drive = func(w http.ResponseWriter, r *http.Request) { http.Error(w, `{}`, http.StatusUnauthorized) }
	if err := g.get(context.Background(), creds, "/files/x", nil, nil); !errors.Is(err, upstream.ErrUnauthorized) {
		t.Errorf("401 twice: %v", err)
	}
}

func TestRotatedRefreshTokenIsSaved(t *testing.T) {
	f, g := newFake(t)
	f.tokenBody = `{"access_token":"` + accessTok + `","refresh_token":"new-refresh","expires_in":3600}`
	var saved tools.Creds
	var savedFor string
	g.Save = func(_ context.Context, userID string, c tools.Creds) error { savedFor, saved = userID, c; return nil }
	c := tools.Creds{"refresh_token": refreshTok, "email": "rahmad@example.com"}
	if err := g.Validate(tools.WithUser(context.Background(), "u1"), c); err != nil {
		t.Fatal(err)
	}
	if savedFor != "u1" || saved["refresh_token"] != "new-refresh" || saved["email"] != "rahmad@example.com" {
		t.Errorf("saved for %q: email %q", savedFor, saved["email"])
	}
}

func TestRevoke(t *testing.T) {
	f, g := newFake(t)
	if err := g.Revoke(context.Background(), creds); err != nil {
		t.Fatal(err)
	}
	if f.revokes.Load() != 1 || f.lastForm.Get("token") != refreshTok {
		t.Errorf("revoke form: %d calls", f.revokes.Load())
	}
}

func TestIntegrationShape(t *testing.T) {
	_, g := newFake(t)
	if g.System() != "google" || g.Title() != "Google Drive and Calendar" || len(g.Fields()) == 0 {
		t.Errorf("%s %s %v", g.System(), g.Title(), g.Fields())
	}
	if got := g.ConnectURL("https://v.example"); got != "https://v.example/connect/google" {
		t.Errorf("ConnectURL = %s", got)
	}
}

func noToken(t *testing.T, err error) {
	t.Helper()
	if err != nil && (strings.Contains(err.Error(), refreshTok) || strings.Contains(err.Error(), accessTok)) {
		t.Errorf("error text carries a token: %v", err)
	}
}

func urlUnescape(s string) (string, error) { return url.QueryUnescape(s) }
