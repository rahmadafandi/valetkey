package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rahmadafandi/valetkey/internal/integrations/google"
	"github.com/rahmadafandi/valetkey/internal/tools"
)

const googleRefresh = "1//refresh-SECRET"

type fakeGoogle struct {
	exchangeErr, revokeErr error
	code, verifier         string // what Exchange was given
	sentVerifier           string // what SignInURL was given
	revoked                []string
}

func (f *fakeGoogle) SignInURL(state, verifier string) string {
	f.sentVerifier = verifier
	return "https://accounts.google.example/auth?state=" + url.QueryEscape(state)
}

func (f *fakeGoogle) Exchange(_ context.Context, code, verifier string) (tools.Creds, error) {
	f.code, f.verifier = code, verifier
	if f.exchangeErr != nil {
		return nil, f.exchangeErr
	}
	return tools.Creds{"refresh_token": googleRefresh, "email": "rahmad@gmail.example"}, nil
}

func (f *fakeGoogle) Revoke(_ context.Context, c tools.Creds) error {
	f.revoked = append(f.revoked, c["refresh_token"])
	return f.revokeErr
}

func googleConnected(e *env) bool {
	_, err := e.creds.Load(context.Background(), e.user.ID, "google")
	return err == nil
}

// googleStart presses Sign in with Google and returns the state and the nonce cookie.
func googleStart(t *testing.T, e *env) (state string, nonce *http.Cookie) {
	t.Helper()
	req, _ := http.NewRequest("POST", e.url+"/connect/google", strings.NewReader("action=start"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.url)
	req.AddCookie(e.cookie)
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	to, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || to.Host != "accounts.google.example" {
		t.Fatalf("start: %d → %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	for _, c := range resp.Cookies() {
		if c.Name == googleNonceCookie {
			if !c.HttpOnly || c.Path != "/connect/google" {
				t.Errorf("nonce cookie: %+v", c)
			}
			nonce = c
		}
	}
	if nonce == nil {
		t.Fatal("start set no nonce cookie")
	}
	return to.Query().Get("state"), nonce
}

// googleCallback opens the callback as Google's redirect would.
func googleCallback(t *testing.T, e *env, query string, cookies ...*http.Cookie) (int, string, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", e.url+"/connect/google/callback?"+query, nil)
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header.Get("Location")
}

func TestGooglePage(t *testing.T) {
	e := newEnv(t)
	if code, _ := e.get(t, "/connect/google", true); code != 404 {
		t.Errorf("Google off: %d", code)
	}
	e.web.Google = &fakeGoogle{}
	if code, _ := e.get(t, "/connect/google", false); code != 302 {
		t.Errorf("signed out: %d", code)
	}
	code, body := e.get(t, "/connect/google", true)
	if code != 200 || !strings.Contains(body, "Sign in with Google") || !strings.Contains(body, "every file") || strings.Contains(body, "Disconnect") {
		t.Errorf("not connected: %d\n%s", code, body)
	}
}

func TestGoogleSignIn(t *testing.T) {
	e := newEnv(t)
	fg := &fakeGoogle{}
	e.web.Google = fg
	ctx := context.Background()

	if code, _ := e.post(t, "/connect/google", url.Values{"action": {"start"}}, "https://evil.example"); code != 403 {
		t.Fatalf("foreign Origin: %d", code)
	}
	if code, _ := e.post(t, "/connect/google", url.Values{"action": {"start"}}, ""); code != 403 {
		t.Fatalf("no Origin: %d", code)
	}
	state, nonce := googleStart(t, e)
	if fg.sentVerifier == "" {
		t.Fatal("no PKCE verifier went into the sign-in link")
	}
	if googleConnected(e) {
		t.Fatal("connected before the callback")
	}
	code, _, loc := googleCallback(t, e, "code=the-code&state="+url.QueryEscape(state), e.cookie, nonce)
	if code != 303 || loc != "/connect/google" {
		t.Fatalf("callback: %d → %q", code, loc)
	}
	if fg.code != "the-code" || fg.verifier != fg.sentVerifier {
		t.Errorf("exchange got code %q, verifier matches: %v", fg.code, fg.verifier == fg.sentVerifier)
	}
	c, err := e.creds.Load(ctx, e.user.ID, "google")
	if err != nil || c["refresh_token"] != googleRefresh || c["email"] != "rahmad@gmail.example" {
		t.Fatalf("stored: %v", err)
	}
	if _, err := e.creds.Load(ctx, e.user.ID, pendingGoogle); err == nil {
		t.Error("the pending sign-in was kept")
	}
	_, body := e.get(t, "/connect/google", true)
	for _, want := range []string{"rahmad@gmail.example", "Sign in again", "Disconnect"} {
		if !strings.Contains(body, want) {
			t.Errorf("connected page misses %q", want)
		}
	}
	if strings.Contains(body, googleRefresh) || strings.Contains(body, "refresh-SECRET") {
		t.Error("the connected page shows the refresh token")
	}
	// A callback cannot be replayed: its pending entry is gone.
	if code, _, _ := googleCallback(t, e, "code=again&state="+url.QueryEscape(state), e.cookie, nonce); code != 400 || fg.code != "the-code" {
		t.Errorf("replayed callback: %d, exchange code %q", code, fg.code)
	}
}

// "callback wrong user": nothing is stored, and Google is never asked.
func TestGoogleCallbackRefusals(t *testing.T) {
	sign := func(e *env, st googleState) string {
		s, err := e.as.Signer.Sign("google-oauth", st, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for name, tc := range map[string]func(e *env, state string, nonce *http.Cookie) (string, []*http.Cookie){
		"state signed for another user": func(e *env, _ string, nonce *http.Cookie) (string, []*http.Cookie) {
			return sign(e, googleState{UserID: "someone-else", Nonce: nonce.Value}), []*http.Cookie{e.cookie, nonce}
		},
		"no nonce cookie": func(e *env, state string, _ *http.Cookie) (string, []*http.Cookie) {
			return state, []*http.Cookie{e.cookie}
		},
		"another browser's nonce": func(e *env, state string, nonce *http.Cookie) (string, []*http.Cookie) {
			return state, []*http.Cookie{e.cookie, {Name: nonce.Name, Value: "other"}}
		},
		"state not signed by valetkey": func(e *env, _ string, nonce *http.Cookie) (string, []*http.Cookie) {
			return "forged", []*http.Cookie{e.cookie, nonce}
		},
		"state signed for another purpose": func(e *env, _ string, nonce *http.Cookie) (string, []*http.Cookie) {
			s, _ := e.as.Signer.Sign("upstream-oauth", googleState{UserID: e.user.ID, Nonce: nonce.Value}, time.Minute)
			return s, []*http.Cookie{e.cookie, nonce}
		},
		"no pending sign-in": func(e *env, state string, nonce *http.Cookie) (string, []*http.Cookie) {
			e.creds.Delete(context.Background(), e.user.ID, pendingGoogle)
			return state, []*http.Cookie{e.cookie, nonce}
		},
	} {
		e := newEnv(t)
		fg := &fakeGoogle{}
		e.web.Google = fg
		state, nonce := googleStart(t, e)
		st, cookies := tc(e, state, nonce)
		code, body, _ := googleCallback(t, e, "code=c&state="+url.QueryEscape(st), cookies...)
		if code != 400 || !strings.Contains(body, `role="alert"`) {
			t.Errorf("%s: %d", name, code)
		}
		if fg.code != "" || googleConnected(e) {
			t.Errorf("%s: Google was asked (%q) or credentials were stored", name, fg.code)
		}
	}

	e := newEnv(t)
	e.web.Google = &fakeGoogle{}
	state, nonce := googleStart(t, e)
	if code, _, loc := googleCallback(t, e, "code=c&state="+url.QueryEscape(state), nonce); code != 302 || loc != "/login" {
		t.Errorf("signed out: %d → %q", code, loc)
	}
}

func TestGoogleCallbackErrors(t *testing.T) {
	e := newEnv(t)
	fg := &fakeGoogle{}
	e.web.Google = fg
	ctx := context.Background()

	state, nonce := googleStart(t, e)
	code, body, _ := googleCallback(t, e, "error=access_denied&state="+url.QueryEscape(state), e.cookie, nonce)
	if code != 200 || !strings.Contains(body, "Sign-in was cancelled.") || fg.code != "" {
		t.Errorf("cancelled: %d", code)
	}
	if _, err := e.creds.Load(ctx, e.user.ID, pendingGoogle); err == nil {
		t.Error("a cancelled sign-in left its pending entry")
	}

	state, nonce = googleStart(t, e)
	fg.exchangeErr = google.ErrNoRefreshToken
	code, body, _ = googleCallback(t, e, "code=c&state="+url.QueryEscape(state), e.cookie, nonce)
	if code != 400 || !strings.Contains(body, "myaccount.google.com/connections") || !strings.Contains(body, "sign in again") {
		t.Errorf("no refresh token: %d\n%s", code, body)
	}

	state, nonce = googleStart(t, e)
	fg.exchangeErr = errors.New("google: the sign-in could not be completed (invalid_client)")
	code, body, _ = googleCallback(t, e, "code=c&state="+url.QueryEscape(state), e.cookie, nonce)
	if code != 400 || !strings.Contains(body, "invalid_client") || googleConnected(e) {
		t.Errorf("exchange failed: %d", code)
	}
}

// Signing in again keeps the working connection until the new one is complete.
func TestGoogleSignInAgainKeepsTheOldOneUntilDone(t *testing.T) {
	e := newEnv(t)
	e.web.Google = &fakeGoogle{}
	ctx := context.Background()
	e.creds.Save(ctx, e.user.ID, "google", tools.Creds{"refresh_token": "old", "email": "old@gmail.example"})
	googleStart(t, e)
	if c, err := e.creds.Load(ctx, e.user.ID, "google"); err != nil || c["refresh_token"] != "old" {
		t.Errorf("after start: %v", err)
	}
}

func TestGoogleDisconnect(t *testing.T) {
	e := newEnv(t)
	fg := &fakeGoogle{}
	e.web.Google = fg
	ctx := context.Background()
	save := func() {
		if err := e.creds.Save(ctx, e.user.ID, "google", tools.Creds{"refresh_token": googleRefresh, "email": "rahmad@gmail.example"}); err != nil {
			t.Fatal(err)
		}
	}
	save()
	if code, _ := e.post(t, "/connect/google", url.Values{"action": {"disconnect"}}, ""); code != 403 || !googleConnected(e) {
		t.Fatalf("disconnect without Origin: %d", code)
	}
	code, body := e.post(t, "/connect/google", url.Values{"action": {"disconnect"}}, e.url)
	if code != 200 || !strings.Contains(body, "Disconnected.") || !strings.Contains(body, "Sign in with Google") {
		t.Errorf("disconnect: %d\n%s", code, body)
	}
	if googleConnected(e) || len(fg.revoked) != 1 || fg.revoked[0] != googleRefresh {
		t.Errorf("after disconnect: revoked %d", len(fg.revoked))
	}

	save()
	fg.revokeErr = errors.New("google: revoke answered 400")
	code, body = e.post(t, "/connect/google", url.Values{"action": {"disconnect"}}, e.url)
	if code != 200 || !strings.Contains(body, "could not end the access at Google") || !strings.Contains(body, "myaccount.google.com/connections") {
		t.Errorf("revoke failed: %d\n%s", code, body)
	}
	if googleConnected(e) {
		t.Error("a failed revoke kept the credentials")
	}
	// Nothing stored: nothing was revoked, and the page must not say it was.
	fg.revoked = nil
	code, body = e.post(t, "/connect/google", url.Values{"action": {"disconnect"}}, e.url)
	if code != 200 || len(fg.revoked) != 0 || strings.Contains(body, "no longer accepts") || !strings.Contains(body, "myaccount.google.com/connections") {
		t.Errorf("disconnect with nothing stored: %d, revoked %d\n%s", code, len(fg.revoked), body)
	}
	if code, _ := e.post(t, "/connect/google", url.Values{"action": {"nope"}}, e.url); code != 400 {
		t.Errorf("unknown action: %d", code)
	}
}
