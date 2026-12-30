// Package google reads and changes a person's Google Drive and Calendar on their behalf.
package google

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/rahmadafandi/valetkey/internal/tools"
	"github.com/rahmadafandi/valetkey/internal/upstream"
)

// driveScope is what valetkey asks Google for in Drive: read and change every file the
// account can open. Google has no scope that reads everything but writes only Docs.
const driveScope = "https://www.googleapis.com/auth/drive"

const (
	maxMeta       = 8 << 20          // the most a metadata answer may take
	refreshMargin = 30 * time.Second // refresh an access token this long before it ends
)

var (
	// ErrNoRefreshToken is a sign-in Google answered without a refresh token,
	// which it does when the account already granted this client access.
	ErrNoRefreshToken = errors.New("Google sent no refresh token")

	errNotFound  = errors.New("not found, or this Google account cannot open it")
	errForbidden = errors.New("Google refused")
	// errBusy is Drive's rate limit, which it answers with 403 or 429.
	errBusy = errors.New("Google is limiting requests; try again in a minute")
)

type Google struct {
	clientID, clientSecret, publicURL string

	APIBase, UploadBase, DocsBase, SheetsBase, SlidesBase, CalendarBase string
	AuthURL, TokenURL, RevokeURL                                        string
	HTTP                                                                *http.Client
	// Save stores a user's credentials again, for the day Google answers a
	// refresh with a new refresh token. May be nil.
	Save func(ctx context.Context, userID string, c tools.Creds) error

	now          func() time.Time
	searchBudget int      // lookups one search may spend checking results against a scope
	tokens       sync.Map // refresh token → accessToken; only ever in memory
}

type accessToken struct {
	value string
	until time.Time
}

func New(clientID, clientSecret, publicURL string) *Google {
	return &Google{
		clientID: clientID, clientSecret: clientSecret, publicURL: publicURL,
		APIBase:      "https://www.googleapis.com/drive/v3",
		UploadBase:   "https://www.googleapis.com/upload/drive/v3",
		DocsBase:     "https://docs.googleapis.com/v1",
		SheetsBase:   "https://sheets.googleapis.com/v4",
		SlidesBase:   "https://slides.googleapis.com/v1",
		CalendarBase: "https://www.googleapis.com/calendar/v3",
		AuthURL:      "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL:     "https://oauth2.googleapis.com/token",
		RevokeURL:    "https://oauth2.googleapis.com/revoke",
		HTTP:         upstream.Client(false),
		now:          time.Now,

		searchBudget: 200,
	}
}

func (g *Google) System() string { return "google" }
func (g *Google) Title() string  { return "Google Drive and Calendar" }

// Fields names what is stored. Nobody types it: it comes from the sign-in on
// the integration's own connect page.
func (g *Google) Fields() []tools.Field {
	return []tools.Field{{Name: "refresh_token", Label: "Google sign-in", Secret: true}}
}

func (g *Google) ConnectURL(publicURL string) string { return publicURL + "/connect/google" }

func (g *Google) oauth() *oauth2.Config {
	return &oauth2.Config{
		ClientID: g.clientID, ClientSecret: g.clientSecret, Scopes: append([]string{driveScope}, calendarScopes...),
		RedirectURL: g.publicURL + "/connect/google/callback",
		Endpoint:    oauth2.Endpoint{AuthURL: g.AuthURL, TokenURL: g.TokenURL, AuthStyle: oauth2.AuthStyleInParams},
	}
}

// SignInURL is where the user's browser goes to sign in. prompt=consent makes
// Google send a refresh token even when the account granted access before.
func (g *Google) SignInURL(state, verifier string) string {
	return g.oauth().AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("prompt", "consent"))
}

// Exchange trades the code from the callback for the credentials to store: the
// refresh token and the account's email address.
func (g *Google) Exchange(ctx context.Context, code, verifier string) (tools.Creds, error) {
	tok, err := g.oauth().Exchange(context.WithValue(ctx, oauth2.HTTPClient, g.HTTP), code, oauth2.VerifierOption(verifier))
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) {
			// The body may hold tokens; the error code says enough.
			return nil, fmt.Errorf("google: the sign-in could not be completed (%s)", orStatus(re.ErrorCode, re.Response))
		}
		return nil, errors.New("google: the sign-in could not be completed")
	}
	if tok.RefreshToken == "" {
		return nil, ErrNoRefreshToken
	}
	c := tools.Creds{"refresh_token": tok.RefreshToken}
	if !tok.Expiry.IsZero() {
		g.tokens.Store(tok.RefreshToken, accessToken{tok.AccessToken, tok.Expiry})
	}
	if c["email"], err = g.email(ctx, c); err != nil {
		return nil, err
	}
	return c, nil
}

func orStatus(code string, resp *http.Response) string {
	if code != "" || resp == nil {
		return code
	}
	return resp.Status
}

func (g *Google) email(ctx context.Context, c tools.Creds) (string, error) {
	var a struct {
		User struct {
			EmailAddress string `json:"emailAddress"`
		} `json:"user"`
	}
	if err := g.get(ctx, c, "/about", url.Values{"fields": {"user(emailAddress)"}}, &a); err != nil {
		return "", err
	}
	return a.User.EmailAddress, nil
}

func (g *Google) Validate(ctx context.Context, c tools.Creds) error {
	_, err := g.email(ctx, c)
	return err
}

// Revoke ends the grant at Google, so the stored refresh token stops working.
func (g *Google) Revoke(ctx context.Context, c tools.Creds) error {
	g.tokens.Delete(c["refresh_token"])
	resp, err := g.postForm(ctx, g.RevokeURL, url.Values{"token": {c["refresh_token"]}})
	if err != nil {
		return errors.New("google: could not reach the revoke endpoint")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("google: revoke answered %d", resp.StatusCode)
	}
	return nil
}

func (g *Google) postForm(ctx context.Context, to string, form url.Values) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return g.HTTP.Do(req)
}

// access returns an access token for the stored refresh token, from memory
// while it lasts. Two calls refreshing at once each get a good token: Google
// does not spend a refresh token on use.
func (g *Google) access(ctx context.Context, c tools.Creds) (string, error) {
	refresh := c["refresh_token"]
	if refresh == "" {
		return "", tools.ErrNotConnected
	}
	if v, ok := g.tokens.Load(refresh); ok {
		if t := v.(accessToken); g.now().Add(refreshMargin).Before(t.until) {
			return t.value, nil
		}
	}
	resp, err := g.postForm(ctx, g.TokenURL, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {g.clientID}, "client_secret": {g.clientSecret},
	})
	if err != nil {
		// A transport error can quote the request; say only what failed.
		return "", errors.New("google: could not reach the token endpoint")
	}
	defer resp.Body.Close()
	var t struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		Error        string `json:"error"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	json.Unmarshal(raw, &t)
	switch {
	case t.Error == "invalid_grant":
		return "", fmt.Errorf("google: the sign-in is no longer valid: %w", upstream.ErrUnauthorized)
	case resp.StatusCode != http.StatusOK || t.AccessToken == "":
		// Never the body: it can echo the refresh token.
		return "", fmt.Errorf("google: the token endpoint answered %d %s", resp.StatusCode, safeCode(t.Error))
	}
	g.tokens.Store(refresh, accessToken{t.AccessToken, g.now().Add(time.Duration(t.ExpiresIn) * time.Second)})
	if t.RefreshToken != "" && t.RefreshToken != refresh {
		g.rotated(ctx, c, t.RefreshToken)
	}
	return t.AccessToken, nil
}

// rotated keeps a refresh token Google handed out in place of the stored one.
func (g *Google) rotated(ctx context.Context, c tools.Creds, refresh string) {
	userID := tools.UserOf(ctx)
	if g.Save == nil || userID == "" {
		return
	}
	next := tools.Creds{}
	for k, v := range c {
		next[k] = v
	}
	next["refresh_token"] = refresh
	// The old one may be spent already, so a caller giving up must not stop the save.
	if g.Save(context.WithoutCancel(ctx), userID, next) == nil {
		if v, ok := g.tokens.Load(c["refresh_token"]); ok {
			g.tokens.Store(refresh, v)
		}
	}
}

// safeCode keeps an OAuth error code only when it looks like one.
func safeCode(s string) string {
	if len(s) > 40 || strings.ContainsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && r != '_' }) {
		return ""
	}
	return s
}

// get calls Drive and decodes the JSON answer into out, which may be nil.
func (g *Google) get(ctx context.Context, c tools.Creds, path string, q url.Values, out any) error {
	raw, err := g.getRaw(ctx, c, path, q, maxMeta)
	if err != nil || out == nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("google: unreadable answer to %s", path)
	}
	return nil
}

// getRaw calls Drive and returns at most max bytes of the answer; a larger one
// is an error.
func (g *Google) getRaw(ctx context.Context, c tools.Creds, path string, q url.Values, max int64) ([]byte, error) {
	query := url.Values{"supportsAllDrives": {"true"}}
	for k, v := range q {
		query[k] = v
	}
	return g.call(ctx, c, http.MethodGet, g.APIBase+path+"?"+query.Encode(), path, "", nil, max)
}

// call sends one request to Google and returns at most max bytes of the
// answer. path names the request in errors. A 401 means the access token died
// early, so it is replaced once.
func (g *Google) call(ctx context.Context, c tools.Creds, method, to, path, contentType string, body []byte, max int64) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		tok, err := g.access(ctx, c)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, to, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := g.HTTP.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("google: could not reach Google for %s", path)
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, max+1))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusUnauthorized && attempt == 0:
			g.tokens.Delete(c["refresh_token"])
			continue
		case resp.StatusCode == http.StatusUnauthorized:
			return nil, fmt.Errorf("google 401 on %s: %w", path, upstream.ErrUnauthorized)
		case resp.StatusCode == http.StatusNotFound:
			return nil, fmt.Errorf("google 404 on %s: %w", path, errNotFound)
		case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode == http.StatusForbidden && rateLimited(raw):
			return nil, fmt.Errorf("google %d on %s: %w", resp.StatusCode, path, errBusy)
		case resp.StatusCode == http.StatusForbidden && strings.Contains(apiMessage(raw, tok), "insufficient authentication scopes"):
			// A sign-in from before valetkey asked Google for this.
			return nil, fmt.Errorf("google: this Google sign-in does not allow that; sign in again at %s", g.ConnectURL(g.publicURL))
		case resp.StatusCode == http.StatusForbidden:
			return nil, fmt.Errorf("google 403 on %s: %w: %s", path, errForbidden, apiMessage(raw, tok))
		case resp.StatusCode >= 400:
			return nil, fmt.Errorf("google %d on %s: %s", resp.StatusCode, path, apiMessage(raw, tok))
		case rerr != nil:
			return nil, fmt.Errorf("google: reading the answer to %s failed", path)
		case int64(len(raw)) > max:
			return nil, fmt.Errorf("google: the answer to %s is larger than %d MiB", path, max>>20)
		}
		return raw, nil
	}
}

// rateLimited reports whether a 403 from Drive is a quota answer rather than a
// refusal of this file.
func rateLimited(raw []byte) bool {
	var e struct {
		Error struct {
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		} `json:"error"`
	}
	json.Unmarshal(raw, &e)
	for _, x := range e.Error.Errors {
		if strings.Contains(x.Reason, "ateLimitExceeded") || x.Reason == "quotaExceeded" {
			return true
		}
	}
	return false
}

// apiMessage is Drive's own error sentence, without the token should Drive echo it.
func apiMessage(raw []byte, tok string) string {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	json.Unmarshal(raw, &e)
	msg := strings.ReplaceAll(e.Error.Message, tok, "[token]")
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return msg
}
