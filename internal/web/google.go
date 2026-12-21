package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net/http"
	"time"

	"golang.org/x/oauth2"

	"github.com/rahmadafandi/valetkey/internal/integrations/google"
	"github.com/rahmadafandi/valetkey/internal/store"
	"github.com/rahmadafandi/valetkey/internal/tools"
)

// GoogleConnector is the part of the Google integration its connect page needs.
type GoogleConnector interface {
	SignInURL(state, verifier string) string
	Exchange(ctx context.Context, code, verifier string) (tools.Creds, error)
	Revoke(ctx context.Context, c tools.Creds) error
}

const (
	// pendingGoogle holds the PKCE verifier of a sign-in that has not come
	// back yet. It is its own system name, so it never counts as connected.
	pendingGoogle     = "google-pending"
	googleNonceCookie = "vk_google_nonce"
	googleStateTTL    = 10 * time.Minute
	googleAccess      = "https://myaccount.google.com/connections"
)

// googleState is the signed state of one sign-in: who started it, and the
// nonce that ties it to the browser that did.
type googleState struct {
	UserID string `json:"u"`
	Nonce  string `json:"n"`
}

func (h *Web) googleUser(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	u, ok := h.Auth.WebUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return u, false
	}
	if h.Google == nil {
		http.NotFound(w, r)
		return u, false
	}
	return u, true
}

func (h *Web) googlePage(w http.ResponseWriter, r *http.Request) {
	if u, ok := h.googleUser(w, r); ok {
		h.renderGoogle(w, r, u, "", "", http.StatusOK)
	}
}

func (h *Web) renderGoogle(w http.ResponseWriter, r *http.Request, u store.User, errMsg, notice string, status int) {
	data := map[string]any{"Email": u.Email, "Error": errMsg, "Notice": notice}
	if c, err := h.Creds.Load(r.Context(), u.ID, "google"); err == nil {
		data["Connected"], data["Account"] = true, c["email"]
	}
	render(w, status, "google", data)
}

func (h *Web) googleSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != h.PublicURL {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	u, ok := h.googleUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	switch r.PostForm.Get("action") {
	case "start":
		st := googleState{UserID: u.ID, Nonce: rand.Text()}
		state, err := h.Auth.Signer.Sign("google-oauth", st, googleStateTTL)
		if err != nil {
			h.fail(w, err)
			return
		}
		verifier := oauth2.GenerateVerifier()
		if err := h.Creds.Save(ctx, u.ID, pendingGoogle, tools.Creds{"verifier": verifier, "nonce": st.Nonce}); err != nil {
			h.fail(w, err)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: googleNonceCookie, Value: st.Nonce, Path: "/connect/google",
			MaxAge: int(googleStateTTL.Seconds()), HttpOnly: true, Secure: h.secure(), SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, h.Google.SignInURL(state, verifier), http.StatusFound)
	case "disconnect":
		c, err := h.Creds.Load(ctx, u.ID, "google")
		for _, s := range []string{"google", pendingGoogle} {
			if err := h.Creds.Delete(ctx, u.ID, s); err != nil {
				h.fail(w, err)
				return
			}
		}
		// Without the stored sign-in there was nothing to revoke with.
		notice := "Nothing is connected here now. If valetkey still shows at " + googleAccess + ", remove it there."
		if err == nil {
			notice = "Disconnected. Google no longer accepts the sign-in valetkey held."
			rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			if err := h.Google.Revoke(rctx, c); err != nil {
				h.Log.Warn("google: could not revoke", "user", u.Email, "err", err)
				notice = "Disconnected here, but valetkey could not end the access at Google. Remove valetkey at " + googleAccess + " so the sign-in stops working there too."
			}
		}
		h.Log.Info("credentials disconnected", "user", u.Email, "system", "google")
		h.renderGoogle(w, r, u, "", notice, http.StatusOK)
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
	}
}

// googleCallback is where Google sends the browser back. Nothing is stored
// unless the state was signed here for this very user, the browser carries the
// nonce it was given at the start, and that start is still pending.
func (h *Web) googleCallback(w http.ResponseWriter, r *http.Request) {
	u, ok := h.googleUser(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	reject := func(msg string) { h.renderGoogle(w, r, u, msg, "", http.StatusBadRequest) }
	q := r.URL.Query()
	var st googleState
	if err := h.Auth.Signer.Verify("google-oauth", q.Get("state"), &st); err != nil {
		reject("This sign-in expired or is not valid. Start it again below.")
		return
	}
	if subtle.ConstantTimeCompare([]byte(st.UserID), []byte(u.ID)) != 1 {
		reject("This sign-in was started by another valetkey account. Start it again below.")
		return
	}
	ck, err := r.Cookie(googleNonceCookie)
	if err != nil || subtle.ConstantTimeCompare([]byte(ck.Value), []byte(st.Nonce)) != 1 {
		reject("This sign-in was started in another browser. Start it again below.")
		return
	}
	pending, err := h.Creds.Load(ctx, u.ID, pendingGoogle)
	if err != nil || subtle.ConstantTimeCompare([]byte(pending["nonce"]), []byte(st.Nonce)) != 1 {
		reject("This sign-in was already used or replaced by a newer one. Start it again below.")
		return
	}
	// One use: whatever happens next, this sign-in cannot be finished twice.
	if err := h.Creds.Delete(ctx, u.ID, pendingGoogle); err != nil {
		h.fail(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: googleNonceCookie, Path: "/connect/google", MaxAge: -1})
	switch e := q.Get("error"); {
	case e == "access_denied":
		h.renderGoogle(w, r, u, "", "Sign-in was cancelled.", http.StatusOK)
		return
	case e != "":
		if len(e) > 60 {
			e = e[:60]
		}
		reject("Google refused the sign-in: " + e)
		return
	}
	ectx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, err := h.Google.Exchange(ectx, q.Get("code"), pending["verifier"])
	switch {
	case errors.Is(err, google.ErrNoRefreshToken):
		reject("Google sent no lasting sign-in, which happens when this Google account already gave valetkey access. Open " + googleAccess + ", remove valetkey there, then sign in again.")
		return
	case err != nil:
		reject("Could not complete the sign-in: " + err.Error())
		return
	}
	if err := h.Creds.Save(ctx, u.ID, "google", c); err != nil {
		h.fail(w, err)
		return
	}
	h.Log.Info("credentials connected", "user", u.Email, "system", "google")
	http.Redirect(w, r, "/connect/google", http.StatusSeeOther)
}
