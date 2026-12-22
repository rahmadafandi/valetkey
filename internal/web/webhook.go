package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/rahmadafandi/valetkey/internal/netguard"
	"github.com/rahmadafandi/valetkey/internal/store"
)

func (h *Web) webhookPage(w http.ResponseWriter, r *http.Request) {
	u, ok := h.Auth.WebUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	h.renderWebhook(w, r, u, nil, http.StatusOK)
}

func (h *Web) renderWebhook(w http.ResponseWriter, r *http.Request, u store.User, extra map[string]any, status int) {
	url, err := h.Hooks.URL(r.Context(), u.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	tokens, err := h.Auth.Store.ListPersonalTokens(r.Context(), u.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	data := map[string]any{"Email": u.Email, "URL": url, "Saved": url != "", "Tokens": tokens}
	for k, v := range extra {
		data[k] = v
	}
	render(w, status, "webhook", data)
}

func (h *Web) webhookSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != h.PublicURL {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	u, ok := h.Auth.WebUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}
	switch r.PostForm.Get("action") {
	case "save":
		url := strings.TrimSpace(r.PostForm.Get("url"))
		if _, err := h.Hooks.Guard.CheckURL(url); err != nil {
			h.renderWebhook(w, r, u, map[string]any{"URL": url, "Error": "That URL cannot be used: " + err.Error() + "."}, http.StatusBadRequest)
			return
		}
		secret, err := h.Hooks.Set(r.Context(), u.ID, url)
		if err != nil {
			h.fail(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		h.Log.Info("webhook saved", "user", u.Email)
		h.renderWebhook(w, r, u, map[string]any{"Secret": secret}, http.StatusOK)
	case "test":
		var hash []byte
		if id := r.PostForm.Get("token"); id != "" {
			if hash, ok = h.tokenHash(r.Context(), u.ID, id); !ok {
				http.NotFound(w, r)
				return
			}
		}
		code, err := h.Hooks.Test(r.Context(), u.ID, hash)
		h.renderWebhook(w, r, u, map[string]any{"Outcome": outcome(code, err)}, http.StatusOK)
	case "remove":
		if err := h.Hooks.Remove(r.Context(), u.ID); err != nil {
			h.fail(w, err)
			return
		}
		h.Log.Info("webhook removed", "user", u.Email)
		http.Redirect(w, r, "/webhook", http.StatusSeeOther)
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
	}
}

// tokenHash returns the stored hash of one of the user's own tokens.
func (h *Web) tokenHash(ctx context.Context, userID, id string) ([]byte, bool) {
	tokens, err := h.Auth.Store.ListPersonalTokens(ctx, userID)
	if err != nil {
		return nil, false
	}
	for _, t := range tokens {
		if t.ID == id {
			return t.Hash, true
		}
	}
	return nil, false
}

// outcome describes a test event without anything the receiver sent back, so
// the page cannot be used to read from a host valetkey can reach.
func outcome(code int, err error) string {
	switch {
	case err == nil:
		return fmt.Sprintf("The receiver answered %d.", code)
	case errors.Is(err, store.ErrNotFound):
		return "Save a URL first."
	case errors.Is(err, netguard.ErrNotPublic):
		return "That address is not on the public internet, so valetkey does not send to it."
	case errors.Is(err, context.DeadlineExceeded):
		return "The receiver did not answer in time."
	default:
		return "The receiver could not be reached."
	}
}
