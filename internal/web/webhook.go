package web

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/rahmadafandi/valetkey/internal/netguard"
	"github.com/rahmadafandi/valetkey/internal/store"
)

// webhookURL reads the token form's webhook URL. problem is set when it is
// not empty and cannot be used.
func (h *Web) webhookURL(f url.Values) (to, problem string) {
	to = strings.TrimSpace(f.Get("webhook_url"))
	if to == "" {
		return "", ""
	}
	if _, err := h.Hooks.Guard.CheckURL(to); err != nil {
		return to, "The webhook URL cannot be used: " + err.Error() + "."
	}
	return to, ""
}

func tokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// testWebhook sends one event for the token now and shows how the receiver answered.
func (h *Web) testWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != h.PublicURL {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	u, t, ok := h.ownToken(w, r)
	if !ok {
		return
	}
	code, err := h.Hooks.Test(r.Context(), u.ID, t.Hash)
	// The notifier's errors never hold the URL, so this line cannot leak it.
	h.Log.Info("webhook tested", "user", u.Email, "id", t.ID, "name", t.Name, "status", code, "err", err)
	form := tokenForm(t)
	form["Outcome"] = outcome(code, err)
	h.renderEdit(w, r, u, t, form, http.StatusOK)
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
