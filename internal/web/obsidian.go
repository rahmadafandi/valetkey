package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/rahmadafandi/valetkey/internal/integrations/obsidian"
	"github.com/rahmadafandi/valetkey/internal/store"
	"github.com/rahmadafandi/valetkey/internal/tools"
)

// ObsidianConnector runs the two connect steps of the Obsidian integration.
type ObsidianConnector interface {
	Prepare(ctx context.Context, userID, email, addr string) (tools.Creds, error)
	Finish(ctx context.Context, pending tools.Creds) (tools.Creds, error)
	Forget(userID string) error
	Status(userID string) (lastSync time.Time, commit string, writable *bool)
}

// pendingObsidian holds a connection whose deploy key is not added yet. It is
// stored under its own system name, so it never counts as connected.
const pendingObsidian = "obsidian-pending"

func (h *Web) obsidianPage(w http.ResponseWriter, r *http.Request) {
	u, ok := h.Auth.WebUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if h.Obsidian == nil {
		http.NotFound(w, r)
		return
	}
	h.renderObsidian(w, r, u, "", "", http.StatusOK)
}

func (h *Web) renderObsidian(w http.ResponseWriter, r *http.Request, u store.User, errMsg, notice string, status int) {
	data := map[string]any{"Email": u.Email, "Error": errMsg, "Notice": notice}
	if c, err := h.Creds.Load(r.Context(), u.ID, "obsidian"); err == nil {
		last, commit, writable := h.Obsidian.Status(u.ID)
		access := "not known until the first write"
		if writable != nil {
			access = map[bool]string{true: "yes", false: "read-only"}[*writable]
		}
		data["Connected"], data["URL"], data["Branch"], data["Commit"], data["Access"] = true, c["url"], c["branch"], commit, access
		if !last.IsZero() {
			data["LastSync"] = last.UTC().Format("2006-01-02 15:04") + " UTC"
		}
	} else if c, err := h.Creds.Load(r.Context(), u.ID, pendingObsidian); err == nil {
		data["Pending"], data["URL"], data["PublicKey"], data["Host"] = true, c["url"], c["public_key"], c["host"]
		data["Fingerprint"], data["Pinned"] = obsidian.HostKeyFingerprint(c), c["pinned"] == "true"
	}
	render(w, status, "obsidian", data)
}

func (h *Web) obsidianSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != h.PublicURL {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	u, ok := h.Auth.WebUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if h.Obsidian == nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	here := func() { http.Redirect(w, r, "/connect/obsidian", http.StatusSeeOther) }
	switch r.PostForm.Get("action") {
	case "prepare":
		addr := strings.TrimSpace(r.PostForm.Get("url"))
		if addr == "" {
			h.renderObsidian(w, r, u, "Repository address is required.", "", http.StatusBadRequest)
			return
		}
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		pending, err := h.Obsidian.Prepare(pctx, u.ID, u.Email, addr)
		if err != nil {
			h.renderObsidian(w, r, u, "Could not use this repository: "+err.Error(), "", http.StatusBadRequest)
			return
		}
		if err := h.Creds.Save(ctx, u.ID, pendingObsidian, pending); err != nil {
			h.fail(w, err)
			return
		}
		here()
	case "finish":
		pending, err := h.Creds.Load(ctx, u.ID, pendingObsidian)
		if err != nil {
			here()
			return
		}
		fctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		c, err := h.Obsidian.Finish(fctx, pending)
		if err != nil {
			h.renderObsidian(w, r, u, "Could not connect yet: "+err.Error(), "", http.StatusBadRequest)
			return
		}
		if err := h.Creds.Save(ctx, u.ID, "obsidian", c); err != nil {
			h.fail(w, err)
			return
		}
		if err := h.Creds.Delete(ctx, u.ID, pendingObsidian); err != nil {
			h.fail(w, err)
			return
		}
		h.Log.Info("credentials connected", "user", u.Email, "system", "obsidian")
		http.Redirect(w, r, "/", http.StatusSeeOther)
	case "restart":
		if err := h.Creds.Delete(ctx, u.ID, pendingObsidian); err != nil {
			h.fail(w, err)
			return
		}
		here()
	case "disconnect":
		for _, s := range []string{"obsidian", pendingObsidian} {
			if err := h.Creds.Delete(ctx, u.ID, s); err != nil {
				h.fail(w, err)
				return
			}
		}
		if err := h.Obsidian.Forget(u.ID); err != nil {
			h.Log.Warn("obsidian: could not remove a clone", "user", u.Email, "err", err)
		}
		h.renderObsidian(w, r, u, "", "Disconnected. Remove valetkey's deploy key from the repository's settings too, so the key stops working there.", http.StatusOK)
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
	}
}
