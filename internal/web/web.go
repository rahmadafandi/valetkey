// Package web serves valetkey's small UI: sign-in, connections, catalog.
package web

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rahmadafandi/valetkey/internal/auth"
	"github.com/rahmadafandi/valetkey/internal/creds"
	"github.com/rahmadafandi/valetkey/internal/netguard"
	"github.com/rahmadafandi/valetkey/internal/proxy"
	"github.com/rahmadafandi/valetkey/internal/store"
	"github.com/rahmadafandi/valetkey/internal/tools"
	"github.com/rahmadafandi/valetkey/internal/ui"
	"github.com/rahmadafandi/valetkey/internal/webhook"
)

//go:embed templates.html
var templatesHTML string

var tmpl = template.Must(template.New("").Funcs(template.FuncMap{
	"list": func(v ...string) []string { return v },
	"join": strings.Join,
	"head": func() template.HTML { return ui.Head },
	// outcomeLabel turns a stored outcome into the words a page shows.
	"outcomeLabel": func(o string) string { return strings.ReplaceAll(o, "_", " ") },
	"expired":      func(t *time.Time) bool { return t != nil && !t.After(time.Now()) },
	// daysLeft is the whole days until a token expires when that is under a
	// week, so the list can warn its owner; -1 otherwise.
	"daysLeft": func(t *time.Time) int {
		if t == nil {
			return -1
		}
		left := time.Until(*t)
		if left <= 0 || left >= 7*24*time.Hour {
			return -1
		}
		return int(left / (24 * time.Hour))
	},
	// page carries what the shared header needs; here marks the current nav item.
	"page": func(title, email, here string) map[string]string {
		return map[string]string{"Title": title, "Email": email, "Here": here}
	},
}).Parse(templatesHTML))

type CatalogEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Setup       string `json:"setup"`
}

func LoadCatalog(path string) ([]CatalogEntry, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c []CatalogEntry
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

type Web struct {
	Auth         *auth.Server
	Creds        creds.Store
	Integrations []tools.Integration
	UserTools    tools.UserIntegrations // the user's own MCP servers' approved tools; may be nil
	Catalog      []CatalogEntry
	AdminEmails  []string
	PublicURL    string
	Log          *slog.Logger
	Proxy        *proxy.Proxy      // the user's own MCP servers
	Guard        *netguard.Guard   // checks a server's URL before anything is stored
	Obsidian     ObsidianConnector // nil when OBSIDIAN_DIR is not set
	Google       GoogleConnector   // nil when no Google OAuth client is set
	Hooks        *webhook.Notifier // tells a user's service that a token's tools may have changed
}

func (h *Web) Routes(mux *http.ServeMux) {
	mux.Handle("GET /fonts/", ui.Fonts())
	mux.HandleFunc("GET /{$}", h.home)
	// More specific than /connect/{system}: Obsidian connects in two steps.
	mux.HandleFunc("GET /connect/obsidian", h.obsidianPage)
	mux.HandleFunc("POST /connect/obsidian", h.obsidianSubmit)
	// Google connects by signing in, not by a pasted secret.
	mux.HandleFunc("GET /connect/google", h.googlePage)
	mux.HandleFunc("POST /connect/google", h.googleSubmit)
	mux.HandleFunc("GET /connect/google/callback", h.googleCallback)
	mux.HandleFunc("GET /connect/{system}", h.connectForm)
	mux.HandleFunc("POST /connect/{system}", h.connectSubmit)
	mux.HandleFunc("GET /tokens", h.tokens)
	mux.HandleFunc("POST /tokens", h.createToken)
	mux.HandleFunc("POST /tokens/{id}/revoke", h.revokeToken)
	mux.HandleFunc("GET /tokens/{id}/edit", h.editToken)
	mux.HandleFunc("POST /tokens/{id}", h.updateToken)
	mux.HandleFunc("POST /tokens/{id}/renew", h.renewToken)
	mux.HandleFunc("GET /tokens/{id}/duplicate", h.duplicateToken)
	mux.HandleFunc("GET /activity", h.activity)
	mux.HandleFunc("POST /tokens/{id}/webhook/test", h.testWebhook)
	mux.HandleFunc("PUT /uploads/{id}", h.putImage)
	mux.HandleFunc("GET /uploads/{id}", h.getImage)
	h.upstreamRoutes(mux)
}

type systemRow struct {
	System, Title string
	Connected     bool
}

func (h *Web) home(w http.ResponseWriter, r *http.Request) {
	u, ok := h.Auth.WebUser(r)
	if !ok {
		render(w, http.StatusOK, "signin", nil)
		return
	}
	connected, err := h.Creds.Connected(r.Context(), u.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	var rows []systemRow
	for _, in := range h.Integrations {
		if len(in.Fields()) > 0 {
			rows = append(rows, systemRow{in.System(), in.Title(), connected[in.System()]})
		}
	}
	calls, err := h.Auth.Store.ListCalls(r.Context(), store.CallFilter{UserID: u.ID, Limit: 5})
	if err != nil {
		h.fail(w, err)
		return
	}
	ups, err := h.Auth.Store.ListUpstreams(r.Context(), u.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	changed := 0
	for _, up := range ups {
		if up.ToolsChangedAt != nil {
			changed++
		}
	}
	render(w, http.StatusOK, "home", map[string]any{
		"Email": u.Email, "MCPURL": h.PublicURL + "/mcp", "Systems": rows, "Calls": calls, "Catalog": h.Catalog, "ToolsChanged": changed,
	})
}

// integration finds the credentialed integration named in the URL.
func (h *Web) integration(r *http.Request) (tools.Integration, bool) {
	for _, in := range h.Integrations {
		if in.System() == r.PathValue("system") && len(in.Fields()) > 0 {
			return in, true
		}
	}
	return nil, false
}

func (h *Web) connectForm(w http.ResponseWriter, r *http.Request) {
	u, ok := h.Auth.WebUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	in, ok := h.integration(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	h.renderConnect(w, r, u, in, "", http.StatusOK)
}

func (h *Web) renderConnect(w http.ResponseWriter, r *http.Request, u store.User, in tools.Integration, errMsg string, status int) {
	connected, err := h.Creds.Connected(r.Context(), u.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	var help []string
	if hp, ok := in.(tools.Helper); ok {
		help = hp.Help()
	}
	signIn := ""
	if si, ok := in.(tools.SignIn); ok {
		signIn = si.SignInURL()
	}
	render(w, status, "connect", map[string]any{
		"Title": in.Title(), "System": in.System(), "Fields": in.Fields(),
		"Connected": connected[in.System()], "Error": errMsg, "Help": help, "SignIn": signIn, "Email": u.Email,
	})
}

func (h *Web) connectSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != h.PublicURL {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	u, ok := h.Auth.WebUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	in, ok := h.integration(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("action") == "disconnect" {
		if err := h.Creds.Delete(r.Context(), u.ID, in.System()); err != nil {
			h.fail(w, err)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	c := tools.Creds{}
	for _, f := range in.Fields() {
		v := strings.TrimSpace(r.PostForm.Get(f.Name))
		if v == "" && !f.Optional {
			h.renderConnect(w, r, u, in, f.Label+" is required.", http.StatusBadRequest)
			return
		}
		if v != "" {
			c[f.Name] = v
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if ex, ok := in.(tools.Exchanger); ok {
		var err error
		if c, err = ex.Exchange(ctx, c); err != nil {
			h.renderConnect(w, r, u, in, "Could not sign in: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	if err := in.Validate(ctx, c); err != nil {
		h.renderConnect(w, r, u, in, "Could not verify these credentials: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := h.Creds.Save(r.Context(), u.ID, in.System(), c); err != nil {
		h.fail(w, err)
		return
	}
	h.Log.Info("credentials connected", "user", u.Email, "system", in.System())
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

type toolRow struct {
	Name, Description string
	Destructive       bool
	Checked           bool
	Args              []string // a server tool's scalar arguments, by dotted path
	Limit             string   // how the form's scope rows limit a server tool
}

var expiries = map[string]time.Duration{"7": 7 * 24 * time.Hour, "30": 30 * 24 * time.Hour, "90": 90 * 24 * time.Hour, "0": 0}

// toolRows lists the tools a token may be given: the server's own, then the
// approved tools of the user's own MCP servers.
func (h *Web) toolRows(ctx context.Context, u store.User, checked []string) (native, proxied []toolRow, err error) {
	rows := func(ints []tools.Integration) []toolRow {
		var out []toolRow
		for _, in := range ints {
			for _, t := range in.Tools() {
				out = append(out, toolRow{Name: t.Name, Description: t.Description, Destructive: t.Destructive, Checked: slices.Contains(checked, t.Name)})
			}
		}
		return out
	}
	if h.UserTools != nil {
		ints, err := h.UserTools(ctx, u.ID)
		if err != nil {
			return nil, nil, err
		}
		proxied = rows(ints)
	}
	return rows(h.Integrations), proxied, nil
}

func (h *Web) tokens(w http.ResponseWriter, r *http.Request) {
	u, ok := h.Auth.WebUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	form := map[string]any{}
	// A draft link carries the create form's own fields in its query. It only
	// fills the form in: creating still takes the POST, with its Origin check.
	if q := r.URL.Query(); q.Has("draft") {
		_, filled, problem, err := h.readTokenForm(r.Context(), u, q)
		if err != nil {
			h.fail(w, err)
			return
		}
		form = filled
		form["Draft"] = true
		if _, ok := expiries[q.Get("expiry")]; ok {
			form["Expiry"] = q.Get("expiry")
		}
		if problem != "" {
			form["Error"] = problem
		}
	}
	h.renderTokens(w, r, u, form, http.StatusOK)
}

// renderTokens shows the user's tokens and the create form; form carries a
// rejected submission back (Name, ScopeIn, Expiry, Tools, Error).
func (h *Web) renderTokens(w http.ResponseWriter, r *http.Request, u store.User, form map[string]any, status int) {
	list, err := h.Auth.Store.ListPersonalTokens(r.Context(), u.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	if !h.scopeForm(w, r, u, form) {
		return
	}
	form["Tokens"], form["Email"] = list, u.Email
	if form["Expiry"] == nil {
		form["Expiry"] = "30"
	}
	render(w, status, "tokens", form)
}

func (h *Web) createToken(w http.ResponseWriter, r *http.Request) {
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
	expiry := r.PostForm.Get("expiry")
	n, form, problem, err := h.readTokenForm(r.Context(), u, r.PostForm)
	form["Expiry"] = expiry
	if err != nil {
		h.fail(w, err)
		return
	}
	if problem == "" {
		var ok bool
		if n.TTL, ok = expiries[expiry]; !ok {
			problem = "Pick an expiry."
		}
	}
	hook, hookProblem := h.webhookURL(r.PostForm)
	form["WebhookURL"] = hook
	if problem == "" {
		problem = hookProblem
	}
	if problem != "" {
		form["Error"] = problem
		h.renderTokens(w, r, u, form, http.StatusBadRequest)
		return
	}
	token, err := h.Auth.CreatePersonalToken(r.Context(), u.ID, n)
	if err != nil {
		form["Error"] = "Could not create the token: " + err.Error()
		h.renderTokens(w, r, u, form, http.StatusBadRequest)
		return
	}
	name := n.Name
	h.Log.Info("personal token created", "user", u.Email, "name", name, "tools", n.Tools)
	data := map[string]any{"Name": name, "Token": token, "MCPURL": h.PublicURL + "/mcp", "Email": u.Email}
	if hook != "" {
		// The token exists by now and is shown only once, so a failure here must not hide it.
		if data["WebhookSecret"], err = h.Hooks.Set(r.Context(), u.ID, tokenHash(token), hook); err != nil {
			h.Log.Error("set the new token's webhook", "user", u.Email, "err", err)
			data["WebhookError"] = true
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	render(w, http.StatusOK, "token_created", data)
}

func (h *Web) userServers(ctx context.Context, u store.User) ([]tools.Integration, error) {
	if h.UserTools == nil {
		return nil, nil
	}
	return h.UserTools(ctx, u.ID)
}

// scopeForm puts the tool checkboxes and the scope fields into form; form's
// Tools are the checked tools and its ScopeIn the scope to show. It writes the
// failure itself.
func (h *Web) scopeForm(w http.ResponseWriter, r *http.Request, u store.User, form map[string]any) bool {
	checked, _ := form["Tools"].([]string)
	native, _, err := h.toolRows(r.Context(), u, checked)
	if err != nil {
		h.fail(w, err)
		return false
	}
	servers, err := h.userServers(r.Context(), u)
	if err != nil {
		h.fail(w, err)
		return false
	}
	in, _ := form["ScopeIn"].(scopeInput)
	form["ToolRows"], form["Scope"] = native, in.view(h.Integrations, servers, checked)
	return true
}

// readTokenForm reads the fields the create and edit forms share. form echoes
// them back to the page; problem, when set, says why they cannot be used.
func (h *Web) readTokenForm(ctx context.Context, u store.User, f url.Values) (n auth.NewToken, form map[string]any, problem string, err error) {
	in := inputFromForm(f)
	n = auth.NewToken{Name: strings.TrimSpace(f.Get("name")), Tools: f["tools"],
		MaxWritesPerHour: 20, DryRun: f.Get("dry_run") == "on"}
	form = map[string]any{"Name": n.Name, "ScopeIn": in, "Tools": n.Tools, "DryRun": n.DryRun, "MaxWrites": f.Get("max_writes")}
	if v := strings.TrimSpace(f.Get("max_writes")); v != "" {
		m, err := strconv.Atoi(v)
		if err != nil || m < 0 || m > 1000 {
			return n, form, "Write limit must be a whole number from 0 (unlimited) to 1000.", nil
		}
		n.MaxWritesPerHour = m
	}
	native, proxied, err := h.toolRows(ctx, u, nil)
	if err != nil {
		return n, form, "", err
	}
	known := map[string]bool{}
	for _, t := range append(native, proxied...) {
		known[t.Name] = true
	}
	for _, t := range n.Tools {
		if !known[t] {
			return n, form, "Unknown tool " + t + ".", nil
		}
	}
	servers, err := h.userServers(ctx, u)
	if err != nil {
		return n, form, "", err
	}
	if err := in.ownServers(servers); err != nil {
		return n, form, err.Error(), nil
	}
	if n.Scope, err = in.stored(); err != nil {
		return n, form, err.Error(), nil
	}
	return n, form, "", nil
}

// ownToken finds the signed-in user's token named by the path's id. It writes
// the redirect, the 404 or the failure itself when ok is false.
func (h *Web) ownToken(w http.ResponseWriter, r *http.Request) (u store.User, t store.PersonalToken, ok bool) {
	u, ok = h.Auth.WebUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return u, t, false
	}
	list, err := h.Auth.Store.ListPersonalTokens(r.Context(), u.ID)
	if err != nil {
		h.fail(w, err)
		return u, t, false
	}
	i := slices.IndexFunc(list, func(t store.PersonalToken) bool { return t.ID == r.PathValue("id") })
	if i < 0 {
		http.NotFound(w, r)
		return u, t, false
	}
	return u, list[i], true
}

// tokenForm is what the create and edit forms show for an existing token.
func tokenForm(t store.PersonalToken) map[string]any {
	return map[string]any{"Name": t.Name, "ScopeIn": inputFromStored(t.Scope), "Tools": t.Tools,
		"DryRun": t.DryRun, "MaxWrites": strconv.Itoa(t.MaxWritesPerHour), "WebhookURL": t.WebhookURL}
}

func (h *Web) editToken(w http.ResponseWriter, r *http.Request) {
	u, t, ok := h.ownToken(w, r)
	if !ok {
		return
	}
	h.renderEdit(w, r, u, t, tokenForm(t), http.StatusOK)
}

// duplicateToken shows the create form filled in from an existing token, so
// a new token with the same tools and scope needs no retyping.
func (h *Web) duplicateToken(w http.ResponseWriter, r *http.Request) {
	u, t, ok := h.ownToken(w, r)
	if !ok {
		return
	}
	form := tokenForm(t)
	form["CopiedFrom"] = t.Name
	h.renderTokens(w, r, u, form, http.StatusOK)
}

// renderEdit shows the edit form; form carries the token's fields and Error.
func (h *Web) renderEdit(w http.ResponseWriter, r *http.Request, u store.User, t store.PersonalToken, form map[string]any, status int) {
	if !h.scopeForm(w, r, u, form) {
		return
	}
	form["ID"], form["Email"], form["ExpiresAt"], form["HasWebhook"] = t.ID, u.Email, t.ExpiresAt, t.WebhookURL != ""
	if form["Expiry"] == nil {
		form["Expiry"] = "30"
	}
	render(w, status, "token_edit", form)
}

// renewToken moves one of the user's tokens' expiry, keeping its value, tools
// and scope; an expired token kept for ExpiredTokenGrace works again.
func (h *Web) renewToken(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != h.PublicURL {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	u, t, ok := h.ownToken(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}
	expiry := r.PostForm.Get("expiry")
	ttl, ok := expiries[expiry]
	if !ok {
		form := tokenForm(t)
		form["Expiry"], form["RenewError"] = expiry, "Pick an expiry."
		h.renderEdit(w, r, u, t, form, http.StatusBadRequest)
		return
	}
	err := h.Auth.RenewPersonalToken(r.Context(), u.ID, t.ID, ttl)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.Log.Info("personal token renewed", "user", u.Email, "id", t.ID, "name", t.Name, "expiry_days", expiry)
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

func (h *Web) updateToken(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != h.PublicURL {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	u, t, ok := h.ownToken(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}
	id := t.ID
	n, form, problem, err := h.readTokenForm(r.Context(), u, r.PostForm)
	if err != nil {
		h.fail(w, err)
		return
	}
	hook, hookProblem := h.webhookURL(r.PostForm)
	form["WebhookURL"] = hook
	if problem == "" {
		problem = hookProblem
	}
	if problem == "" {
		err = h.Auth.UpdatePersonalToken(r.Context(), u.ID, id, n)
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			problem = "Could not save the token: " + err.Error()
		}
	}
	if problem != "" {
		form["Error"] = problem
		h.renderEdit(w, r, u, t, form, http.StatusBadRequest)
		return
	}
	h.Log.Info("personal token edited", "user", u.Email, "id", id, "name", n.Name, "tools", n.Tools)
	// A changed URL gets a new secret, shown once; the same URL keeps its secret.
	var secret string
	switch {
	case hook == t.WebhookURL:
	case hook == "":
		err = h.Hooks.Clear(r.Context(), u.ID, t.Hash)
	default:
		secret, err = h.Hooks.Set(r.Context(), u.ID, t.Hash, hook)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.Hooks.Token(u.ID, t.Hash)
	if secret != "" {
		w.Header().Set("Cache-Control", "no-store")
		render(w, http.StatusOK, "webhook_secret", map[string]any{"Email": u.Email, "Name": n.Name, "ID": id, "Secret": secret})
		return
	}
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

func (h *Web) revokeToken(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != h.PublicURL {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	u, ok := h.Auth.WebUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	err := h.Auth.Store.DeletePersonalToken(r.Context(), u.ID, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.Log.Info("personal token revoked", "user", u.Email, "id", r.PathValue("id"))
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

func (h *Web) fail(w http.ResponseWriter, err error) {
	h.Log.Error("web request failed", "err", err)
	render(w, http.StatusInternalServerError, "error", nil)
}

func render(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	buf.WriteTo(w)
}

// activity lists tool calls: the signed-in user's own, or everyone's for an admin.
func (h *Web) activity(w http.ResponseWriter, r *http.Request) {
	u, ok := h.Auth.WebUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	q := r.URL.Query()
	admin := slices.Contains(h.AdminEmails, u.Email)
	f := store.CallFilter{UserID: u.ID, TokenName: q.Get("token"), Tool: q.Get("tool"), Outcome: q.Get("outcome"), Limit: 200}
	if admin {
		f.UserID, f.Email = "", strings.ToLower(strings.TrimSpace(q.Get("user"))) // empty means everyone
	}
	calls, err := h.Auth.Store.ListCalls(r.Context(), f)
	if err != nil {
		h.fail(w, err)
		return
	}
	filtered := f.TokenName != "" || f.Tool != "" || f.Outcome != "" || f.Email != ""
	render(w, http.StatusOK, "activity", map[string]any{"Email": u.Email, "Calls": calls, "Admin": admin, "Filter": f, "Filtered": filtered})
}
