package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"

	"github.com/rahmadafandi/valetkey/internal/store"
	"github.com/rahmadafandi/valetkey/internal/tools"
)

// TokenDraft is the built-in tool that prepares a personal access token for a
// person to create. It stores nothing and creates nothing: it checks the
// request and answers with a link to the create form, filled in. The token's
// value only ever shows in that person's browser.
type TokenDraft struct {
	Web *Web // set once the Web that lists this integration exists
}

func (*TokenDraft) System() string { return "valetkey" }

// Title has a capital, which no server of a user's own can have, so scope rows
// written for such a server never apply to this tool.
func (*TokenDraft) Title() string { return "Valetkey" }

func (*TokenDraft) Fields() []tools.Field                       { return nil }
func (*TokenDraft) Validate(context.Context, tools.Creds) error { return nil }

func (d *TokenDraft) Tools() []tools.Tool {
	return []tools.Tool{{
		Name: "valetkey_token_draft",
		Description: "Draft a valetkey personal access token for the user to create themselves. Creates nothing and returns no token: " +
			"it returns a link to the create form, filled in, which the user opens, checks and submits. Give the link to the user.",
		Schema: tools.Object(map[string]any{
			"name":  tools.Str("name for the token, such as the bot that will use it"),
			"tools": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "exact names of the tools the token may use"},
			"scope": map[string]any{"type": "object", "description": "what the tools may reach: a built-in scope key to one value or a list, " +
				`such as {"gitlab": ["group/app"]}, and one of the user's own MCP servers to {argument: value or list}. A built-in tool with no scope reaches nothing.`},
			"expiry_days":         map[string]any{"type": "integer", "enum": []int{7, 30, 90, 0}, "description": "days until it expires; 0 is never. Default 30."},
			"max_writes_per_hour": tools.Int("limit on calls that change things, 0 to 1000; 0 is unlimited. Default 20."),
			"dry_run":             map[string]any{"type": "boolean", "description": "tools that change things only report what they would do"},
		}, "name", "tools"),
		// It reaches nothing a scope could limit, so a token that lists it may call it.
		Unscoped: true,
		Run:      d.run,
	}, d.imageTool()}
}

func (d *TokenDraft) run(ctx context.Context, _ tools.Creds, raw json.RawMessage) (string, error) {
	var a struct {
		Name      string          `json:"name"`
		Tools     []string        `json:"tools"`
		Scope     json.RawMessage `json:"scope"`
		Expiry    *int            `json:"expiry_days"`
		MaxWrites *int            `json:"max_writes_per_hour"`
		DryRun    bool            `json:"dry_run"`
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	userID := tools.UserOf(ctx)
	if userID == "" || d.Web == nil {
		return "", errors.New("valetkey_token_draft: no user to draft a token for")
	}
	f := url.Values{"draft": {"1"}, "name": {a.Name}, "tools": a.Tools, "expiry": {"30"}}
	if a.Expiry != nil {
		f.Set("expiry", strconv.Itoa(*a.Expiry))
	}
	if _, ok := expiries[f.Get("expiry")]; !ok {
		return "", errors.New("expiry_days must be 7, 30, 90, or 0 for no expiry")
	}
	if a.MaxWrites != nil {
		f.Set("max_writes", strconv.Itoa(*a.MaxWrites))
	}
	if a.DryRun {
		f.Set("dry_run", "on")
	}
	if s := bytes.TrimSpace(a.Scope); len(s) > 0 && string(s) != "null" {
		if _, err := tools.ParseScope(d.Web.Integrations, s); err != nil {
			return "", err
		}
		inputFromStored(s).addTo(f)
	}
	// The same reading the page gives the link, so what passes here opens clean.
	n, _, problem, err := d.Web.readTokenForm(ctx, store.User{ID: userID}, f)
	switch {
	case err != nil:
		d.Web.Log.Error("token draft", "user", userID, "err", err)
		return "", errors.New("valetkey_token_draft: could not read your tools (internal error)")
	case problem != "":
		return "", errors.New(problem)
	case n.Name == "":
		return "", errors.New("name is required")
	case len(n.Tools) == 0:
		return "", errors.New("name at least one tool")
	}
	return "Nothing is created yet. Ask the user to open this link, check the name, tools and scope, and press Create token. " +
		"The token shows only in their browser:\n" + d.Web.PublicURL + "/tokens?" + f.Encode() + "#new-h", nil
}
