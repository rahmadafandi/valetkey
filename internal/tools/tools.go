// Package tools turns integrations into one MCP server and serves it over HTTP.
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rahmadafandi/valetkey/internal/store"
	"github.com/rahmadafandi/valetkey/internal/upstream"
	"github.com/rahmadafandi/valetkey/internal/version"
)

// Creds are one user's decrypted credentials for one system, keyed by Field.Name.
type Creds map[string]string

type Field struct {
	Name     string // form and storage key, e.g. "token"
	Label    string
	Secret   bool // rendered as a password input
	Optional bool
}

type Tool struct {
	Name        string
	Description string
	Schema      map[string]any
	Destructive bool          // mutates the upstream; clients should confirm first
	Timeout     time.Duration // 0 means DefaultTimeout
	Unscoped    bool          // proxied tool: no Scoper covers it; a token limits it by its server's rows, when it has any
	Run         func(ctx context.Context, c Creds, args json.RawMessage) (string, error)
}

// Integration is one upstream system, such as Jenkins.
type Integration interface {
	System() string  // "jenkins": URL path segment and storage key
	Title() string   // "Jenkins"
	Fields() []Field // credential form; empty means no credentials are needed
	Validate(ctx context.Context, c Creds) error
	Tools() []Tool
}

// Helper is implemented by integrations that explain, step by step, where a
// user finds the values their credential form asks for.
type Helper interface{ Help() []string }

// SignIn is implemented by integrations whose connect page starts with a
// sign-in link, such as an SSO login whose result the user pastes back.
type SignIn interface{ SignInURL() string }

// Exchanger is implemented by integrations that turn what the user submitted,
// such as a pasted sign-in address, into the credentials to store.
type Exchanger interface {
	Exchange(ctx context.Context, c Creds) (Creds, error)
}

// Connector is implemented by integrations whose connect page is not /connect/<system>.
type Connector interface{ ConnectURL(publicURL string) string }

type LoadCreds func(ctx context.Context, userID, system string) (Creds, error)

// UserIntegrations returns the integrations only userID has, such as their own upstream MCP servers.
type UserIntegrations func(ctx context.Context, userID string) ([]Integration, error)

var ErrNotConnected = errors.New("not connected")

const (
	DefaultTimeout = 30 * time.Second
	MaxOutput      = 100 * 1024
)

var auditTimeout = 5 * time.Second

// Audit stores every tool call and keeps a token's write budget.
type Audit interface {
	// RecordCall stores a call, or finishes a reserved one when c.ID is set.
	RecordCall(ctx context.Context, c store.ToolCall) error
	// ReserveWrite stores c as a pending write and counts the token's writes since, c among them.
	ReserveWrite(ctx context.Context, c store.ToolCall, since time.Time) (id string, n int, err error)
}

// RestrictionKey is the TokenInfo.Extra key carrying a personal access token's *Restriction.
const RestrictionKey = "restriction"

// RestrictionOf returns the restriction on a caller's token, or nil for an OAuth token.
func RestrictionOf(ti *mcpauth.TokenInfo) *Restriction {
	if ti == nil {
		return nil
	}
	r, _ := ti.Extra[RestrictionKey].(*Restriction)
	return r
}

// NewServer registers every integration's tools, or only those r allows when r is not nil.
func NewServer(ints []Integration, load LoadCreds, publicURL string, log *slog.Logger, audit Audit, r *Restriction) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "valetkey", Version: version.String()}, nil)
	for _, in := range ints {
		for _, t := range in.Tools() {
			if r == nil || r.Allows(t.Name) {
				addTool(srv, in, t, load, publicURL, log, audit)
			}
		}
	}
	return srv
}

// addTool registers t, or logs and skips it when the SDK rejects it (by panicking),
// so one bad proxied tool cannot take down the caller's whole server.
func addTool(srv *mcp.Server, in Integration, t Tool, load LoadCreds, publicURL string, log *slog.Logger, audit Audit) {
	defer func() {
		if r := recover(); r != nil {
			log.Error("skipping tool the MCP server refused", "tool", t.Name, "err", r)
		}
	}()
	srv.AddTool(toolDef(t), handler(in, t, load, publicURL, log, audit))
}

func toolDef(t Tool) *mcp.Tool {
	destructive := t.Destructive
	return &mcp.Tool{
		Name: t.Name, Description: t.Description, InputSchema: t.Schema,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: !destructive, DestructiveHint: &destructive},
	}
}

func handler(in Integration, t Tool, load LoadCreds, publicURL string, log *slog.Logger, audit Audit) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		start := time.Now()
		var userID, email string
		if ti := req.Extra.TokenInfo; ti != nil {
			userID = ti.UserID
			email, _ = ti.Extra["email"].(string)
		}
		ctx = WithUser(ctx, userID)
		r := RestrictionOf(req.Extra.TokenInfo)
		if r != nil {
			ctx = WithCaller(ctx, r.Name)
		}
		var out string
		var err error
		var dryRun bool
		var reserved string // the audit row a limited write holds, finished when the call ends
		switch {
		case r != nil && !r.Allows(t.Name):
			err = Refuse("%s: not allowed for this token", t.Name)
		case r != nil:
			args := req.Params.Arguments
			if t.Unscoped {
				args, err = r.Scope.CheckServer(in.Title(), t.Schema, args)
			} else {
				err = r.Scope.Check(in, t.Name, args)
			}
			if err == nil && t.Destructive && r.MaxWritesPerHour > 0 && audit != nil {
				// The lock spares one instance's parallel writes from refusing each other;
				// the reservation is what holds the limit across instances.
				unlock, lerr := lockWrites(ctx, r.TokenID)
				if lerr != nil {
					return nil, lerr
				}
				defer unlock()
				var n int
				var rerr error
				reserved, n, rerr = audit.ReserveWrite(ctx, store.ToolCall{UserID: userID, TokenID: r.TokenID, TokenName: r.Name,
					Tool: t.Name, Args: truncate(string(req.Params.Arguments), 4096)}, time.Now().Add(-time.Hour))
				switch {
				case rerr != nil:
					log.Error("reserve write", "token", r.Name, "err", rerr)
					err = fmt.Errorf("%s: could not check this token's write limit (internal error)", t.Name)
				case n > r.MaxWritesPerHour:
					err = Refuse("%s: write limit of %d/hour reached for this token", t.Name, r.MaxWritesPerHour)
				}
			}
			switch {
			case err != nil:
			case t.Destructive && r.DryRun:
				out, dryRun = fmt.Sprintf("dry-run: would call %s with %s", t.Name, truncate(string(req.Params.Arguments), 1024)), true
			case t.Unscoped:
				out, err = run(ctx, in, t, load, userID, args, log)
			default:
				out, err = run(r.Scope.withScope(ctx, in), in, t, load, userID, req.Params.Arguments, log)
			}
		default:
			out, err = run(ctx, in, t, load, userID, req.Params.Arguments, log)
		}
		connectURL := publicURL + "/connect/" + in.System()
		conn, connector := in.(Connector)
		if connector {
			connectURL = conn.ConnectURL(publicURL)
		}
		switch {
		case errors.Is(err, ErrNotConnected):
			out = fmt.Sprintf("%s is not connected. Connect it at %s", in.Title(), connectURL)
		case errors.Is(err, upstream.ErrUnauthorized) && connector:
			out = fmt.Sprintf("%s rejected your login. Reconnect at %s", in.Title(), connectURL)
		case errors.Is(err, upstream.ErrUnauthorized):
			out = fmt.Sprintf("%s rejected your credentials (%v). Reconnect at %s", in.Title(), err, connectURL)
		case err != nil:
			out = err.Error()
		}
		via := "oauth"
		if r != nil {
			via = "token:" + r.Name
		}
		attrs := []any{"user", email, "via", via, "tool", t.Name, "args", truncate(string(req.Params.Arguments), 1024),
			"ok", err == nil, "ms", time.Since(start).Milliseconds()}
		if err != nil {
			// The same text the agent gets, so a failure can be read from the log alone.
			attrs = append(attrs, "err", truncate(err.Error(), 1024))
		}
		log.Info("tool call", attrs...)
		if audit != nil && userID != "" {
			outcome := "ok"
			switch {
			case dryRun:
				outcome = "dry_run"
			case IsRefusal(err):
				outcome = "refused"
			case err != nil:
				outcome = "error"
			}
			c := store.ToolCall{ID: reserved, UserID: userID, Tool: t.Name, IsWrite: t.Destructive, Outcome: outcome,
				Args: truncate(string(req.Params.Arguments), 4096), MS: time.Since(start).Milliseconds()}
			if err != nil {
				c.Message = truncate(err.Error(), 1024)
			}
			if r != nil {
				c.TokenID, c.TokenName = r.TokenID, r.Name
			}
			// A cancelled request must not drop the record of a call that already ran,
			// and a stalled database must not hold the response.
			actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
			aerr := audit.RecordCall(actx, c)
			cancel()
			if aerr != nil {
				log.Error("audit record failed", "tool", t.Name, "err", aerr)
			}
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: truncate(out, MaxOutput)}},
			IsError: err != nil,
		}, nil
	}
}

var (
	writeLocksMu sync.Mutex
	writeLocks   = map[string]chan struct{}{}
)

// lockWrites serialises one token's limited write calls on this instance, from
// reserving to recording, so they do not refuse each other at the limit. Across
// instances the reservation row holds the limit.
func lockWrites(ctx context.Context, tokenID string) (unlock func(), err error) {
	writeLocksMu.Lock()
	l, ok := writeLocks[tokenID]
	if !ok {
		l = make(chan struct{}, 1)
		writeLocks[tokenID] = l
	}
	writeLocksMu.Unlock()
	select {
	case l <- struct{}{}:
		return func() { <-l }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func run(ctx context.Context, in Integration, t Tool, load LoadCreds, userID string, args json.RawMessage, log *slog.Logger) (out string, err error) {
	if userID == "" {
		return "", errors.New("unauthenticated")
	}
	var c Creds
	if len(in.Fields()) > 0 {
		var err error
		if c, err = load(ctx, userID, in.System()); err != nil {
			if errors.Is(err, ErrNotConnected) {
				return "", err
			}
			log.Error("load credentials", "user", userID, "system", in.System(), "err", err)
			return "", fmt.Errorf("%s: could not load your credentials (internal error)", in.Title())
		}
	}
	timeout := t.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			log.Error("tool panic", "tool", t.Name, "panic", r)
			out, err = "", fmt.Errorf("%s: internal error", t.Name)
		}
	}()
	out, err = t.Run(ctx, c, args)
	if errors.Is(err, context.DeadlineExceeded) {
		return "", fmt.Errorf("%s timed out after %s", t.Name, timeout)
	}
	return out, err
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("\n[truncated: %d bytes omitted]", len(s)-cut)
}

// HTTPHandler serves the integrations over stateless Streamable HTTP behind bearer-token auth.
// Unauthenticated requests get 401 with WWW-Authenticate pointing at resourceMetadataURL.
// A personal access token gets a server holding only its allowed tools, so
// tools/list shows just those. When user is not nil, each caller also gets the
// integrations user returns for them, and nobody else's.
func HTTPHandler(ints []Integration, user UserIntegrations, load LoadCreds, publicURL string, log *slog.Logger, audit Audit, verify mcpauth.TokenVerifier, resourceMetadataURL string) http.Handler {
	var full *mcp.Server
	if user == nil {
		full = NewServer(ints, load, publicURL, log, audit, nil)
	}
	h := mcp.NewStreamableHTTPHandler(func(req *http.Request) *mcp.Server {
		// ponytail: the server is rebuilt per request; cache per user (invalidate on snapshot change) if this shows up in profiles.
		ti := mcpauth.TokenInfoFromContext(req.Context())
		r := RestrictionOf(ti)
		if user == nil {
			if r != nil {
				return NewServer(ints, load, publicURL, log, audit, r)
			}
			return full
		}
		var extra []Integration
		if ti != nil && ti.UserID != "" {
			var err error
			if extra, err = user(req.Context(), ti.UserID); err != nil {
				log.Error("load the user's integrations; serving native tools only", "user", ti.UserID, "err", err)
				extra = nil
			}
		}
		return NewServer(append(slices.Clip(ints), extra...), load, publicURL, log, audit, r)
	},
		// /mcp requires a bearer token and is never a local server, so the SDK's
		// DNS-rebinding check (which 403s a non-localhost Host on a loopback
		// connection) only breaks same-host reverse proxies.
		&mcp.StreamableHTTPOptions{Stateless: true, DisableLocalhostProtection: true})
	return mcpauth.RequireBearerToken(verify, &mcpauth.RequireBearerTokenOptions{ResourceMetadataURL: resourceMetadataURL})(h)
}

// Args decodes tool arguments; missing arguments decode as an empty object.
func Args(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func Object(props map[string]any, required ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func Str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func Int(desc string) map[string]any { return map[string]any{"type": "integer", "description": desc} }
