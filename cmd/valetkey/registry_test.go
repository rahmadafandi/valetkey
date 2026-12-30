package main

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rahmadafandi/valetkey/internal/config"
	"github.com/rahmadafandi/valetkey/internal/netguard"
	"github.com/rahmadafandi/valetkey/internal/tools"
)

func nativeIntegrations(t *testing.T) []tools.Integration {
	t.Helper()
	cfg := config.Config{Upstreams: map[string]config.Upstream{}, ObsidianDir: t.TempDir(), ObsidianMaxBytes: 1 << 20,
		GoogleClientID: "cid", GoogleClientSecret: "secret", PublicURL: "https://valetkey.test"}
	for _, s := range config.Systems {
		cfg.Upstreams[s] = config.Upstream{URL: "https://" + s + ".example.com"}
	}
	ints, err := integrations(cfg, &netguard.Guard{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ints) != len(config.Systems)+2 {
		t.Fatalf("built %d integrations for %d systems, Obsidian and Google Drive", len(ints), len(config.Systems))
	}
	return ints
}

// Every integration must be fenceable by a token's scope, destructive tools above all.
func TestIntegrationsAreScoped(t *testing.T) {
	for _, in := range nativeIntegrations(t) {
		sc, ok := in.(tools.Scoper)
		if !ok {
			t.Errorf("%s does not implement tools.Scoper", in.System())
		} else if !slices.Contains(tools.ReservedKeys, sc.ScopeKey()) {
			// Otherwise a user could name a server of their own after it.
			t.Errorf("%s: scope key %q is not in tools.ReservedKeys", in.System(), sc.ScopeKey())
		}
		for _, tl := range in.Tools() {
			if tl.Unscoped {
				t.Errorf("%s: native tool is Unscoped, so a token's scope would not fence it", tl.Name)
			}
			// "__" is reserved for proxied tools: the SDK keeps the last tool added
			// under a name, so a user's MCP server could shadow this one.
			if strings.Contains(tl.Name, "__") {
				t.Errorf("%s: native tool name contains \"__\", which is reserved for proxied tools", tl.Name)
			}
		}
	}
}

// NewServer skips a tool the SDK refuses, so a broken native tool would vanish
// quietly; every one must actually be listed.
func TestEveryNativeToolIsServed(t *testing.T) {
	ints := nativeIntegrations(t)
	srv := tools.NewServer(ints, nil, "https://valetkey.test", slog.New(slog.DiscardHandler), nil, nil)
	ct, st := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(context.Background(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	var listed []string
	for tl, err := range cs.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		listed = append(listed, tl.Name)
	}
	for _, in := range ints {
		for _, tl := range in.Tools() {
			if !slices.Contains(listed, tl.Name) {
				t.Errorf("%s is not listed by the MCP server", tl.Name)
			}
		}
	}
}

func TestObsidianOnlyWithDir(t *testing.T) {
	names := func(cfg config.Config) []string {
		ints, err := integrations(cfg, &netguard.Guard{})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, in := range ints {
			for _, tl := range in.Tools() {
				if strings.HasPrefix(tl.Name, "obsidian_") {
					out = append(out, tl.Name)
				}
			}
		}
		return out
	}
	if got := names(config.Config{}); len(got) != 0 {
		t.Fatalf("without OBSIDIAN_DIR: %v", got)
	}
	if got := names(config.Config{ObsidianDir: t.TempDir(), ObsidianMaxBytes: 1 << 20}); len(got) != 7 || !slices.Contains(got, "obsidian_replace") {
		t.Fatalf("with OBSIDIAN_DIR: %v", got)
	}
}

func TestGoogleOnlyWithClient(t *testing.T) {
	names := func(cfg config.Config) []string {
		ints, err := integrations(cfg, &netguard.Guard{})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, in := range ints {
			for _, tl := range in.Tools() {
				if strings.HasPrefix(tl.Name, "google_") {
					out = append(out, tl.Name)
				}
			}
		}
		return out
	}
	if got := names(config.Config{}); len(got) != 0 {
		t.Fatalf("without a Google OAuth client: %v", got)
	}
	got := names(config.Config{GoogleClientID: "cid", GoogleClientSecret: "secret", PublicURL: "https://valetkey.test"})
	if strings.Join(got, ",") != "google_drive_search,google_drive_list,google_drive_read,google_sheets_read,google_slides_read,google_structure_read,google_drive_create,google_drive_move,google_drive_copy,google_drive_trash,google_docs_append,google_docs_replace,google_docs_insert,google_docs_delete_section,google_docs_table_row,google_sheets_write,google_sheets_append,google_sheets_rows,google_slides_add,google_slides_replace,google_slides_arrange,google_batch_update,google_calendar_list_read,google_calendar_events_read,google_calendar_freebusy_read,google_calendar_event_create,google_calendar_event_update,google_calendar_event_delete" {
		t.Fatalf("with a Google OAuth client: %v", got)
	}
}
