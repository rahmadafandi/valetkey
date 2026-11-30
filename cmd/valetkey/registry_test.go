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
	cfg := config.Config{Upstreams: map[string]config.Upstream{}, ObsidianDir: t.TempDir(), ObsidianMaxBytes: 1 << 20}
	for _, s := range config.Systems {
		cfg.Upstreams[s] = config.Upstream{URL: "https://" + s + ".example.com"}
	}
	ints, err := integrations(cfg, &netguard.Guard{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ints) != len(config.Systems)+1 {
		t.Fatalf("built %d integrations for %d systems and Obsidian", len(ints), len(config.Systems))
	}
	return ints
}

// Every integration must be fenceable by a token's scope, destructive tools above all.
func TestIntegrationsAreScoped(t *testing.T) {
	for _, in := range nativeIntegrations(t) {
		if _, ok := in.(tools.Scoper); !ok {
			t.Errorf("%s does not implement tools.Scoper", in.System())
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
