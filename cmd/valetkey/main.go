// Command valetkey serves the valetkey MCP gateway.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata" // TZ works without the image shipping zoneinfo

	"golang.org/x/oauth2"

	"github.com/rahmadafandi/valetkey/internal/auth"
	"github.com/rahmadafandi/valetkey/internal/config"
	"github.com/rahmadafandi/valetkey/internal/creds"
	"github.com/rahmadafandi/valetkey/internal/integrations/argocd"
	"github.com/rahmadafandi/valetkey/internal/integrations/bitbucket"
	"github.com/rahmadafandi/valetkey/internal/integrations/gitlab"
	"github.com/rahmadafandi/valetkey/internal/integrations/google"
	"github.com/rahmadafandi/valetkey/internal/integrations/jenkins"
	"github.com/rahmadafandi/valetkey/internal/integrations/loki"
	"github.com/rahmadafandi/valetkey/internal/integrations/metrics"
	"github.com/rahmadafandi/valetkey/internal/integrations/notion"
	"github.com/rahmadafandi/valetkey/internal/integrations/obsidian"
	"github.com/rahmadafandi/valetkey/internal/netguard"
	"github.com/rahmadafandi/valetkey/internal/proxy"
	"github.com/rahmadafandi/valetkey/internal/store"
	"github.com/rahmadafandi/valetkey/internal/tools"
	"github.com/rahmadafandi/valetkey/internal/vault"
	"github.com/rahmadafandi/valetkey/internal/web"
	"github.com/rahmadafandi/valetkey/internal/webhook"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if len(os.Args) == 3 && os.Args[1] == "migrate" && os.Args[2] == "status" {
		cfgURL := os.Getenv("DATABASE_URL")
		if cfgURL == "" {
			cfgURL = "sqlite://./valetkey.db"
		}
		out, err := store.MigrationStatus(context.Background(), cfgURL)
		if err != nil {
			log.Error("migrate status", "err", err)
			os.Exit(1)
		}
		fmt.Print(out)
		return
	}
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ep, err := auth.Discover(ctx, cfg.OIDCIssuer)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()
	h, px, err := buildHandler(cfg, st, ep, log)
	if err != nil {
		return err
	}
	go cleanup(ctx, st, cfg.AuditRetention, log)
	go drift(ctx, px)

	srv := &http.Server{Addr: cfg.Addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	log.Info("listening", "addr", cfg.Addr, "public_url", cfg.PublicURL)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func cleanup(ctx context.Context, st *store.Store, retention time.Duration, log *slog.Logger) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			var before time.Time
			if retention > 0 {
				before = time.Now().Add(-retention)
			}
			if err := st.DeleteExpired(ctx, before); err != nil {
				log.Warn("cleanup failed", "err", err)
			}
		}
	}
}

// drift looks every ten minutes for upstreams due their hourly comparison.
func drift(ctx context.Context, px *proxy.Proxy) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			px.CheckDrift(ctx, time.Hour)
		}
	}
}

func buildHandler(cfg config.Config, st *store.Store, idp oauth2.Endpoint, log *slog.Logger) (http.Handler, *proxy.Proxy, error) {
	v, err := vault.New(cfg.VaultKey)
	if err != nil {
		return nil, nil, err
	}
	cr := creds.Store{DB: st, Vault: v, Log: log}
	guard := &netguard.Guard{AllowHosts: cfg.UpstreamAllowHosts}
	ints, err := integrations(cfg, guard)
	if err != nil {
		return nil, nil, err
	}
	var obs web.ObsidianConnector
	var gdrive web.GoogleConnector
	for _, in := range ints {
		switch in := in.(type) {
		case *obsidian.Obsidian:
			obs = in
		case *google.Google:
			in.Save = func(ctx context.Context, userID string, c tools.Creds) error {
				return cr.Save(ctx, userID, in.System(), c)
			}
			gdrive = in
		}
	}
	draft := &web.TokenDraft{}
	ints = append(ints, draft)
	catalog, err := web.LoadCatalog(cfg.CatalogFile)
	if err != nil {
		return nil, nil, err
	}

	as := &auth.Server{
		Store:  st,
		Signer: auth.NewSigner(cfg.SessionKey),
		IdP: &auth.OIDC{Issuer: cfg.OIDCIssuer, AllowedDomains: cfg.AllowedDomains, AllowedEmails: cfg.AllowedEmails,
			TrustUnverifiedEmail: cfg.TrustUnverifiedEmail,
			Config: &oauth2.Config{ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret, Endpoint: idp,
				RedirectURL: cfg.PublicURL + "/oauth/oidc/callback", Scopes: []string{"openid", "email"}}},
		PublicURL: cfg.PublicURL,
		AccessTTL: cfg.AccessTTL, RefreshTTL: cfg.RefreshTTL, SessionTTL: cfg.SessionTTL, Log: log,
		Integrations: ints,
	}
	px := &proxy.Proxy{Store: st, Creds: cr, Guard: guard, PublicURL: cfg.PublicURL, Log: log}
	mux := http.NewServeMux()
	as.Routes(mux)
	mux.Handle("/mcp", tools.HTTPHandler(ints, px.Integrations, cr.Load, cfg.PublicURL, log, st, as.Verify, as.ResourceMetadataURL()))
	draft.Web = &web.Web{Auth: as, Creds: cr, Integrations: ints, UserTools: px.Integrations, Catalog: catalog, AdminEmails: cfg.AdminEmails, PublicURL: cfg.PublicURL, Log: log,
		Proxy: px, Guard: guard, Obsidian: obs, Google: gdrive,
		// Its own guard, with no allowed hosts: a webhook is https to a public address.
		Hooks: &webhook.Notifier{Store: st, Vault: v, Guard: &netguard.Guard{}, Log: log}}
	draft.Web.Routes(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := st.Ping(ctx); err != nil {
			log.Error("healthz: database", "err", err)
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})
	return mux, px, nil
}

// integrations builds the upstream integrations whose <SYSTEM>_URL is set,
// Obsidian when OBSIDIAN_DIR is, and Google Drive when a Google OAuth client is.
func integrations(cfg config.Config, guard *netguard.Guard) ([]tools.Integration, error) {
	var ints []tools.Integration
	if u, ok := cfg.Upstreams["jenkins"]; ok {
		j, err := jenkins.New(u.URL, u.Insecure)
		if err != nil {
			return nil, err
		}
		ints = append(ints, j)
	}
	if u, ok := cfg.Upstreams["argocd"]; ok {
		ints = append(ints, argocd.New(u.URL, u.Insecure, cfg.SessionKey))
	}
	if u, ok := cfg.Upstreams["loki"]; ok {
		ints = append(ints, loki.New(u.URL, u.Insecure))
	}
	if u, ok := cfg.Upstreams["metrics"]; ok {
		ints = append(ints, metrics.New(u.URL, u.Insecure))
	}
	if u, ok := cfg.Upstreams["bitbucket"]; ok {
		ints = append(ints, bitbucket.New(u.URL, u.Insecure))
	}
	if u, ok := cfg.Upstreams["gitlab"]; ok {
		ints = append(ints, gitlab.New(u.URL, u.Insecure))
	}
	if u, ok := cfg.Upstreams["notion"]; ok {
		ints = append(ints, notion.New(u.URL, u.Insecure))
	}
	if cfg.ObsidianDir != "" {
		if err := os.MkdirAll(cfg.ObsidianDir, 0o700); err != nil {
			return nil, fmt.Errorf("OBSIDIAN_DIR: %w", err)
		}
		ints = append(ints, obsidian.New(cfg.ObsidianDir, cfg.ObsidianMaxBytes, guard))
	}
	if cfg.GoogleClientID != "" {
		ints = append(ints, google.New(cfg.GoogleClientID, cfg.GoogleClientSecret, cfg.PublicURL))
	}
	return ints, nil
}
