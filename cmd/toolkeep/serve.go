package main

import (
	"context"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hirapHoriuchi/toolkeep/internal/access"
	"github.com/hirapHoriuchi/toolkeep/internal/admin"
	"github.com/hirapHoriuchi/toolkeep/internal/adminui"
	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/cache"
	"github.com/hirapHoriuchi/toolkeep/internal/config"
	"github.com/hirapHoriuchi/toolkeep/internal/connections"
	"github.com/hirapHoriuchi/toolkeep/internal/mcpproxy"
	"github.com/hirapHoriuchi/toolkeep/internal/notify"
	"github.com/hirapHoriuchi/toolkeep/internal/oauthserver"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/server"
	"github.com/hirapHoriuchi/toolkeep/internal/servers"
	"github.com/hirapHoriuchi/toolkeep/internal/skills"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/tokens"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
	"github.com/hirapHoriuchi/toolkeep/internal/upstream"
	"github.com/hirapHoriuchi/toolkeep/internal/webauth"
)

// Background maintenance intervals.
const (
	cleanupInterval  = 10 * time.Minute
	evictionInterval = 5 * time.Minute
	archiveInterval  = 24 * time.Hour
	outboundTimeout  = 15 * time.Second
)

func runServe(ctx context.Context) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger := newLogger(cfg)

	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx, logger); err != nil {
		return err
	}

	kv, err := cache.Open(ctx, cfg.CacheURL)
	if err != nil {
		return err
	}
	defer kv.Close()

	box, err := secret.NewBox(cfg.EncryptionKey)
	if err != nil {
		return err
	}
	var mailer notify.Mailer = notify.Disabled{}
	if cfg.SMTPURL != nil {
		if mailer, err = notify.NewSMTP(cfg.SMTPURL, cfg.SMTPFrom); err != nil {
			return err
		}
	} else {
		logger.Warn("e-mail is not configured; e-mail codes, password invitations and resets, and security notices are unavailable")
	}
	pages, err := ui.New(logger)
	if err != nil {
		return err
	}
	// The recorder flushes on shutdown, so it gets a context of its own that ends only
	// after the HTTP server has stopped (see the end of this function).
	auditCtx, stopAudit := context.WithCancel(context.WithoutCancel(ctx))
	recorder := audit.NewRecorder(db, mailer, logger)
	auditDone := make(chan struct{})
	go func() { recorder.Run(auditCtx); close(auditDone) }()
	defer func() { stopAudit(); <-auditDone }()
	archiver := &audit.Archiver{Store: db, Dir: cfg.AuditDir, Retention: cfg.AuditRetention, Logger: logger}
	go func() {
		archive := func() {
			if err := archiver.RunOnce(ctx); err != nil {
				logger.Error("archiving old audit events failed; they stay in the database", "err", err)
			}
		}
		archive()
		every(ctx, archiveInterval, archive)
	}()
	// Outbound requests to identity providers honour HTTPS_PROXY/NO_PROXY.
	outbound := &http.Client{Timeout: outboundTimeout, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}

	web, err := webauth.New(webauth.Options{
		Store: db, Box: box, Mailer: mailer, UI: pages, PublicURL: cfg.PublicURL, Logger: logger, HTTPClient: outbound,
		Audit: recorder,
	})
	if err != nil {
		return err
	}
	if err := web.EnsureSetupToken(ctx); err != nil {
		return err
	}
	mcpURL := cfg.PublicURL.String() + server.MCPPath
	personal := tokens.New(tokens.Options{Store: db, MCPURL: mcpURL, MaxAge: cfg.PersonalTokenMaxAge, Logger: logger})
	if !personal.Enabled() {
		logger.Info("personal access tokens are turned off (TOOLKEEP_PERSONAL_TOKEN_MAX_DAYS=0)")
	}
	oauth := oauthserver.New(oauthserver.Options{
		Store: db, UI: pages, Auth: web, PublicURL: cfg.PublicURL, MCPPath: server.MCPPath, Logger: logger,
		Audit: recorder, PersonalTokens: personal,
	})

	var upstreams []upstream.ServerConfig
	if cfg.UpstreamsFile != "" {
		if upstreams, err = upstream.LoadFile(cfg.UpstreamsFile); err != nil {
			return err
		}
	}
	impl := &mcp.Implementation{Name: "toolkeep", Version: version}
	conns := connections.New(connections.Options{
		Store: db, Box: box, Auth: web, UI: pages, PublicURL: cfg.PublicURL,
		MCPURL: mcpURL, Logger: logger, HTTPClient: outbound,
		Audit: recorder,
	})
	pool := upstream.NewPool(nil, impl, conns, logger)
	defer pool.Close()
	conns.SetServers(pool)
	// Servers come from the configuration file (read-only) and the admin UI (database).
	registry := servers.New(db, box, upstreams, pool, logger)
	if err := registry.Reload(ctx); err != nil {
		return err
	}
	go registry.Watch(ctx, kv.Subscribe(ctx, servers.ChangeChannel))

	rules := access.NewEngine(db, logger)
	if err := rules.Reload(ctx); err != nil {
		return err
	}
	// Agent Skills from a directory, reloaded when its files change.
	var catalog *skills.Catalog
	if cfg.SkillsDir != "" {
		catalog = skills.New(cfg.SkillsDir, logger)
		if err := catalog.Reload(); err != nil {
			return err
		}
		go catalog.Watch(ctx)
	}
	gw := mcpproxy.New(mcpproxy.Options{
		Implementation: impl, Caller: pool, Authorizer: rules, Identity: oauthserver.Identity,
		ConnectURL: conns.ConnectURL, Logger: logger,
		UserCatalog:   func(id string) mcpproxy.Catalog { return mcpproxy.BuildCatalog(pool.UserTools(id), logger) },
		OnNewIdentity: pool.RefreshUser,
		Skills:        catalog, CanUseSkill: rules.CanUseSkill,
		Audit: recorder,
	})
	pool.OnUserToolsChanged(gw.Resync)
	// The settings page lists the per-user servers a user may use at least one tool of.
	conns.SetVisible(rules.CanUseServer)
	// Re-evaluate every connected user when the rules change; clients are told through
	// notifications/tools/list_changed.
	rules.OnChange(gw.ResyncAll)
	go rules.Watch(ctx, kv.Subscribe(ctx, access.ChangeChannel))
	go pool.Run(ctx, cfg.UpstreamRefresh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-pool.Changes():
				gw.SetCatalog(mcpproxy.BuildCatalog(pool.Tools(), logger))
			}
		}
	}()
	go every(ctx, cleanupInterval, func() {
		if err := db.DeleteExpired(ctx); err != nil {
			logger.Warn("cleaning up expired sessions and tokens failed", "err", err)
		}
	})
	go every(ctx, evictionInterval, gw.EvictIdle)

	mux := http.NewServeMux()
	server.Health(mux, logger, version, map[string]server.Checker{"database": db, "cache": kv})
	mux.Handle("GET /static/", ui.Static())
	web.Routes(mux)
	oauth.Routes(mux)
	conns.Routes(mux)
	mux.Handle("/api/admin/", admin.New(admin.Options{
		Store: db, Box: box, Auth: web, Rules: rules, Registry: registry, Pool: pool, Cache: kv, Logger: logger,
		SealProviderSecret: web.SealProviderSecret, Audit: recorder, Skills: catalog, Tokens: personal,
	}))
	mux.Handle("GET /admin/", adminui.Handler())
	mux.Handle("GET /admin", http.RedirectHandler("/admin/", http.StatusMovedPermanently))
	web.SetAdminCheck(func(u store.User) bool {
		return u.IsRoot || rules.Allowed(u.ID, access.ActionAccessUI, access.AdminResource())
	})
	mux.Handle(server.MCPPath, oauth.Protect(gw.Handler()))

	// MCP and the OAuth client endpoints are called by applications with bearer tokens or
	// no credentials at all, never with cookies, so cross-origin checks do not apply.
	handler := server.CrossOrigin(mux, server.MCPPath, "POST /oauth/register", "POST /oauth/token", "POST /oauth/revoke")
	return server.Run(ctx, server.New(cfg.ListenAddr, logger, handler), cfg.ShutdownTimeout, logger)
}

func every(ctx context.Context, d time.Duration, f func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f()
		}
	}
}
