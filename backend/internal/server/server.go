package server

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/fallencrystal/yueguard/internal/admin"
	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/pairing"
	"github.com/fallencrystal/yueguard/internal/policy"
	"github.com/fallencrystal/yueguard/internal/presence"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/realtime"
	"github.com/fallencrystal/yueguard/internal/store"
	"github.com/fallencrystal/yueguard/internal/telemetry"
	"github.com/fallencrystal/yueguard/internal/webui"
)

const ServerVersion = "1.0.0"

// Option customizes Server construction (useful for tests with custom clocks or sub-second timers).
type Option func(*serverOptions)

type serverOptions struct {
	clock        func() time.Time
	logger       *slog.Logger
	presenceOpts []presence.ManagerOption
	realtimeOpts []realtime.HubOption
}

func WithClock(fn func() time.Time) Option {
	return func(o *serverOptions) {
		if fn != nil {
			o.clock = fn
		}
	}
}

func WithLogger(l *slog.Logger) Option {
	return func(o *serverOptions) {
		if l != nil {
			o.logger = l
		}
	}
}

func WithPresenceOptions(opts ...presence.ManagerOption) Option {
	return func(o *serverOptions) {
		o.presenceOpts = append(o.presenceOpts, opts...)
	}
}

func WithRealtimeOptions(opts ...realtime.HubOption) Option {
	return func(o *serverOptions) {
		o.realtimeOpts = append(o.realtimeOpts, opts...)
	}
}

// Server is the YueGuard modular monolith composition root.
type Server struct {
	cfg        config.Config
	store      store.Store
	logger     *slog.Logger
	clock      func() time.Time
	startedAt  time.Time

	authMW     *auth.Middleware
	authSvc    *auth.Service
	registry   *modules.Registry
	metrics    *admin.Metrics
	realtime   *realtime.Hub
	alerts     *modules.CompositeAlertDispatcher
	policySvc  *policy.Service
	telemetry  *telemetry.Service
	pairingSvc *pairing.Service
	presence   *presence.Manager

	apiMux     *http.ServeMux
	rootMux    *http.ServeMux
	handler    http.Handler
	closeOnce  sync.Once
}

// New constructs and wires the complete YueGuard Core Kernel server, registers any built-in
// GuardModules from modules_init.go, runs bootstrap admin seeding, and recovers persisted presence timers.
func New(ctx context.Context, cfg config.Config, st store.Store, opts ...Option) (*Server, error) {
	so := &serverOptions{
		clock:  func() time.Time { return time.Now().UTC() },
		logger: slog.Default(),
	}
	for _, opt := range opts {
		opt(so)
	}

	startedAt := so.clock().UTC()
	metrics := admin.NewMetrics()
	authMW := auth.NewMiddleware(st, cfg.JWTSecret, so.clock)
	reg := modules.NewRegistry(st, so.clock)

	snapProvider := &snapshotAdapter{
		store:    st,
		registry: reg,
	}
	rtHub := realtime.NewHub(snapProvider, metrics, so.clock, so.realtimeOpts...)
	alertDisp := modules.NewCompositeAlertDispatcher(st, rtHub, cfg.WebhookURL, so.logger, so.clock)

	polSvc := policy.NewService(st, reg, nil, metrics, so.clock)
	authSvc := auth.NewService(cfg, st, alertDisp, polSvc, so.clock)
	telSvc := telemetry.NewService(cfg, st, reg, alertDisp, metrics, so.logger, so.clock)
	telSvc.SetRealtime(rtHub)
	pairSvc := pairing.NewService(cfg, st, so.clock)
	presMgr := presence.NewManager(
		cfg, st, reg, polSvc, telSvc, alertDisp, rtHub, metrics, so.logger, so.clock, so.presenceOpts...,
	)

	// Wire policy -> presence active-only WS push (0 bytes on STANDBY!).
	polSvc.SetPusher(presMgr)

	s := &Server{
		cfg:        cfg,
		store:      st,
		logger:     so.logger,
		clock:      so.clock,
		startedAt:  startedAt,
		authMW:     authMW,
		authSvc:    authSvc,
		registry:   reg,
		metrics:    metrics,
		realtime:   rtHub,
		alerts:     alertDisp,
		policySvc:  polSvc,
		telemetry:  telSvc,
		pairingSvc: pairSvc,
		presence:   presMgr,
		apiMux:     http.NewServeMux(),
		rootMux:    http.NewServeMux(),
	}

	s.mountCoreRoutes()

	// Register compile-time built-in GuardModules (empty in M1; M2 registers app_usage in modules_init.go).
	for _, mod := range builtinModules() {
		if err := s.RegisterModule(ctx, mod); err != nil {
			s.Close()
			return nil, err
		}
	}

	if err := authSvc.BootstrapAdminIfConfigured(ctx); err != nil {
		s.Close()
		return nil, err
	}
	if err := presMgr.Start(ctx); err != nil {
		s.Close()
		return nil, err
	}

	s.handler = recoveryAndLoggingMiddleware(s.logger, s.rootMux)
	return s, nil
}

func (s *Server) mountCoreRoutes() {
	// Method-qualified API mux (43 core routes + M2+ module routes).
	s.apiMux.HandleFunc("GET /api/v1/health", s.handleHealthz)
	auth.NewHandlers(s.authSvc, s.authMW).RegisterRoutes(s.apiMux)
	pairing.NewHandlers(s.pairingSvc, s.authMW).RegisterRoutes(s.apiMux)
	presence.NewHandlers(s.presence, s.authMW, s.authSvc).RegisterRoutes(s.apiMux)
	policy.NewHandlers(s.policySvc, s.authMW).RegisterRoutes(s.apiMux)
	telemetry.NewHandler(s.telemetry, s.authMW).RegisterRoutes(s.apiMux)
	modules.NewAlertHandlers(s.store, s.authMW, s.realtime, s.clock).RegisterRoutes(s.apiMux)
	modules.NewHandlers(s.registry, s.store, s.authMW, s.alerts, s.realtime, s.metrics, s.clock).RegisterRoutes(s.apiMux)
	realtime.NewHandlers(s.realtime, s.authMW).RegisterRoutes(s.apiMux)
	admin.NewHandlers(s.store, s.authMW, s.registry, s.metrics, s.presence, s.presence, s.startedAt, s.clock).RegisterRoutes(s.apiMux)

	// Method-less root mux (guaranteed zero Go 1.24 ServeMux pattern conflicts!).
	s.rootMux.HandleFunc("/healthz", s.handleRootHealthz)
	s.rootMux.Handle("/api/", corsMiddleware(wrapAPIMux(s.apiMux)))
	s.rootMux.Handle("/admin", webui.AdminHandler())
	s.rootMux.Handle("/admin/", webui.AdminHandler())
	s.rootMux.Handle("/", webui.AppHandler())
}

// RegisterModule plugs in a compile-time GuardModule (migrations, registry, and routes)
// with zero edits to any Core package (used by M2 app_usage and extproof).
func (s *Server) RegisterModule(ctx context.Context, mod modules.GuardModule) error {
	if err := s.registry.Register(mod); err != nil {
		return err
	}
	if err := mod.Migrate(ctx, s.store.DB()); err != nil {
		return err
	}
	mod.RegisterRoutes(s.apiMux, s.moduleDeps())
	return nil
}

func (s *Server) moduleDeps() modules.ModuleDeps {
	return modules.ModuleDeps{
		DB:                   s.store.DB(),
		Store:                s.store,
		Auth:                 s.authMW,
		Alerts:               s.alerts,
		Realtime:             s.realtime,
		Policy:               s.policySvc,
		Metrics:              s.metrics,
		Clock:                s.clock,
		Logger:                    s.logger,
		RegisterOverviewHook:      s.registry.RegisterOverviewHook,
		RegisterGroupOverviewHook: s.registry.RegisterGroupOverviewHook,
	}
}

// Handler returns the root http.Handler for http.Server or httptest.NewServer.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Registry exposes the ModuleRegistry for tests and inspection.
func (s *Server) Registry() *modules.Registry { return s.registry }

// Metrics exposes the atomic Metrics tracker.
func (s *Server) Metrics() *admin.Metrics { return s.metrics }

// Presence exposes the Presence Manager.
func (s *Server) Presence() *presence.Manager { return s.presence }

// Realtime exposes the Realtime Hub.
func (s *Server) Realtime() *realtime.Hub { return s.realtime }

// Alerts exposes the AlertDispatcher.
func (s *Server) Alerts() modules.AlertDispatcher { return s.alerts }

// Close stops all background presence timers, realtime streams, and webhook workers cleanly.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		if s.presence != nil {
			s.presence.Shutdown()
		}
		if s.realtime != nil {
			s.realtime.Close()
		}
		if s.alerts != nil {
			s.alerts.Close()
		}
	})
}

func (s *Server) handleRootHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		protocol.WriteError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	s.handleHealthz(w, r)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	pingCtx, cancel := context.WithTimeout(r.Context(), 1*time.Second)
	defer cancel()

	dbStatus := "ok"
	httpStatus := http.StatusOK
	overallStatus := "ok"
	if err := s.store.Ping(pingCtx); err != nil {
		dbStatus = "error"
		overallStatus = "degraded"
		httpStatus = http.StatusServiceUnavailable
	}

	modIDs, err := s.registry.ListModuleIDs(r.Context())
	if err != nil || modIDs == nil {
		modIDs = []string{}
	}

	uptimeSec := int64(s.clock().UTC().Sub(s.startedAt).Seconds())
	if uptimeSec < 0 {
		uptimeSec = 0
	}

	protocol.WriteJSON(w, httpStatus, map[string]any{
		"status":               overallStatus,
		"version":              ServerVersion,
		"uptime_sec":           uptimeSec,
		"db":                   dbStatus,
		"registered_modules":   modIDs,
		"registration_enabled": s.cfg.AllowPublicRegistration,
	})
}

// snapshotAdapter implements realtime.SnapshotProvider without creating cycles.
type snapshotAdapter struct {
	store    store.Store
	registry *modules.Registry
}

func (a *snapshotAdapter) GetGroupSnapshot(ctx context.Context, groupID string) (protocol.SnapshotPayload, error) {
	rows, err := a.store.ListGroupDevices(ctx, groupID)
	if err != nil {
		return protocol.SnapshotPayload{Devices: []protocol.DeviceSummary{}}, err
	}
	devs := make([]protocol.DeviceSummary, 0, len(rows))
	for _, r := range rows {
		devs = append(devs, pairing.ToDeviceSummary(r))
	}
	unack, err := a.store.CountUnacknowledgedGroupAlerts(ctx, groupID)
	if err != nil {
		return protocol.SnapshotPayload{Devices: devs}, err
	}
	pending := 0
	if a.registry != nil {
		if n, err := a.registry.QueryGroupOverviewHook(ctx, "pending_unlock_requests", groupID); err == nil {
			pending = n
		}
	}
	return protocol.SnapshotPayload{
		Devices:               devs,
		UnacknowledgedAlerts:  unack,
		PendingUnlockRequests: pending,
	}, nil
}

func (a *snapshotAdapter) GetAdminSnapshot(ctx context.Context) (protocol.SnapshotPayload, error) {
	rows, err := a.store.ListAllFleetDevices(ctx)
	if err != nil {
		return protocol.SnapshotPayload{Devices: []protocol.DeviceSummary{}}, err
	}
	devs := make([]protocol.DeviceSummary, 0, len(rows))
	for _, r := range rows {
		devs = append(devs, pairing.ToDeviceSummary(r.DeviceWithPresence))
	}
	overview, err := a.store.GetOverviewCounts(ctx)
	unack := 0
	if err == nil && overview != nil {
		unack = overview.UnacknowledgedAlerts
	}
	pending := 0
	if a.registry != nil {
		if n, err := a.registry.QueryOverviewHook(ctx, "pending_unlock_requests"); err == nil {
			pending = n
		}
	}
	return protocol.SnapshotPayload{
		Devices:               devs,
		UnacknowledgedAlerts:  unack,
		PendingUnlockRequests: pending,
	}, nil
}
