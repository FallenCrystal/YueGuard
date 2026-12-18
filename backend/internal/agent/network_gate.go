package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// GateState enumerates the hard 3-state client NetworkGate.
type GateState string

const (
	GateActiveOnline    GateState = "ACTIVE_ONLINE"
	GatePreStandbyFlush GateState = "PRE_STANDBY_FLUSH"
	GateStandbySilent   GateState = "STANDBY_SILENT"
)

// ErrStandbyNetworkBlocked is returned synchronously whenever outbound network I/O is attempted during STANDBY_SILENT.
var ErrStandbyNetworkBlocked = errors.New("outbound network access blocked while in STANDBY_SILENT")

// NetworkGate enforces strictly zero network traffic during STANDBY_SILENT across all HTTP, WS, and TCP dials.
// Lock-order invariant: NetworkGate.mu is a leaf lock and NEVER calls back into AgentRuntime.mu.
type NetworkGate struct {
	mu           sync.RWMutex
	state        GateState
	activeCtx    context.Context
	activeCancel context.CancelFunc
	onlineCtx    context.Context
	onlineCancel context.CancelFunc

	baseDialer *net.Dialer
	transport  *http.Transport
	httpClient *http.Client
	wsDialer   *websocket.Dialer

	networkRequestsSent    atomic.Int64
	wsFramesSent           atomic.Int64
	standbyBlockedAttempts atomic.Int64
}

// NewNetworkGate creates a NetworkGate starting in ACTIVE_ONLINE with OS TCP keepalives disabled (KeepAlive: -1).
func NewNetworkGate() *NetworkGate {
	ctx, cancel := context.WithCancel(context.Background())
	onCtx, onCancel := context.WithCancel(context.Background())
	g := &NetworkGate{
		state:        GateActiveOnline,
		activeCtx:    ctx,
		activeCancel: cancel,
		onlineCtx:    onCtx,
		onlineCancel: onCancel,
		baseDialer: &net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: -1, // Strictly disable OS TCP keepalive probes!
		},
	}
	g.transport = &http.Transport{
		DialContext:           g.dialContext,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   4,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	g.httpClient = &http.Client{
		Transport: &gatedRoundTripper{gate: g, base: g.transport},
	}
	g.wsDialer = &websocket.Dialer{
		NetDialContext:   g.dialContext,
		HandshakeTimeout: 5 * time.Second,
	}
	return g
}

// State returns the current NetworkGate state.
func (g *NetworkGate) State() GateState {
	g.mu.RLock()
	st := g.state
	g.mu.RUnlock()
	return st
}

// ActiveContext returns a context that is immediately cancelled upon entering STANDBY_SILENT.
func (g *NetworkGate) ActiveContext() context.Context {
	g.mu.RLock()
	ctx := g.activeCtx
	g.mu.RUnlock()
	return ctx
}

// OnlineContext returns a context that is immediately cancelled upon leaving ACTIVE_ONLINE
// (on either BeginPreStandbyFlush or EnterStandbySilent).
func (g *NetworkGate) OnlineContext() context.Context {
	g.mu.RLock()
	ctx := g.onlineCtx
	g.mu.RUnlock()
	return ctx
}

func (g *NetworkGate) snapshotStateAndCtx() (GateState, context.Context, context.Context) {
	g.mu.RLock()
	st := g.state
	actCtx := g.activeCtx
	onCtx := g.onlineCtx
	g.mu.RUnlock()
	return st, actCtx, onCtx
}

// NetworkRequestsSent returns total allowed outbound HTTP requests sent through the gate.
func (g *NetworkGate) NetworkRequestsSent() int64 { return g.networkRequestsSent.Load() }

// WSFramesSent returns total allowed outbound WS text frames sent through the gate.
func (g *NetworkGate) WSFramesSent() int64 { return g.wsFramesSent.Load() }

// StandbyBlockedAttempts returns total network attempts synchronously rejected during STANDBY_SILENT.
func (g *NetworkGate) StandbyBlockedAttempts() int64 { return g.standbyBlockedAttempts.Load() }

// RequireActive fails synchronously with ErrStandbyNetworkBlocked (and increments standbyBlockedAttempts)
// when the gate is in STANDBY_SILENT.
func (g *NetworkGate) RequireActive() error {
	if g.State() == GateStandbySilent {
		g.standbyBlockedAttempts.Add(1)
		return ErrStandbyNetworkBlocked
	}
	return nil
}

// BeginPreStandbyFlush transitions ACTIVE_ONLINE -> PRE_STANDBY_FLUSH and cancels onlineCtx
// (aborting in-flight WS dials and background syncs while keeping activeCtx alive for pre-standby flush).
// Returns alreadyStandby=true if already in STANDBY_SILENT.
func (g *NetworkGate) BeginPreStandbyFlush() (alreadyStandby bool) {
	g.mu.Lock()
	if g.state == GateStandbySilent {
		g.mu.Unlock()
		return true
	}
	g.state = GatePreStandbyFlush
	cancelOnline := g.onlineCancel
	g.onlineCtx, g.onlineCancel = context.WithCancel(context.Background())
	g.onlineCancel()
	g.mu.Unlock()
	if cancelOnline != nil {
		cancelOnline()
	}
	return false
}

// EnterStandbySilent atomically enters STANDBY_SILENT, cancels activeCtx & onlineCtx, and tears down ALL idle TCP sockets.
func (g *NetworkGate) EnterStandbySilent() {
	g.mu.Lock()
	g.state = GateStandbySilent
	cancel := g.activeCancel
	cancelOnline := g.onlineCancel
	g.activeCtx, g.activeCancel = context.WithCancel(context.Background())
	g.activeCancel() // Ensure ActiveContext() is already cancelled while STANDBY_SILENT!
	g.onlineCtx, g.onlineCancel = context.WithCancel(context.Background())
	g.onlineCancel()
	g.mu.Unlock()

	if cancelOnline != nil {
		cancelOnline()
	}
	if cancel != nil {
		cancel()
	}
	g.transport.CloseIdleConnections()
}

// WakeToActive transitions STANDBY_SILENT / PRE_STANDBY_FLUSH -> ACTIVE_ONLINE with fresh activeCtx & onlineCtx.
func (g *NetworkGate) WakeToActive() {
	g.mu.Lock()
	g.state = GateActiveOnline
	g.activeCtx, g.activeCancel = context.WithCancel(context.Background())
	g.onlineCtx, g.onlineCancel = context.WithCancel(context.Background())
	g.mu.Unlock()
}

// Close cancels active contexts and closes idle connections cleanly on shutdown.
func (g *NetworkGate) Close() {
	g.mu.Lock()
	cancel := g.activeCancel
	cancelOnline := g.onlineCancel
	g.mu.Unlock()
	if cancelOnline != nil {
		cancelOnline()
	}
	if cancel != nil {
		cancel()
	}
	g.transport.CloseIdleConnections()
}

// DoHTTP executes an HTTP request through the gated transport.
// Captures (state, activeCtx) atomically under a single RLock and unconditionally binds activeCtx
// (for both ACTIVE_ONLINE and PRE_STANDBY_FLUSH) so EnterStandbySilent() aborts ALL in-flight HTTP calls immediately.
func (g *NetworkGate) DoHTTP(ctx context.Context, req *http.Request) (*http.Response, error) {
	st, actCtx, _ := g.snapshotStateAndCtx()
	if st == GateStandbySilent {
		g.standbyBlockedAttempts.Add(1)
		return nil, ErrStandbyNetworkBlocked
	}
	if ctx == nil {
		ctx = context.Background()
	}
	mergedCtx, cancel := mergeContext(ctx, actCtx)
	defer cancel()
	req = req.WithContext(mergedCtx)
	return g.httpClient.Do(req)
}

// DialWS dials the Device WebSocket strictly when ACTIVE_ONLINE.
// Captures (state, onlineCtx) atomically under a single RLock so BeginPreStandbyFlush()/EnterStandbySilent()
// immediately cancel any in-flight WS dial.
func (g *NetworkGate) DialWS(ctx context.Context, urlStr string, hdr http.Header) (*websocket.Conn, *http.Response, error) {
	st, _, onCtx := g.snapshotStateAndCtx()
	if st == GateStandbySilent {
		g.standbyBlockedAttempts.Add(1)
		return nil, nil, ErrStandbyNetworkBlocked
	}
	if st != GateActiveOnline {
		return nil, nil, ErrStandbyNetworkBlocked
	}
	if ctx == nil {
		ctx = context.Background()
	}
	mergedCtx, cancel := mergeContext(ctx, onCtx)
	defer cancel()
	return g.wsDialer.DialContext(mergedCtx, urlStr, hdr)
}

// AllowWSFrame checks whether an outbound WS text frame is permitted and increments wsFramesSent on allow.
func (g *NetworkGate) AllowWSFrame(allowPreStandby bool) error {
	st := g.State()
	if st == GateStandbySilent {
		g.standbyBlockedAttempts.Add(1)
		return ErrStandbyNetworkBlocked
	}
	if st == GatePreStandbyFlush && !allowPreStandby {
		return ErrStandbyNetworkBlocked
	}
	g.wsFramesSent.Add(1)
	return nil
}

func (g *NetworkGate) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if g.State() == GateStandbySilent {
		g.standbyBlockedAttempts.Add(1)
		return nil, ErrStandbyNetworkBlocked
	}
	return g.baseDialer.DialContext(ctx, network, address)
}

type gatedRoundTripper struct {
	gate *NetworkGate
	base http.RoundTripper
}

func (rt *gatedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.gate.State() == GateStandbySilent {
		rt.gate.standbyBlockedAttempts.Add(1)
		return nil, ErrStandbyNetworkBlocked
	}
	rt.gate.networkRequestsSent.Add(1)
	return rt.base.RoundTrip(req)
}

func mergeContext(parent, secondary context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(secondary, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}
