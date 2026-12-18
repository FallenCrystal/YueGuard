package realtime

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

// Metrics is a narrow interface wired to admin.Metrics for active WS counts.
type Metrics interface {
	IncActiveWSGuardians()
	DecActiveWSGuardians()
	IncActiveWSAdmins()
	DecActiveWSAdmins()
}

// SnapshotProvider supplies the initial snapshot delivered immediately on WS/SSE connect.
type SnapshotProvider interface {
	GetGroupSnapshot(ctx context.Context, groupID string) (protocol.SnapshotPayload, error)
	GetAdminSnapshot(ctx context.Context) (protocol.SnapshotPayload, error)
}

type subKind int

const (
	subGuardianWS subKind = iota
	subGuardianSSE
	subAdminWS
)

type serializedEvent struct {
	eventType string
	jsonBytes []byte
}

type subscriber struct {
	kind      subKind
	groupID   string
	ch        chan serializedEvent // NEVER closed; eviction uses closed channel + sync.Once!
	closed    chan struct{}
	closeOnce sync.Once
}

func (s *subscriber) evict() {
	s.closeOnce.Do(func() {
		close(s.closed)
	})
}

// Hub manages tenant-isolated Guardian WS/SSE subscribers and global Admin WS subscribers.
type Hub struct {
	mu           sync.RWMutex
	groupSubs    map[string]map[*subscriber]struct{}
	adminSubs    map[*subscriber]struct{}
	activeWSG    atomic.Int64
	activeWSA    atomic.Int64
	activeSSEG   atomic.Int64
	metrics      Metrics
	snapshots    SnapshotProvider
	sseKeepalive time.Duration
	wsPingPeriod time.Duration
	subBufSize   int
	clock        func() time.Time
}

// HubOption customizes Hub intervals/buffer sizes (useful in tests).
type HubOption func(*Hub)

func WithSSEKeepalive(d time.Duration) HubOption {
	return func(h *Hub) {
		if d > 0 {
			h.sseKeepalive = d
		}
	}
}

func WithWSPingPeriod(d time.Duration) HubOption {
	return func(h *Hub) {
		if d > 0 {
			h.wsPingPeriod = d
		}
	}
}

func WithSubBufferSize(n int) HubOption {
	return func(h *Hub) {
		if n > 0 {
			h.subBufSize = n
		}
	}
}

// NewHub constructs a Realtime Hub.
func NewHub(snapshots SnapshotProvider, metrics Metrics, clock func() time.Time, opts ...HubOption) *Hub {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	h := &Hub{
		groupSubs:    make(map[string]map[*subscriber]struct{}),
		adminSubs:    make(map[*subscriber]struct{}),
		metrics:      metrics,
		snapshots:    snapshots,
		sseKeepalive: 25 * time.Second,
		wsPingPeriod: 30 * time.Second,
		subBufSize:   256,
		clock:        clock,
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// SetSnapshotProvider wires snapshots post-construction if needed.
func (h *Hub) SetSnapshotProvider(sp SnapshotProvider) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.snapshots = sp
}

func (h *Hub) snapshotProvider() SnapshotProvider {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.snapshots
}

func (h *Hub) registerGroupSub(kind subKind, groupID string) *subscriber {
	sub := &subscriber{
		kind:    kind,
		groupID: groupID,
		ch:      make(chan serializedEvent, h.subBufSize),
		closed:  make(chan struct{}),
	}
	h.mu.Lock()
	set, ok := h.groupSubs[groupID]
	if !ok {
		set = make(map[*subscriber]struct{})
		h.groupSubs[groupID] = set
	}
	set[sub] = struct{}{}
	h.mu.Unlock()

	if kind == subGuardianWS {
		h.activeWSG.Add(1)
		if h.metrics != nil {
			h.metrics.IncActiveWSGuardians()
		}
	} else if kind == subGuardianSSE {
		h.activeSSEG.Add(1)
	}
	return sub
}

func (h *Hub) registerAdminSub() *subscriber {
	sub := &subscriber{
		kind:   subAdminWS,
		ch:     make(chan serializedEvent, h.subBufSize),
		closed: make(chan struct{}),
	}
	h.mu.Lock()
	h.adminSubs[sub] = struct{}{}
	h.mu.Unlock()

	h.activeWSA.Add(1)
	if h.metrics != nil {
		h.metrics.IncActiveWSAdmins()
	}
	return sub
}

func (h *Hub) unregister(sub *subscriber) {
	if sub == nil {
		return
	}
	var removed bool
	h.mu.Lock()
	switch sub.kind {
	case subGuardianWS, subGuardianSSE:
		if set, ok := h.groupSubs[sub.groupID]; ok {
			if _, exists := set[sub]; exists {
				delete(set, sub)
				removed = true
				if len(set) == 0 {
					delete(h.groupSubs, sub.groupID)
				}
			}
		}
	case subAdminWS:
		if _, exists := h.adminSubs[sub]; exists {
			delete(h.adminSubs, sub)
			removed = true
		}
	}
	h.mu.Unlock()

	sub.evict()

	if removed {
		switch sub.kind {
		case subGuardianWS:
			h.activeWSG.Add(-1)
			if h.metrics != nil {
				h.metrics.DecActiveWSGuardians()
			}
		case subGuardianSSE:
			h.activeSSEG.Add(-1)
		case subAdminWS:
			h.activeWSA.Add(-1)
			if h.metrics != nil {
				h.metrics.DecActiveWSAdmins()
			}
		}
	}
}

// Close evicts all active WS/SSE subscribers cleanly during server shutdown.
func (h *Hub) Close() {
	h.mu.RLock()
	subs := make([]*subscriber, 0, len(h.adminSubs)+len(h.groupSubs))
	for _, set := range h.groupSubs {
		for s := range set {
			subs = append(subs, s)
		}
	}
	for s := range h.adminSubs {
		subs = append(subs, s)
	}
	h.mu.RUnlock()

	for _, s := range subs {
		s.evict()
	}
}

// ActiveWSGuardians returns the current number of active Guardian WS connections.
func (h *Hub) ActiveWSGuardians() int64 { return h.activeWSG.Load() }

// ActiveWSAdmins returns the current number of active Admin WS connections.
func (h *Hub) ActiveWSAdmins() int64 { return h.activeWSA.Load() }

// ActiveSSEGuardians returns the current number of active Guardian SSE connections.
func (h *Hub) ActiveSSEGuardians() int64 { return h.activeSSEG.Load() }

func (h *Hub) marshalEvent(groupID, eventType string, payload any) (serializedEvent, bool) {
	ev := protocol.RealtimeEvent{
		Type:      eventType,
		GroupID:   groupID,
		Timestamp: h.clock().UTC(),
		Payload:   payload,
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return serializedEvent{}, false
	}
	return serializedEvent{
		eventType: eventType,
		jsonBytes: raw,
	}, true
}

func deliverNonBlocking(sub *subscriber, msg serializedEvent) {
	select {
	case <-sub.closed:
		return
	default:
	}
	select {
	case sub.ch <- msg:
	default:
		// Slow consumer: evict immediately without blocking the broadcaster.
		sub.evict()
	}
}

// BroadcastGroup sends an event strictly to Guardian WS/SSE subscribers of groupID.
func (h *Hub) BroadcastGroup(groupID string, eventType string, payload any) {
	if groupID == "" {
		return
	}
	msg, ok := h.marshalEvent(groupID, eventType, payload)
	if !ok {
		return
	}
	h.mu.RLock()
	for sub := range h.groupSubs[groupID] {
		deliverNonBlocking(sub, msg)
	}
	h.mu.RUnlock()
}

// BroadcastAdmin sends an event strictly to Admin WS subscribers.
func (h *Hub) BroadcastAdmin(eventType string, payload any) {
	msg, ok := h.marshalEvent("", eventType, payload)
	if !ok {
		return
	}
	h.mu.RLock()
	for sub := range h.adminSubs {
		deliverNonBlocking(sub, msg)
	}
	h.mu.RUnlock()
}

// BroadcastGroupAndAdmin marshals once and fans out to groupID Guardians AND Admin WS subscribers.
func (h *Hub) BroadcastGroupAndAdmin(groupID string, eventType string, payload any) {
	msg, ok := h.marshalEvent(groupID, eventType, payload)
	if !ok {
		return
	}
	h.mu.RLock()
	if groupID != "" {
		for sub := range h.groupSubs[groupID] {
			deliverNonBlocking(sub, msg)
		}
	}
	for sub := range h.adminSubs {
		deliverNonBlocking(sub, msg)
	}
	h.mu.RUnlock()
}
