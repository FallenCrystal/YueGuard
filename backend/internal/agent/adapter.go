package agent

import (
	"context"

	"github.com/fallencrystal/yueguard/internal/modules/appusage/eval"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

// AppSwitchEvent represents an event-driven OS foreground transition.
type AppSwitchEvent struct {
	PackageID   string `json:"package_id"`
	DisplayName string `json:"display_name"`
	Category    string `json:"category"`
	AdvanceSec  int64  `json:"advance_sec"`
}

// StandbyEnterResult summarizes PRE_STANDBY_FLUSH -> STANDBY_SILENT completion.
type StandbyEnterResult struct {
	NetworkGateState   GateState `json:"network_gate_state"`
	StandbyAckReceived bool      `json:"standby_ack_received"`
}

// StandbyWakeResult summarizes STANDBY_SILENT -> ACTIVE_ONLINE wake sync.
type StandbyWakeResult struct {
	NetworkGateState GateState              `json:"network_gate_state"`
	PolicyVersion    int64                  `json:"policy_version"`
	WSConnected      bool                   `json:"ws_connected"`
	PresenceState    protocol.PresenceState `json:"presence_state"`
}

// PermissionsUpdate updates OS permission flags on the adapter.
type PermissionsUpdate struct {
	UsageStats    *bool `json:"usage_stats"`
	Overlay       *bool `json:"overlay"`
	Accessibility *bool `json:"accessibility"`
}

// PermissionsResult returns current OS permission state and presence transition result.
type PermissionsResult struct {
	Permissions        protocol.DevicePermissions `json:"permissions"`
	MissingPermissions []string                   `json:"missing_permissions"`
	PresenceState      protocol.PresenceState     `json:"presence_state"`
}

// DeviceMonitorAdapter defines the strictly event-driven OS/control hook seam (zero busy-polling).
type DeviceMonitorAdapter interface {
	OnAppSwitch(ctx context.Context, ev AppSwitchEvent) (eval.EvalResult, error)
	OnStandbyEnter(ctx context.Context, reason string, skipDebounce bool) (StandbyEnterResult, error)
	OnStandbyWake(ctx context.Context) (StandbyWakeResult, error)
	OnPermissionsChanged(ctx context.Context, upd PermissionsUpdate) (PermissionsResult, error)
}

// ControlAdapter drives AgentRuntime via genuine event callbacks (never bypassing NetworkGate or local enforcer).
type ControlAdapter struct {
	rt *AgentRuntime
}

func NewControlAdapter(rt *AgentRuntime) *ControlAdapter {
	return &ControlAdapter{rt: rt}
}

func (a *ControlAdapter) OnAppSwitch(ctx context.Context, ev AppSwitchEvent) (eval.EvalResult, error) {
	return a.rt.HandleAppSwitch(ctx, ev)
}

func (a *ControlAdapter) OnStandbyEnter(ctx context.Context, reason string, skipDebounce bool) (StandbyEnterResult, error) {
	return a.rt.EnterStandby(ctx, reason, skipDebounce)
}

func (a *ControlAdapter) OnStandbyWake(ctx context.Context) (StandbyWakeResult, error) {
	return a.rt.WakeFromStandby(ctx)
}

func (a *ControlAdapter) OnPermissionsChanged(ctx context.Context, upd PermissionsUpdate) (PermissionsResult, error) {
	return a.rt.UpdatePermissions(ctx, upd)
}
