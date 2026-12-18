import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  ALL_PRESENCE_STATES,
  type DeviceDetail,
  type FleetDeviceInspectorItem,
  type PresenceState,
} from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Chip,
  M3DataTable,
  M3Dialog,
  M3Divider,
  M3SideSheet,
  M3StatusPill,
  M3TextField,
  useM3Snackbar,
  type M3Column,
} from '@yueguard/m3';
import { useAdminAuth } from '../context/AdminAuthContext.tsx';
import { useAdminRealtime } from '../context/AdminRealtimeContext.tsx';
import {
  extractErrorMessage,
  formatRelativeTime,
  formatTimestamp,
} from '../utils/format.ts';

export function FleetPage(): React.JSX.Element {
  const { client, group } = useAdminAuth();
  const { subscribe } = useAdminRealtime();
  const { showSnackbar } = useM3Snackbar();
  const [searchParams, setSearchParams] = useSearchParams();

  const initialStateParam = searchParams.get('state');
  const validInitialState = ALL_PRESENCE_STATES.includes(
    initialStateParam as PresenceState,
  )
    ? (initialStateParam as PresenceState)
    : 'ALL';

  const [devices, setDevices] = useState<FleetDeviceInspectorItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [stateFilter, setStateFilter] = useState<PresenceState | 'ALL'>(validInitialState);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<DeviceDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [revokedDeviceIds, setRevokedDeviceIds] = useState<Set<string>>(() => new Set());
  const [revokeDialogOpen, setRevokeDialogOpen] = useState(false);
  const [revoking, setRevoking] = useState(false);

  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadFleet = useCallback(async () => {
    try {
      setErrorMsg(null);
      const res = await client.getAdminFleet();
      setDevices(res.devices);
    } catch (err) {
      setErrorMsg(extractErrorMessage(err, 'Failed to load fleet devices'));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadFleet();
  }, [loadFleet]);

  useEffect(() => {
    const param = searchParams.get('state');
    if (param && ALL_PRESENCE_STATES.includes(param as PresenceState)) {
      setStateFilter(param as PresenceState);
    } else if (!param) {
      setStateFilter('ALL');
    }
  }, [searchParams]);

  // Live WS updates
  useEffect(() => {
    return subscribe((event) => {
      if (event.type === 'device.presence_changed') {
        const { device_id, to_state, changed_at, standby_since } = event.payload;
        setDevices((prev) =>
          prev.map((d) => {
            if (d.id !== device_id) return d;
            return {
              ...d,
              presence_state: to_state,
              standby_since: to_state === 'STANDBY' ? (standby_since ?? changed_at) : null,
              last_seen_at: changed_at,
              ws_connected: to_state === 'ACTIVE',
            };
          }),
        );

        // Fetch full inspector fields (active_conn_id, interruption_count, newly paired devices)
        if (debounceRef.current) clearTimeout(debounceRef.current);
        debounceRef.current = setTimeout(() => {
          void client
            .getAdminFleet()
            .then((res) => setDevices(res.devices))
            .catch(() => {});
        }, 250);
      } else if (event.type === 'policy.synced') {
        const { device_id, policy_version } = event.payload;
        setDevices((prev) =>
          prev.map((d) =>
            d.id === device_id ? { ...d, policy_version } : d,
          ),
        );
      }
    });
  }, [subscribe, client]);

  useEffect(() => {
    return () => {
      if (debounceRef.current) clearTimeout(debounceRef.current);
    };
  }, []);

  const countsByState = useMemo(() => {
    const map: Record<PresenceState, number> = {
      ACTIVE: 0,
      STANDBY: 0,
      DISCONNECT_GRACE: 0,
      INTERRUPTED_KILLED: 0,
      OFFLINE_TIMEOUT: 0,
      PERMISSION_REVOKED: 0,
      PAUSED: 0,
      UNPAIRED: 0,
    };
    for (const d of devices) {
      if (typeof map[d.presence_state] === 'number') {
        map[d.presence_state] += 1;
      }
    }
    return map;
  }, [devices]);

  const filteredDevices = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return devices.filter((d) => {
      if (stateFilter !== 'ALL' && d.presence_state !== stateFilter) {
        return false;
      }
      if (!q) return true;
      return (
        (d.device_name || d.name).toLowerCase().includes(q) ||
        d.id.toLowerCase().includes(q) ||
        (d.group_name ?? d.group_id).toLowerCase().includes(q) ||
        d.platform.toLowerCase().includes(q)
      );
    });
  }, [devices, stateFilter, searchQuery]);

  const selectedDevice = useMemo(
    () => devices.find((d) => d.id === selectedDeviceId) ?? null,
    [devices, selectedDeviceId],
  );

  const selectedDeviceIdRef = useRef<string | null>(null);
  selectedDeviceIdRef.current = selectedDeviceId;

  const isSelectedOwnGroup = Boolean(
    selectedDevice && group && selectedDevice.group_id === group.id,
  );

  // Fetch full DeviceDetail (including revoked_at) for own-group devices without issuing 403s on cross-group devices
  useEffect(() => {
    if (!selectedDeviceId || !isSelectedOwnGroup) {
      setSelectedDetail(null);
      setDetailLoading(false);
      return;
    }

    let cancelled = false;
    setSelectedDetail((prev) => (prev && prev.id === selectedDeviceId ? prev : null));
    setDetailLoading(true);
    void client
      .getDevice(selectedDeviceId)
      .then((detail) => {
        if (cancelled || selectedDeviceIdRef.current !== selectedDeviceId) return;
        setSelectedDetail(detail);
      })
      .catch(() => {
        if (cancelled || selectedDeviceIdRef.current !== selectedDeviceId) return;
        setSelectedDetail((prev) => (prev && prev.id === selectedDeviceId ? prev : null));
      })
      .finally(() => {
        if (!cancelled && selectedDeviceIdRef.current === selectedDeviceId) {
          setDetailLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [client, selectedDeviceId, isSelectedOwnGroup, selectedDevice?.presence_state]);

  const matchingDetail =
    selectedDetail && selectedDevice && selectedDetail.id === selectedDevice.id
      ? selectedDetail
      : null;

  const isDetailLoading = detailLoading && isSelectedOwnGroup && !matchingDetail;

  const isDeviceRevoked = selectedDevice
    ? Boolean(matchingDetail?.revoked_at) || revokedDeviceIds.has(selectedDevice.id)
    : false;

  const handleStateFilterChange = (next: PresenceState | 'ALL'): void => {
    setStateFilter(next);
    if (next === 'ALL') {
      searchParams.delete('state');
      setSearchParams(searchParams, { replace: true });
    } else {
      setSearchParams({ state: next }, { replace: true });
    }
  };

  const handleConfirmRevoke = async (): Promise<void> => {
    if (!selectedDevice) return;
    const targetId = selectedDevice.id;
    const targetName = selectedDevice.device_name || selectedDevice.name;
    const targetIsOwnGroup = Boolean(group && selectedDevice.group_id === group.id);
    setRevoking(true);
    try {
      await client.revokeAdminDevice(targetId);
      const revokedTs = new Date().toISOString();
      setRevokedDeviceIds((prev) => {
        const next = new Set(prev);
        next.add(targetId);
        return next;
      });
      setSelectedDetail((prev) =>
        prev && prev.id === targetId && selectedDeviceIdRef.current === targetId
          ? { ...prev, presence_state: 'UNPAIRED', active_conn_id: '', revoked_at: revokedTs }
          : prev,
      );
      setDevices((prev) =>
        prev.map((d) =>
          d.id === targetId
            ? {
                ...d,
                presence_state: 'UNPAIRED',
                ws_connected: false,
                active_conn_id: '',
              }
            : d,
        ),
      );
      setRevokeDialogOpen(false);
      showSnackbar({
        message: `Device token revoked for ${targetName}`,
        tone: 'default',
      });
      // Refresh authoritative detail & fleet snapshots in the background
      void client
        .getAdminFleet()
        .then((res) => setDevices(res.devices))
        .catch(() => {});
      if (targetIsOwnGroup && selectedDeviceIdRef.current === targetId) {
        void client
          .getDevice(targetId)
          .then((detail) => {
            if (selectedDeviceIdRef.current === targetId) {
              setSelectedDetail(detail);
            }
          })
          .catch(() => {});
      }
    } catch (err) {
      showSnackbar({
        message: extractErrorMessage(err, 'Failed to revoke device token'),
        tone: 'error',
      });
    } finally {
      setRevoking(false);
    }
  };

  const columns: M3Column<FleetDeviceInspectorItem>[] = [
    {
      key: 'name',
      header: 'Device',
      sortable: true,
      sortValue: (d) => d.device_name || d.name,
      render: (d) => (
        <div className="admin-cell-stack">
          <span className="admin-cell-primary">{d.device_name || d.name}</span>
          <code className="admin-mono-sub">{d.id}</code>
        </div>
      ),
    },
    {
      key: 'group',
      header: 'Guard Group',
      sortable: true,
      sortValue: (d) => d.group_name || d.group_id,
      render: (d) => (
        <div className="admin-cell-stack">
          <span>{d.group_name || d.group_id}</span>
          {d.group_name && <code className="admin-mono-sub">{d.group_id}</code>}
        </div>
      ),
    },
    {
      key: 'platform',
      header: 'Platform',
      sortable: true,
      sortValue: (d) => d.platform,
      render: (d) => (
        <span className="admin-platform-cell">
          {d.platform} <span className="admin-muted">v{d.app_version}</span>
        </span>
      ),
    },
    {
      key: 'presence_state',
      header: 'Live Presence',
      sortable: true,
      sortValue: (d) => d.presence_state,
      render: (d) => (
        <div className="admin-presence-cell">
          <M3StatusPill
            state={d.presence_state}
            size="sm"
            pulse={d.presence_state === 'ACTIVE'}
          />
          {d.ws_connected && <span className="admin-ws-tag">WS</span>}
        </div>
      ),
    },
    {
      key: 'policy_version',
      header: 'Policy',
      align: 'right',
      sortable: true,
      sortValue: (d) => d.policy_version,
      render: (d) => <code className="admin-mono-pill">v{d.policy_version}</code>,
    },
    {
      key: 'interruption_count',
      header: 'Interruptions',
      align: 'right',
      sortable: true,
      sortValue: (d) => d.interruption_count,
      render: (d) => (
        <span className={d.interruption_count > 0 ? 'admin-error-text' : ''}>
          {d.interruption_count}
        </span>
      ),
    },
    {
      key: 'last_seen_at',
      header: 'Last Seen',
      sortable: true,
      sortValue: (d) => d.last_seen_at ?? '',
      render: (d) => (
        <span title={formatTimestamp(d.last_seen_at)}>
          {formatRelativeTime(d.last_seen_at)}
        </span>
      ),
    },
    {
      key: 'actions',
      header: 'Actions',
      align: 'right',
      render: (d) => (
        <M3Button
          variant="tonal"
          size="sm"
          onClick={(ev) => {
            ev.stopPropagation();
            setSelectedDeviceId(d.id);
          }}
        >
          Inspect
        </M3Button>
      ),
    },
  ];

  return (
    <div className="admin-page">
      <div className="admin-page-header">
        <div>
          <h2 className="m3-type-title-large">Global Fleet Inspector</h2>
          <p className="m3-type-body-small">
            Inspect active connection fencing, standby timestamps, capabilities, and revoke device
            tokens.
          </p>
        </div>
        <M3Button variant="tonal" leadingIcon="refresh" onClick={() => void loadFleet()}>
          Refresh Fleet
        </M3Button>
      </div>

      {errorMsg && <M3Banner tone="error" message={errorMsg} />}

      <div className="admin-filter-stack">
        <div className="admin-search-row">
          <M3TextField
            label="Search fleet devices"
            ariaLabel="Search fleet devices"
            type="search"
            leadingIcon="search"
            placeholder="Name, device ID, group, or platform…"
            value={searchQuery}
            onChange={setSearchQuery}
          />
        </div>

        <div className="admin-chip-row" role="group" aria-label="Filter by presence state">
          <M3Chip
            variant="filter"
            selected={stateFilter === 'ALL'}
            label={`All (${devices.length})`}
            onClick={() => handleStateFilterChange('ALL')}
          />
          {ALL_PRESENCE_STATES.map((st) => (
            <M3Chip
              key={st}
              variant="filter"
              selected={stateFilter === st}
              label={`${st} (${countsByState[st]})`}
              onClick={() => handleStateFilterChange(st)}
            />
          ))}
        </div>
      </div>

      <M3DataTable
        columns={columns}
        rows={filteredDevices}
        getRowKey={(d) => d.id}
        loading={loading}
        selectedRowKey={selectedDeviceId}
        onRowClick={(d) => setSelectedDeviceId(d.id)}
        ariaLabel="Fleet devices table"
        emptyTitle="No devices match your filters"
        emptyDescription="Pair a guarded device or clear active search/state filters to inspect the fleet."
      />

      {/* Live-Synced Device Inspector SideSheet */}
      <M3SideSheet
        open={Boolean(selectedDevice)}
        onClose={() => {
          if (!revokeDialogOpen && !revoking) {
            setSelectedDeviceId(null);
          }
        }}
        title={selectedDevice?.device_name || selectedDevice?.name || 'Device Inspector'}
        subtitle={selectedDevice?.id}
        footer={
          selectedDevice && (
            <M3Button
              variant="filled"
              tone="error"
              leadingIcon="link_off"
              disabled={isDeviceRevoked}
              onClick={() => setRevokeDialogOpen(true)}
            >
              Revoke Device Token
            </M3Button>
          )
        }
      >
        {selectedDevice && (
          <div className="admin-inspector">
            <div className="admin-inspector__status-row">
              <M3StatusPill
                state={selectedDevice.presence_state}
                pulse={selectedDevice.presence_state === 'ACTIVE'}
              />
              <M3StatusPill
                size="sm"
                tone={selectedDevice.ws_connected ? 'active' : 'neutral'}
                label={selectedDevice.ws_connected ? 'WS Connected' : 'WS Disconnected'}
              />
              <M3StatusPill
                size="sm"
                tone={
                  isDeviceRevoked
                    ? 'interrupted'
                    : isDetailLoading
                      ? 'neutral'
                      : 'active'
                }
                icon={isDeviceRevoked ? 'link_off' : isDetailLoading ? undefined : 'verified_user'}
                label={
                  isDeviceRevoked
                    ? 'Token: Revoked'
                    : isDetailLoading
                      ? 'Token: Checking…'
                      : 'Token: Active'
                }
              />
            </div>

            <dl className="admin-kv-list">
              <div className="admin-kv-row">
                <dt>Token Status</dt>
                <dd>
                  {isDeviceRevoked
                    ? matchingDetail?.revoked_at
                      ? `Revoked (${formatTimestamp(matchingDetail.revoked_at)})`
                      : 'Revoked'
                    : isDetailLoading
                      ? 'Checking…'
                      : 'Active'}
                </dd>
              </div>
              <div className="admin-kv-row">
                <dt>Guard Group</dt>
                <dd>{selectedDevice.group_name || selectedDevice.group_id}</dd>
              </div>
              <div className="admin-kv-row">
                <dt>Platform / Version</dt>
                <dd>
                  {selectedDevice.platform} v{selectedDevice.app_version}
                </dd>
              </div>
              <div className="admin-kv-row">
                <dt>Active Connection ID</dt>
                <dd>
                  <code className="admin-mono-pill">
                    {selectedDevice.active_conn_id || '—'}
                  </code>
                </dd>
              </div>
              <div className="admin-kv-row">
                <dt>Policy Version</dt>
                <dd>
                  <code className="admin-mono-pill">v{selectedDevice.policy_version}</code>
                </dd>
              </div>
              <div className="admin-kv-row">
                <dt>Standby Since</dt>
                <dd>{formatTimestamp(selectedDevice.standby_since)}</dd>
              </div>
              <div className="admin-kv-row">
                <dt>Last Seen</dt>
                <dd>{formatTimestamp(selectedDevice.last_seen_at)}</dd>
              </div>
              <div className="admin-kv-row">
                <dt>Interruption Count</dt>
                <dd>{selectedDevice.interruption_count}</dd>
              </div>
              <div className="admin-kv-row">
                <dt>Paired At</dt>
                <dd>{formatTimestamp(selectedDevice.created_at)}</dd>
              </div>
            </dl>

            <M3Divider />

            <div className="admin-inspector__section">
              <h3 className="m3-type-title-small">Negotiated Capabilities</h3>
              <div className="admin-chip-row">
                {selectedDevice.capabilities.length === 0 ? (
                  <span className="m3-type-body-small">None reported</span>
                ) : (
                  selectedDevice.capabilities.map((cap) => (
                    <M3Chip key={cap} variant="assist" label={cap} />
                  ))
                )}
              </div>
            </div>

            <div className="admin-inspector__section">
              <h3 className="m3-type-title-small">OS Guard Permissions</h3>
              {selectedDevice.permissions ? (
                <div className="admin-chip-row">
                  <M3StatusPill
                    size="sm"
                    tone={selectedDevice.permissions.usage_stats ? 'active' : 'warning'}
                    icon={selectedDevice.permissions.usage_stats ? 'check_circle' : 'warning'}
                    label={`Usage Stats: ${selectedDevice.permissions.usage_stats ? 'OK' : 'Missing'}`}
                  />
                  <M3StatusPill
                    size="sm"
                    tone={selectedDevice.permissions.overlay ? 'active' : 'warning'}
                    icon={selectedDevice.permissions.overlay ? 'check_circle' : 'warning'}
                    label={`Overlay: ${selectedDevice.permissions.overlay ? 'OK' : 'Missing'}`}
                  />
                  <M3StatusPill
                    size="sm"
                    tone={selectedDevice.permissions.accessibility ? 'active' : 'warning'}
                    icon={selectedDevice.permissions.accessibility ? 'check_circle' : 'warning'}
                    label={`Accessibility: ${selectedDevice.permissions.accessibility ? 'OK' : 'Missing'}`}
                  />
                </div>
              ) : (
                <span className="m3-type-body-small">Permissions not yet reported</span>
              )}
            </div>
          </div>
        )}
      </M3SideSheet>

      {/* Confirm Revoke Dialog */}
      <M3Dialog
        open={revokeDialogOpen && Boolean(selectedDevice)}
        closeOnBackdrop={!revoking}
        closeOnEscape={!revoking}
        onClose={() => {
          if (!revoking) setRevokeDialogOpen(false);
        }}
        icon="gpp_bad"
        title="Revoke Device Token?"
        description={`Revoking "${selectedDevice?.device_name || selectedDevice?.name || ''}" permanently invalidates its device_token, closes any live WebSocket with close code 4003 (DEVICE_UNPAIRED), and sets its presence state to UNPAIRED.`}
        actions={
          <>
            <M3Button
              variant="text"
              disabled={revoking}
              onClick={() => setRevokeDialogOpen(false)}
            >
              Cancel
            </M3Button>
            <M3Button
              variant="filled"
              tone="error"
              loading={revoking}
              onClick={() => void handleConfirmRevoke()}
            >
              Confirm Revoke
            </M3Button>
          </>
        }
      />
    </div>
  );
}
