import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import {
  GuardianRealtimeClient,
  GuardianSseClient,
  type AlertEnvelope,
  type DeviceSummary,
  type ExtensionEventPayload,
  type RealtimeConnectionStatus,
  type RealtimeEvent,
  type UnlockRequest,
  type UsageUpdatedPayload,
} from '@yueguard/api-client';
import { useM3Snackbar } from '@yueguard/m3';
import { useNavigate } from 'react-router-dom';
import { useAppAuth } from './AppAuthContext.tsx';

export type GuardianStreamTransport = 'ws' | 'sse';

export interface GuardianStreamLike {
  connect(): void;
  disconnect(): void;
  getStatus(): RealtimeConnectionStatus;
  onAny(listener: (event: RealtimeEvent) => void): () => void;
  onStatus(listener: (status: RealtimeConnectionStatus) => void): () => void;
}

export type GuardianStreamFactory = (opts: {
  transport: GuardianStreamTransport;
  baseUrl: string;
  groupId: string;
  getToken: () => string | null;
}) => GuardianStreamLike;

export interface GuardianRealtimeContextValue {
  connectionStatus: RealtimeConnectionStatus;
  transport: GuardianStreamTransport;
  switchTransport: (next: GuardianStreamTransport) => void;
  devices: DeviceSummary[];
  alerts: AlertEnvelope[];
  unlockRequests: UnlockRequest[];
  extensionEvents: ExtensionEventPayload[];
  unacknowledgedCount: number;
  pendingUnlockCount: number;
  lastUsageUpdate: UsageUpdatedPayload | null;
  loadingInitial: boolean;
  refreshFleet: () => Promise<void>;
  refreshAlerts: () => Promise<void>;
  refreshUnlockRequests: () => Promise<void>;
  acknowledgeAlert: (alertId: string) => Promise<void>;
  acknowledgeAllAlerts: () => Promise<void>;
  decideUnlockRequest: (
    requestId: string,
    decision: 'approve' | 'deny',
    grantedSec?: number,
    note?: string,
    overrideHardBlock?: boolean,
  ) => Promise<void>;
  subscribe: (listener: (event: RealtimeEvent) => void) => () => void;
}

const GuardianRealtimeContext = createContext<GuardianRealtimeContextValue | null>(null);

function defaultStreamFactory(opts: {
  transport: GuardianStreamTransport;
  baseUrl: string;
  groupId: string;
  getToken: () => string | null;
}): GuardianStreamLike {
  if (opts.transport === 'sse') {
    return new GuardianSseClient({
      baseUrl: opts.baseUrl,
      groupId: opts.groupId,
      getToken: opts.getToken,
    });
  }
  return new GuardianRealtimeClient({
    baseUrl: opts.baseUrl,
    groupId: opts.groupId,
    getToken: opts.getToken,
  });
}

function getAlertKey(a: AlertEnvelope): string {
  return a.alert_id || a.id;
}

function mergeAlerts(existing: AlertEnvelope[], incoming: AlertEnvelope[]): AlertEnvelope[] {
  const byKey = new Map<string, AlertEnvelope>();
  for (const item of existing) {
    byKey.set(getAlertKey(item), item);
  }
  for (const item of incoming) {
    byKey.set(getAlertKey(item), item);
  }
  return Array.from(byKey.values()).sort(
    (a, b) => Date.parse(b.occurred_at) - Date.parse(a.occurred_at),
  );
}

function upsertUnlockRequest(list: UnlockRequest[], item: UnlockRequest): UnlockRequest[] {
  const idx = list.findIndex((x) => x.id === item.id);
  const next = idx >= 0 ? list.map((x, i) => (i === idx ? item : x)) : [item, ...list];
  return next.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
}

export const DEFAULT_WS_RECONNECT_FALLBACK_MS = 1200;
export const DEFAULT_WS_OPEN_TIMEOUT_MS = 4000;

export interface GuardianRealtimeProviderProps {
  createStream?: GuardianStreamFactory;
  wsReconnectFallbackMs?: number;
  wsInitialOpenTimeoutMs?: number;
  children: React.ReactNode;
}

export function GuardianRealtimeProvider({
  createStream,
  wsReconnectFallbackMs = DEFAULT_WS_RECONNECT_FALLBACK_MS,
  wsInitialOpenTimeoutMs = DEFAULT_WS_OPEN_TIMEOUT_MS,
  children,
}: GuardianRealtimeProviderProps) {
  const { client, status: authStatus, group } = useAppAuth();
  const { showSnackbar } = useM3Snackbar();
  const navigate = useNavigate();

  const [transport, setTransport] = useState<GuardianStreamTransport>('ws');
  const [connectionStatus, setConnectionStatus] = useState<RealtimeConnectionStatus>('idle');
  const [devices, setDevices] = useState<DeviceSummary[]>([]);
  const [alerts, setAlerts] = useState<AlertEnvelope[]>([]);
  const [unlockRequests, setUnlockRequests] = useState<UnlockRequest[]>([]);
  const [extensionEvents, setExtensionEvents] = useState<ExtensionEventPayload[]>([]);
  const [unacknowledgedCount, setUnacknowledgedCount] = useState(0);
  const [pendingUnlockCount, setPendingUnlockCount] = useState(0);
  const [lastUsageUpdate, setLastUsageUpdate] = useState<UsageUpdatedPayload | null>(null);
  const [loadingInitial, setLoadingInitial] = useState(true);

  const devicesRef = useRef<DeviceSummary[]>([]);
  const alertsRef = useRef<AlertEnvelope[]>([]);
  const unlockRequestsRef = useRef<UnlockRequest[]>([]);

  const applyDevices = useCallback((next: DeviceSummary[]) => {
    devicesRef.current = next;
    setDevices(next);
  }, []);

  const applyAlerts = useCallback((next: AlertEnvelope[]) => {
    alertsRef.current = next;
    setAlerts(next);
  }, []);

  const applyUnlockRequests = useCallback((next: UnlockRequest[]) => {
    unlockRequestsRef.current = next;
    setUnlockRequests(next);
  }, []);

  const listenersRef = useRef(new Set<(event: RealtimeEvent) => void>());
  const seenAlertIdsRef = useRef(new Set<string>());
  const snackbarRef = useRef(showSnackbar);
  snackbarRef.current = showSnackbar;
  const navigateRef = useRef(navigate);
  navigateRef.current = navigate;
  const createStreamRef = useRef(createStream ?? defaultStreamFactory);
  createStreamRef.current = createStream ?? defaultStreamFactory;

  const groupId = group?.id ?? '';

  const refreshFleet = useCallback(async () => {
    if (!groupId || authStatus !== 'authenticated') return;
    const res = await client.listGroupDevices(groupId);
    applyDevices(res.devices ?? []);
  }, [applyDevices, authStatus, client, groupId]);

  const refreshAlerts = useCallback(async () => {
    if (!groupId || authStatus !== 'authenticated') return;
    const res = await client.listGroupAlerts(groupId, { limit: 100 });
    const list = res.alerts ?? [];
    for (const a of list) {
      seenAlertIdsRef.current.add(getAlertKey(a));
    }
    const merged = mergeAlerts(alertsRef.current, list);
    applyAlerts(merged);
    setUnacknowledgedCount(res.unacknowledged_count ?? list.filter((a) => !a.acknowledged_at).length);
  }, [applyAlerts, authStatus, client, groupId]);

  const refreshUnlockRequests = useCallback(async () => {
    if (!groupId || authStatus !== 'authenticated') return;
    const res = await client.listGroupUnlockRequests(groupId, { limit: 100 });
    const list = res.unlock_requests ?? [];
    applyUnlockRequests(list);
    setPendingUnlockCount(list.filter((r) => r.status === 'pending').length);
  }, [applyUnlockRequests, authStatus, client, groupId]);

  useEffect(() => {
    if (authStatus !== 'authenticated' || !groupId) {
      applyDevices([]);
      applyAlerts([]);
      applyUnlockRequests([]);
      setExtensionEvents([]);
      setUnacknowledgedCount(0);
      setPendingUnlockCount(0);
      setConnectionStatus('idle');
      setLoadingInitial(false);
      seenAlertIdsRef.current.clear();
      return;
    }

    let cancelled = false;
    setLoadingInitial(true);
    Promise.allSettled([refreshFleet(), refreshAlerts(), refreshUnlockRequests()]).finally(() => {
      if (!cancelled) setLoadingInitial(false);
    });

    return () => {
      cancelled = true;
    };
  }, [
    applyAlerts,
    applyDevices,
    applyUnlockRequests,
    authStatus,
    groupId,
    refreshAlerts,
    refreshFleet,
    refreshUnlockRequests,
  ]);

  // Manage single active stream (WS primary, bounded automatic SSE fallback if WS fails to open).
  useEffect(() => {
    if (authStatus !== 'authenticated' || !groupId) {
      return;
    }

    const stream = createStreamRef.current({
      transport,
      baseUrl: client.baseUrl,
      groupId,
      getToken: () => client.getAccessToken(),
    });

    let disposed = false;
    let wsOpenedOnce = false;
    let fellBackToSse = false;
    let reconnectFallbackTimer: ReturnType<typeof setTimeout> | null = null;
    let initialOpenTimer: ReturnType<typeof setTimeout> | null = null;

    const clearFallbackTimers = () => {
      if (reconnectFallbackTimer !== null) {
        clearTimeout(reconnectFallbackTimer);
        reconnectFallbackTimer = null;
      }
      if (initialOpenTimer !== null) {
        clearTimeout(initialOpenTimer);
        initialOpenTimer = null;
      }
    };

    const switchToSse = () => {
      if (disposed || fellBackToSse || wsOpenedOnce || transport !== 'ws') return;
      if (typeof globalThis.EventSource === 'undefined') return;
      fellBackToSse = true;
      clearFallbackTimers();
      // Disconnect WS cleanly before switching so WS and SSE NEVER run concurrently.
      stream.disconnect();
      setTransport('sse');
    };

    if (transport === 'ws' && typeof globalThis.EventSource !== 'undefined') {
      initialOpenTimer = setTimeout(() => {
        initialOpenTimer = null;
        switchToSse();
      }, wsInitialOpenTimeoutMs);
    }

    const unsubStatus = stream.onStatus((nextStatus) => {
      if (disposed) return;
      setConnectionStatus(nextStatus);
      if (nextStatus === 'open') {
        wsOpenedOnce = true;
        clearFallbackTimers();
      } else if (transport === 'ws' && !wsOpenedOnce) {
        if (nextStatus === 'closed') {
          switchToSse();
        } else if (nextStatus === 'reconnecting' && reconnectFallbackTimer === null) {
          if (typeof globalThis.EventSource !== 'undefined') {
            reconnectFallbackTimer = setTimeout(() => {
              reconnectFallbackTimer = null;
              switchToSse();
            }, wsReconnectFallbackMs);
          }
        }
      }
    });

    const unsubEvent = stream.onAny((event) => {
      if (disposed) return;
      switch (event.type) {
        case 'snapshot': {
          applyDevices(event.payload.devices ?? []);
          setUnacknowledgedCount(event.payload.unacknowledged_alerts ?? 0);
          setPendingUnlockCount(event.payload.pending_unlock_requests ?? 0);
          break;
        }
        case 'device.presence_changed': {
          const p = event.payload;
          const prevDevices = devicesRef.current;
          const exists = prevDevices.some((d) => d.id === p.device_id);
          if (!exists) {
            void refreshFleet();
          } else {
            applyDevices(
              prevDevices.map((d) => {
                if (d.id !== p.device_id) return d;
                return {
                  ...d,
                  presence_state: p.to_state,
                  last_seen_at: p.changed_at || d.last_seen_at,
                  standby_since:
                    p.to_state === 'STANDBY' ? (p.standby_since ?? p.changed_at) : null,
                  resume_at: p.to_state === 'PAUSED' ? (d.resume_at ?? null) : null,
                };
              }),
            );
          }
          break;
        }
        case 'alert.created': {
          const alert = event.payload;
          const key = getAlertKey(alert);
          const isNew = !seenAlertIdsRef.current.has(key);
          seenAlertIdsRef.current.add(key);
          applyAlerts(mergeAlerts(alertsRef.current, [alert]));
          if (isNew && !alert.acknowledged_at) {
            setUnacknowledgedCount((c) => c + 1);
            const urgentTypes = new Set([
              'device.interrupted_killed',
              'device.offline_timeout',
              'device.permission_revoked',
              'tamper.auth_failed',
              'tamper.clock_skew',
              'app_usage.soft_block_bypassed',
            ]);
            if (
              alert.severity === 'critical' ||
              alert.severity === 'warning' ||
              urgentTypes.has(alert.alert_type)
            ) {
              snackbarRef.current({
                message: `${alert.title}: ${alert.message}`,
                tone: alert.severity === 'critical' ? 'error' : 'warning',
                actionLabel: 'Alerts',
                onAction: () => navigateRef.current('/guardian/alerts'),
              });
            }
          }
          break;
        }
        case 'alert.acknowledged': {
          const p = event.payload;
          if (p.acknowledged_all || p.ack_all) {
            applyAlerts(
              alertsRef.current.map((a) =>
                a.acknowledged_at
                  ? a
                  : {
                      ...a,
                      acknowledged_at: p.acknowledged_at,
                      acknowledged_by: p.acknowledged_by,
                    },
              ),
            );
            setUnacknowledgedCount(0);
          } else if (p.alert_id) {
            const prevAlerts = alertsRef.current;
            const wasUnacked = prevAlerts.some(
              (a) => getAlertKey(a) === p.alert_id && !a.acknowledged_at,
            );
            applyAlerts(
              prevAlerts.map((a) => {
                if (getAlertKey(a) !== p.alert_id) return a;
                return {
                  ...a,
                  acknowledged_at: p.acknowledged_at,
                  acknowledged_by: p.acknowledged_by,
                };
              }),
            );
            if (wasUnacked) {
              setUnacknowledgedCount((c) => Math.max(0, c - 1));
            }
          }
          break;
        }
        case 'unlock_request.created': {
          const req = event.payload.unlock_request;
          if (req) {
            const prevReqs = unlockRequestsRef.current;
            const existedPending = prevReqs.some(
              (x) => x.id === req.id && x.status === 'pending',
            );
            applyUnlockRequests(upsertUnlockRequest(prevReqs, req));
            if (!existedPending && req.status === 'pending') {
              setPendingUnlockCount((c) => c + 1);
            }
            snackbarRef.current({
              message: `Extra-time request for ${req.package_id} (${Math.round(req.requested_sec / 60)}m)`,
              tone: 'warning',
              actionLabel: 'Review',
              onAction: () => navigateRef.current('/guardian/alerts'),
            });
          }
          break;
        }
        case 'unlock_request.resolved': {
          const req = event.payload.unlock_request;
          if (req) {
            const prevReqs = unlockRequestsRef.current;
            const wasPending = prevReqs.some(
              (x) => x.id === req.id && x.status === 'pending',
            );
            applyUnlockRequests(upsertUnlockRequest(prevReqs, req));
            if (wasPending && req.status !== 'pending') {
              setPendingUnlockCount((c) => Math.max(0, c - 1));
            }
            if (typeof event.payload.policy_version === 'number') {
              const pv = event.payload.policy_version;
              applyDevices(
                devicesRef.current.map((d) =>
                  d.id === req.device_id ? { ...d, policy_version: pv } : d,
                ),
              );
            }
          }
          break;
        }
        case 'policy.synced': {
          const p = event.payload;
          applyDevices(
            devicesRef.current.map((d) =>
              d.id === p.device_id
                ? { ...d, policy_version: Math.max(d.policy_version, p.policy_version) }
                : d,
            ),
          );
          break;
        }
        case 'usage.updated': {
          setLastUsageUpdate(event.payload);
          break;
        }
        case 'extension.event': {
          setExtensionEvents((prev) => [event.payload, ...prev].slice(0, 50));
          break;
        }
      }

      for (const fn of listenersRef.current) {
        try {
          fn(event);
        } catch {
          // Isolate listener errors.
        }
      }
    });

    stream.connect();

    return () => {
      disposed = true;
      clearFallbackTimers();
      unsubEvent();
      unsubStatus();
      stream.disconnect();
    };
  }, [
    applyAlerts,
    applyDevices,
    applyUnlockRequests,
    authStatus,
    client,
    groupId,
    refreshFleet,
    transport,
    wsInitialOpenTimeoutMs,
    wsReconnectFallbackMs,
  ]);

  const acknowledgeAlert = useCallback(
    async (alertId: string) => {
      const updated = await client.ackAlert(alertId);
      const prevAlerts = alertsRef.current;
      const wasUnacked = prevAlerts.some(
        (a) => getAlertKey(a) === alertId && !a.acknowledged_at,
      );
      applyAlerts(prevAlerts.map((a) => (getAlertKey(a) === alertId ? updated : a)));
      if (wasUnacked) {
        setUnacknowledgedCount((c) => Math.max(0, c - 1));
      }
    },
    [applyAlerts, client],
  );

  const acknowledgeAllAlerts = useCallback(async () => {
    if (!groupId) return;
    await client.ackAllGroupAlerts(groupId);
    const nowIso = new Date().toISOString();
    applyAlerts(
      alertsRef.current.map((a) => (a.acknowledged_at ? a : { ...a, acknowledged_at: nowIso })),
    );
    setUnacknowledgedCount(0);
  }, [applyAlerts, client, groupId]);

  const decideUnlockRequest = useCallback(
    async (
      requestId: string,
      decision: 'approve' | 'deny',
      grantedSec?: number,
      note?: string,
      overrideHardBlock?: boolean,
    ) => {
      const res = await client.decideUnlockRequest(requestId, {
        decision,
        granted_sec: decision === 'approve' ? grantedSec : undefined,
        override_hard_block: overrideHardBlock,
        note: note?.trim() || undefined,
      });
      const prevReqs = unlockRequestsRef.current;
      const wasPending = prevReqs.some((x) => x.id === requestId && x.status === 'pending');
      applyUnlockRequests(upsertUnlockRequest(prevReqs, res.unlock_request));
      if (wasPending && res.unlock_request.status !== 'pending') {
        setPendingUnlockCount((c) => Math.max(0, c - 1));
      }
      if (typeof res.policy_version === 'number') {
        applyDevices(
          devicesRef.current.map((d) =>
            d.id === res.unlock_request.device_id
              ? { ...d, policy_version: res.policy_version }
              : d,
          ),
        );
      }
    },
    [applyDevices, applyUnlockRequests, client],
  );

  const subscribe = useCallback((listener: (event: RealtimeEvent) => void) => {
    listenersRef.current.add(listener);
    return () => {
      listenersRef.current.delete(listener);
    };
  }, []);

  const switchTransport = useCallback((next: GuardianStreamTransport) => {
    setTransport(next);
  }, []);

  const value = useMemo<GuardianRealtimeContextValue>(
    () => ({
      connectionStatus,
      transport,
      switchTransport,
      devices,
      alerts,
      unlockRequests,
      extensionEvents,
      unacknowledgedCount,
      pendingUnlockCount,
      lastUsageUpdate,
      loadingInitial,
      refreshFleet,
      refreshAlerts,
      refreshUnlockRequests,
      acknowledgeAlert,
      acknowledgeAllAlerts,
      decideUnlockRequest,
      subscribe,
    }),
    [
      connectionStatus,
      transport,
      switchTransport,
      devices,
      alerts,
      unlockRequests,
      extensionEvents,
      unacknowledgedCount,
      pendingUnlockCount,
      lastUsageUpdate,
      loadingInitial,
      refreshFleet,
      refreshAlerts,
      refreshUnlockRequests,
      acknowledgeAlert,
      acknowledgeAllAlerts,
      decideUnlockRequest,
      subscribe,
    ],
  );

  return (
    <GuardianRealtimeContext.Provider value={value}>{children}</GuardianRealtimeContext.Provider>
  );
}

export function useGuardianRealtime(): GuardianRealtimeContextValue {
  const ctx = useContext(GuardianRealtimeContext);
  if (!ctx) {
    throw new Error('useGuardianRealtime must be used inside GuardianRealtimeProvider');
  }
  return ctx;
}
