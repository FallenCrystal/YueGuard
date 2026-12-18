import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import {
  DeviceWsClient,
  WS_CLOSE_CODES,
  YueGuardApiError,
  isYueGuardApiError,
  type AppGroup,
  type AppInventoryItem,
  type DevicePermissions,
  type DeviceServerMessage,
  type PolicyBundle,
  type PresenceState,
  type ProtocolConfig,
  type RealtimeConnectionStatus,
  type TelemetryEnvelope,
  type TemporaryGrant,
  type YueGuardApiClient,
} from '@yueguard/api-client';
import { useM3Snackbar } from '@yueguard/m3';
import {
  GUARDED_STATE_STORAGE_KEY,
  NetworkGateController,
  StandbyNetworkBlockedError,
  isStandbyNetworkBlockedError,
  type NetworkGateState,
} from '../api/clients.ts';
import {
  evaluateAppUsagePolicy,
  type EvaluationResult,
} from '../guarded/evaluator.ts';
import {
  MAX_PIN_FAILURES_BEFORE_LOCKOUT,
  PIN_LOCKOUT_DURATIONS_SEC,
  evaluateOfflinePinAttempt,
  inferPinLockoutLevelFromRetrySec,
} from '../guarded/offlinePin.ts';
import {
  isOfflineCodeRedeemed,
  markOfflineCodeRedeemed,
  verifyOfflineUnlockCode,
} from '../guarded/offlineUnlock.ts';
import { generateId, getDeviceTimezoneOffsetMin, todayLocalDateString } from '../utils/format.ts';

export const GUARDED_CAPABILITIES: readonly string[] = [
  'core.presence.v1',
  'core.standby_zero_net.v1',
  'core.policy.v1',
  'core.telemetry.v1',
  'app_usage.recording.v1',
  'app_usage.quota.v1',
  'app_usage.schedule.v1',
  'app_usage.unlock_request.v1',
] as const;

export const DEFAULT_SIMULATED_APPS: readonly AppInventoryItem[] = [
  { package_id: 'com.demo.game', display_name: 'Space Quest', category: 'games', is_system_app: false, version_name: '2.4.0' },
  { package_id: 'com.demo.video', display_name: 'TubeStream', category: 'video', is_system_app: false, version_name: '5.1.2' },
  { package_id: 'com.demo.social', display_name: 'ChatWave', category: 'social', is_system_app: false, version_name: '3.0.1' },
  { package_id: 'com.demo.study', display_name: 'MathLab', category: 'education', is_system_app: false, version_name: '1.8.0' },
  { package_id: 'com.yueguard.android', display_name: 'YueGuard', category: 'system', is_system_app: true, version_name: '1.0.0' },
] as const;

const DEFAULT_PROTOCOL_CONFIG: ProtocolConfig = {
  heartbeat_interval_sec: 60,
  heartbeat_timeout_sec: 135,
  grace_window_sec: 10,
  batch_flush_interval_sec: 300,
  batch_max_events: 20,
  standby_debounce_ms: 2000,
  standby_flush_timeout_ms: 2000,
};

export interface DeviceWsLike {
  connect(): void;
  disconnect(code?: number, reason?: string): void;
  quiesceForStandby(): void;
  getStatus(): RealtimeConnectionStatus;
  sendHello(msg: {
    protocol_version?: number;
    connection_id: string;
    app_version?: string;
    platform?: string;
    capabilities?: string[];
    policy_version: number;
    timezone_offset_min: number;
    device_wall_time?: string;
    monotonic_uptime_ms?: number;
    permissions?: DevicePermissions;
  }): boolean;
  sendPing(seq: number): boolean;
  sendTelemetryBatch(msg: {
    batch_id: string;
    device_wall_time?: string;
    events: TelemetryEnvelope[];
  }): boolean;
  sendStateTransition(msg: {
    state_seq: number;
    to_state: 'STANDBY' | 'ACTIVE' | 'PERMISSION_REVOKED';
    reason?: string;
    missing_permissions?: string[];
    client_ts?: string;
  }): boolean;
  sendClientTerminating(msg?: { reason?: string; client_ts?: string }): boolean;
  sendPolicyAck(policyVersion: number): boolean;
  onAny(listener: (msg: DeviceServerMessage) => void): () => void;
  onClose(listener: (code: number, reason: string) => void): () => void;
  onStatus(listener: (status: RealtimeConnectionStatus) => void): () => void;
}

export type DeviceWsFactory = (opts: {
  baseUrl: string;
  getDeviceToken: () => string | null;
}) => DeviceWsLike;

export interface PersistedGuardedState {
  deviceId: string;
  deviceName: string;
  platform: 'web' | 'android' | 'linux' | 'ios' | 'sim';
  deviceToken: string;
  offlineUnlockSecret: string;
  policyBundle: PolicyBundle | null;
  policyEtag: string;
  appGroups: AppGroup[];
  installedApps: AppInventoryItem[];
  usageDate: string;
  dailyUsedByAppSec: Record<string, number>;
  cooldownUntilByRuleMs: Record<string, number>;
  firedWarnings: Record<string, boolean>;
  outbox: TelemetryEnvelope[];
  localGrants: TemporaryGrant[];
  permissions: DevicePermissions;
  networkGateState: 'ACTIVE_ONLINE' | 'STANDBY_SILENT';
  presenceState: PresenceState;
  pinFailedAttempts: number;
  pinLockoutLevel: number;
  pinLockedUntilMs: number | null;
}

function createEmptyPersistedState(): PersistedGuardedState {
  return {
    deviceId: '',
    deviceName: '',
    platform: 'web',
    deviceToken: '',
    offlineUnlockSecret: '',
    policyBundle: null,
    policyEtag: '',
    appGroups: [],
    installedApps: [...DEFAULT_SIMULATED_APPS],
    usageDate: todayLocalDateString(),
    dailyUsedByAppSec: {},
    cooldownUntilByRuleMs: {},
    firedWarnings: {},
    outbox: [],
    localGrants: [],
    permissions: { usage_stats: true, overlay: true, accessibility: true },
    networkGateState: 'ACTIVE_ONLINE',
    presenceState: 'UNPAIRED',
    pinFailedAttempts: 0,
    pinLockoutLevel: 0,
    pinLockedUntilMs: null,
  };
}

function loadPersistedGuardedState(): PersistedGuardedState {
  try {
    const raw = globalThis.localStorage?.getItem(GUARDED_STATE_STORAGE_KEY);
    if (!raw) return createEmptyPersistedState();
    const parsed = JSON.parse(raw) as Partial<PersistedGuardedState>;
    const today = todayLocalDateString();
    const sameDay = parsed.usageDate === today;
    const restoredGateState: 'ACTIVE_ONLINE' | 'STANDBY_SILENT' =
      parsed.networkGateState === 'STANDBY_SILENT' || parsed.presenceState === 'STANDBY'
        ? 'STANDBY_SILENT'
        : 'ACTIVE_ONLINE';
    const restoredPresence: PresenceState =
      parsed.deviceToken
        ? restoredGateState === 'STANDBY_SILENT'
          ? 'STANDBY'
          : (parsed.presenceState ?? 'ACTIVE')
        : 'UNPAIRED';
    return {
      ...createEmptyPersistedState(),
      ...parsed,
      installedApps:
        Array.isArray(parsed.installedApps) && parsed.installedApps.length > 0
          ? parsed.installedApps
          : [...DEFAULT_SIMULATED_APPS],
      usageDate: today,
      dailyUsedByAppSec: sameDay && parsed.dailyUsedByAppSec ? parsed.dailyUsedByAppSec : {},
      firedWarnings: sameDay && parsed.firedWarnings ? parsed.firedWarnings : {},
      outbox: Array.isArray(parsed.outbox) ? parsed.outbox : [],
      localGrants: Array.isArray(parsed.localGrants) ? parsed.localGrants : [],
      appGroups: Array.isArray(parsed.appGroups) ? parsed.appGroups : [],
      permissions: parsed.permissions ?? { usage_stats: true, overlay: true, accessibility: true },
      networkGateState: restoredGateState,
      presenceState: restoredPresence,
      pinFailedAttempts:
        typeof parsed.pinFailedAttempts === 'number' && Number.isFinite(parsed.pinFailedAttempts)
          ? Math.max(0, Math.floor(parsed.pinFailedAttempts))
          : 0,
      pinLockoutLevel:
        typeof parsed.pinLockoutLevel === 'number' && Number.isFinite(parsed.pinLockoutLevel)
          ? Math.max(0, Math.floor(parsed.pinLockoutLevel))
          : 0,
      pinLockedUntilMs:
        typeof parsed.pinLockedUntilMs === 'number' && Number.isFinite(parsed.pinLockedUntilMs)
          ? parsed.pinLockedUntilMs
          : null,
    };
  } catch {
    return createEmptyPersistedState();
  }
}

function savePersistedGuardedState(state: PersistedGuardedState): void {
  try {
    globalThis.localStorage?.setItem(GUARDED_STATE_STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Ignore storage error.
  }
}

function clearPersistedGuardedState(): void {
  try {
    globalThis.localStorage?.removeItem(GUARDED_STATE_STORAGE_KEY);
  } catch {
    // Ignore storage error.
  }
}

export interface BlockShieldState {
  packageId: string;
  displayName: string;
  category: string;
  decision: 'SOFT_BLOCK' | 'HARD_BLOCK';
  ruleId: string;
  ruleType: string;
  reason: string;
}

export interface GuardedRuntimeContextValue {
  client: YueGuardApiClient;
  networkGate: NetworkGateController;
  paired: boolean;
  state: PersistedGuardedState;
  presenceState: PresenceState;
  networkGateState: NetworkGateState;
  wsStatus: RealtimeConnectionStatus;
  standbyBlockedAttempts: number;
  networkRequestsSent: number;
  wsFramesSent: number;
  serverSkewMs: number;
  protocolConfig: ProtocolConfig;
  activeAppPkg: string | null;
  activeSessionSec: number;
  lastDecision: EvaluationResult | null;
  blockShield: BlockShieldState | null;
  standbyTransitioning: boolean;
  pairDevice: (code: string, deviceName: string) => Promise<void>;
  enterStandby: (reason?: string) => Promise<{ standbyAckReceived: boolean }>;
  wakeFromStandby: () => void;
  selectApp: (packageId: string) => EvaluationResult;
  tickUsage: (seconds: number) => EvaluationResult | null;
  stopActiveApp: (terminationReason?: string) => void;
  dismissBlockShield: () => void;
  openBlockShieldForActiveApp: () => void;
  requestExtraTime: (packageId: string, requestedSec: number, reason: string) => Promise<void>;
  redeemOfflineCode: (
    code: string,
    packageId?: string,
  ) => Promise<{ ok: true; bucketMin: number } | { ok: false; message: string }>;
  bypassSoftBlock: (packageId: string) => Promise<void>;
  togglePermission: (perm: keyof DevicePermissions, enabled: boolean) => void;
  flushOutboxNow: () => Promise<void>;
  refreshPolicyConditional: () => Promise<{ notModified: boolean; version: number }>;
  verifyGuardianPin: (pin: string) => Promise<void>;
  unpairWithPin: (pin: string) => Promise<void>;
  disconnectAndResetLocal: () => void;
  simulateTerminate: (reason?: string) => void;
  evaluatePackageNow: (packageId: string) => EvaluationResult;
}

const GuardedRuntimeContext = createContext<GuardedRuntimeContextValue | null>(null);

export interface GuardedRuntimeProviderProps {
  active?: boolean;
  client: YueGuardApiClient;
  networkGate: NetworkGateController;
  onDeviceTokenChange: (token: string | null) => void;
  createDeviceWs?: DeviceWsFactory;
  children: React.ReactNode;
}

export function GuardedRuntimeProvider({
  active = true,
  client,
  networkGate,
  onDeviceTokenChange,
  createDeviceWs,
  children,
}: GuardedRuntimeProviderProps) {
  const { showSnackbar } = useM3Snackbar();
  const snackbarRef = useRef(showSnackbar);
  snackbarRef.current = showSnackbar;

  const [state, setState] = useState<PersistedGuardedState>(() => loadPersistedGuardedState());
  const stateRef = useRef(state);
  stateRef.current = state;

  // Synchronously restore persisted STANDBY_SILENT into NetworkGate BEFORE any effect mounts,
  // guaranteeing 0 WS/HTTP requests on reload during STANDBY_SILENT (G2-9b).
  const restoredGateOnceRef = useRef(false);
  if (!restoredGateOnceRef.current) {
    restoredGateOnceRef.current = true;
    if (state.deviceToken && state.networkGateState === 'STANDBY_SILENT') {
      networkGate.setState('STANDBY_SILENT');
    }
  }

  const [presenceState, setPresenceState] = useState<PresenceState>(() =>
    state.deviceToken
      ? state.networkGateState === 'STANDBY_SILENT'
        ? 'STANDBY'
        : 'ACTIVE'
      : 'UNPAIRED',
  );
  const [networkGateState, setNetworkGateState] = useState<NetworkGateState>(() =>
    networkGate.getState(),
  );
  const [standbyBlockedAttempts, setStandbyBlockedAttempts] = useState(
    () => networkGate.getSnapshot().standbyBlockedAttempts,
  );
  const [networkRequestsSent, setNetworkRequestsSent] = useState(
    () => networkGate.getSnapshot().networkRequestsSent,
  );
  const [wsFramesSent, setWsFramesSent] = useState(0);
  const [wsStatus, setWsStatus] = useState<RealtimeConnectionStatus>('idle');
  const [serverSkewMs, setServerSkewMs] = useState(0);
  const serverSkewMsRef = useRef(0);
  serverSkewMsRef.current = serverSkewMs;

  const [protocolConfig, setProtocolConfig] = useState<ProtocolConfig>(DEFAULT_PROTOCOL_CONFIG);
  const protocolConfigRef = useRef(protocolConfig);
  protocolConfigRef.current = protocolConfig;

  const [activeAppPkg, setActiveAppPkg] = useState<string | null>(null);
  const activeAppPkgRef = useRef<string | null>(null);
  activeAppPkgRef.current = activeAppPkg;

  const [activeSessionSec, setActiveSessionSec] = useState(0);
  const activeSessionSecRef = useRef(0);
  activeSessionSecRef.current = activeSessionSec;
  const activeSessionStartMsRef = useRef<number>(Date.now());

  const [lastDecision, setLastDecision] = useState<EvaluationResult | null>(null);
  const [blockShield, setBlockShield] = useState<BlockShieldState | null>(null);
  const [standbyTransitioning, setStandbyTransitioning] = useState(false);

  const activeRef = useRef(active);
  activeRef.current = active;
  const softBypassedPkgsRef = useRef(new Set<string>());
  const deviceWsRef = useRef<DeviceWsLike | null>(null);
  const deviceWsUnsubsRef = useRef<Array<() => void>>([]);
  const stateSeqRef = useRef(0);
  const pingSeqRef = useRef(0);
  const bootMsRef = useRef(Date.now());
  const heartbeatTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const batchFlushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const standbyAckWaiterRef = useRef<{
    stateSeq: number;
    resolve: (acked: boolean) => void;
  } | null>(null);
  const telemetryAckWaiterRef = useRef<{
    batchId: string;
    eventIds: Set<string>;
    resolve: () => void;
  } | null>(null);
  const pendingBatchesRef = useRef(new Map<string, Set<string>>());

  const createDeviceWsRef = useRef<DeviceWsFactory>(
    createDeviceWs ??
      ((opts) =>
        new DeviceWsClient({
          baseUrl: opts.baseUrl,
          getDeviceToken: opts.getDeviceToken,
        })),
  );
  createDeviceWsRef.current =
    createDeviceWs ??
    ((opts) =>
      new DeviceWsClient({
        baseUrl: opts.baseUrl,
        getDeviceToken: opts.getDeviceToken,
      }));

  // Keep external deviceToken ref synchronized.
  useEffect(() => {
    onDeviceTokenChange(state.deviceToken || null);
  }, [onDeviceTokenChange, state.deviceToken]);

  // Persist Guarded state on changes.
  useEffect(() => {
    if (state.deviceToken) {
      savePersistedGuardedState(state);
    }
  }, [state]);

  // Subscribe to NetworkGate snapshots.
  useEffect(() => {
    return networkGate.subscribe((snap) => {
      setNetworkGateState(snap.state);
      setStandbyBlockedAttempts(snap.standbyBlockedAttempts);
      setNetworkRequestsSent(snap.networkRequestsSent);
    });
  }, [networkGate]);

  const clearAllTimers = useCallback(() => {
    if (heartbeatTimerRef.current !== null) {
      clearTimeout(heartbeatTimerRef.current);
      heartbeatTimerRef.current = null;
    }
    if (batchFlushTimerRef.current !== null) {
      clearTimeout(batchFlushTimerRef.current);
      batchFlushTimerRef.current = null;
    }
  }, []);

  const clearDeviceWsListeners = useCallback(() => {
    const unsubs = deviceWsUnsubsRef.current;
    deviceWsUnsubsRef.current = [];
    for (const unsub of unsubs) {
      try {
        unsub();
      } catch {
        // Ignore unsubscribe error.
      }
    }
  }, []);

  const teardownDeviceWs = useCallback(
    (code = 1000, reason = 'disconnect') => {
      clearDeviceWsListeners();
      const prev = deviceWsRef.current;
      deviceWsRef.current = null;
      if (prev) {
        prev.disconnect(code, reason);
      }
    },
    [clearDeviceWsListeners],
  );

  const updateState = useCallback(
    (updater: (prev: PersistedGuardedState) => PersistedGuardedState): PersistedGuardedState => {
      const next = updater(stateRef.current);
      stateRef.current = next;
      if (next.deviceToken) {
        savePersistedGuardedState(next);
      }
      setState(next);
      return next;
    },
    [],
  );

  const buildCategoryMap = useCallback((apps: readonly AppInventoryItem[]): Record<string, string> => {
    const map: Record<string, string> = {};
    for (const a of apps) {
      map[a.package_id] = a.category;
    }
    return map;
  }, []);

  const evaluatePackageInternal = useCallback(
    (
      pkg: string,
      st: PersistedGuardedState,
      contSec: number,
    ): EvaluationResult => {
      const catMap = buildCategoryMap(st.installedApps);
      const totalUsed = Object.values(st.dailyUsedByAppSec).reduce((acc, v) => acc + v, 0);
      return evaluateAppUsagePolicy(st.policyBundle, {
        packageId: pkg,
        category: catMap[pkg] ?? 'other',
        nowUtcMs: Date.now(),
        serverSkewMs: serverSkewMsRef.current,
        timezoneOffsetMin: getDeviceTimezoneOffsetMin(),
        usedTodayByPackageSec: st.dailyUsedByAppSec,
        usedTodayTotalSec: totalUsed,
        continuousSessionSec: contSec,
        cooldownUntilByRuleMs: st.cooldownUntilByRuleMs,
        firedWarnings: st.firedWarnings,
        appGroups: st.appGroups,
        appCategoryByPackage: catMap,
        extraLocalGrants: st.localGrants,
      });
    },
    [buildCategoryMap],
  );

  const scheduleHeartbeat = useCallback(() => {
    if (heartbeatTimerRef.current !== null) {
      clearTimeout(heartbeatTimerRef.current);
      heartbeatTimerRef.current = null;
    }
    if (networkGate.getState() !== 'ACTIVE_ONLINE') return;
    const ws = deviceWsRef.current;
    if (!ws || ws.getStatus() !== 'open') return;
    const intervalMs = Math.max(1_000, (protocolConfigRef.current.heartbeat_interval_sec || 60) * 1000);
    heartbeatTimerRef.current = setTimeout(() => {
      heartbeatTimerRef.current = null;
      if (networkGate.getState() !== 'ACTIVE_ONLINE') return;
      const currentWs = deviceWsRef.current;
      if (!currentWs || currentWs.getStatus() !== 'open') return;
      pingSeqRef.current += 1;
      if (currentWs.sendPing(pingSeqRef.current)) {
        setWsFramesSent((c) => c + 1);
      }
      scheduleHeartbeat();
    }, intervalMs);
  }, [networkGate]);

  const flushOutboxOverWsOrHttp = useCallback(
    async (allowDuringPreStandby = false): Promise<void> => {
      const gateState = networkGate.getState();
      if (gateState === 'STANDBY_SILENT') {
        networkGate.recordBlockedAttempt();
        throw new StandbyNetworkBlockedError();
      }
      if (gateState === 'PRE_STANDBY_FLUSH' && !allowDuringPreStandby) {
        return;
      }

      const cur = stateRef.current;
      if (!cur.deviceId || !cur.deviceToken || cur.outbox.length === 0) return;

      const batchEvents = cur.outbox.slice(0, 50);
      const batchId = generateId('batch');
      const eventIds = new Set(batchEvents.map((e) => e.event_id));
      const ws = deviceWsRef.current;

      if (ws && ws.getStatus() === 'open') {
        pendingBatchesRef.current.set(batchId, eventIds);
        const sent = ws.sendTelemetryBatch({
          batch_id: batchId,
          device_wall_time: new Date().toISOString(),
          events: batchEvents,
        });
        if (sent) {
          setWsFramesSent((c) => c + 1);
          if (gateState === 'ACTIVE_ONLINE') {
            scheduleHeartbeat();
          }
          if (allowDuringPreStandby) {
            const timeoutMs = Math.max(
              200,
              Math.floor((protocolConfigRef.current.standby_flush_timeout_ms || 2000) / 2),
            );
            await new Promise<void>((resolve) => {
              const t = setTimeout(() => {
                if (telemetryAckWaiterRef.current?.batchId === batchId) {
                  telemetryAckWaiterRef.current = null;
                }
                resolve();
              }, timeoutMs);
              telemetryAckWaiterRef.current = {
                batchId,
                eventIds,
                resolve: () => {
                  clearTimeout(t);
                  resolve();
                },
              };
            });
          }
          return;
        }
        pendingBatchesRef.current.delete(batchId);
      }

      // HTTP fallback when active online (never called in STANDBY_SILENT due to NetworkGate).
      try {
        await client.ingestTelemetry(
          cur.deviceId,
          {
            batch_id: batchId,
            device_wall_time: new Date().toISOString(),
            events: batchEvents,
          },
          { token: cur.deviceToken },
        );
        updateState((prev) => ({
          ...prev,
          outbox: prev.outbox.filter((e) => !eventIds.has(e.event_id)),
        }));
      } catch (err) {
        if (err instanceof StandbyNetworkBlockedError) {
          throw err;
        }
        // Keep events durably buffered in outbox for retry when online.
      }
    },
    [client, networkGate, scheduleHeartbeat, updateState],
  );

  const scheduleBatchFlush = useCallback(() => {
    if (batchFlushTimerRef.current !== null) {
      clearTimeout(batchFlushTimerRef.current);
      batchFlushTimerRef.current = null;
    }
    if (networkGate.getState() !== 'ACTIVE_ONLINE') return;
    if (stateRef.current.outbox.length === 0) return;
    const delayMs = Math.max(1_000, (protocolConfigRef.current.batch_flush_interval_sec || 300) * 1000);
    batchFlushTimerRef.current = setTimeout(() => {
      batchFlushTimerRef.current = null;
      if (networkGate.getState() !== 'ACTIVE_ONLINE') return;
      void flushOutboxOverWsOrHttp(false);
    }, delayMs);
  }, [flushOutboxOverWsOrHttp, networkGate]);

  const enqueueTelemetryEvent = useCallback(
    (event: TelemetryEnvelope, urgent = false) => {
      updateState((prev) => ({
        ...prev,
        outbox: [...prev.outbox, event],
      }));
      if (networkGate.getState() !== 'ACTIVE_ONLINE') {
        return;
      }
      const maxEvents = Math.max(1, protocolConfigRef.current.batch_max_events || 20);
      if (urgent || stateRef.current.outbox.length >= maxEvents) {
        void flushOutboxOverWsOrHttp(false);
      } else {
        scheduleBatchFlush();
      }
    },
    [flushOutboxOverWsOrHttp, networkGate, scheduleBatchFlush, updateState],
  );

  const reevaluateActiveApp = useCallback(
    (nextState: PersistedGuardedState) => {
      const pkg = activeAppPkgRef.current;
      if (!pkg) return;
      const result = evaluatePackageInternal(pkg, nextState, activeSessionSecRef.current);
      setLastDecision(result);
      if (result.decision === 'ALLOW' || result.decision === 'WARN') {
        setBlockShield((cur) => (cur && cur.packageId === pkg ? null : cur));
      } else if (
        result.decision === 'HARD_BLOCK' ||
        (result.decision === 'SOFT_BLOCK' && !softBypassedPkgsRef.current.has(pkg))
      ) {
        const appInfo = nextState.installedApps.find((a) => a.package_id === pkg);
        setBlockShield({
          packageId: pkg,
          displayName: appInfo?.display_name ?? pkg,
          category: appInfo?.category ?? 'other',
          decision: result.decision,
          ruleId: result.ruleId,
          ruleType: result.ruleType,
          reason: result.reason,
        });
      }
    },
    [evaluatePackageInternal],
  );

  const syncAppsAndGroupsIfOnline = useCallback(
    async (deviceId: string, deviceToken: string, apps: readonly AppInventoryItem[]) => {
      if (networkGate.getState() !== 'ACTIVE_ONLINE') return;
      try {
        await client.syncDeviceApps(deviceId, [...apps], { token: deviceToken });
        const listRes = await client.listDeviceApps(deviceId, { token: deviceToken });
        if (Array.isArray(listRes.app_groups)) {
          updateState((prev) => ({
            ...prev,
            appGroups: listRes.app_groups ?? prev.appGroups,
          }));
        }
      } catch {
        // Non-fatal; device keeps local catalog & groups.
      }
    },
    [client, networkGate, updateState],
  );

  const connectDeviceWs = useCallback(() => {
    if (!activeRef.current) return;
    const cur = stateRef.current;
    if (!cur.deviceToken || !cur.deviceId) return;
    if (networkGate.getState() === 'STANDBY_SILENT') return;

    // Tear down any previous socket and its listeners first.
    teardownDeviceWs(1000, 'reconnect');

    const ws = createDeviceWsRef.current({
      baseUrl: client.baseUrl,
      getDeviceToken: () => stateRef.current.deviceToken || null,
    });
    deviceWsRef.current = ws;

    const unsubStatus = ws.onStatus((nextStatus) => {
      if (deviceWsRef.current !== ws) return;
      setWsStatus(nextStatus);
      if (nextStatus === 'open' && networkGate.getState() === 'ACTIVE_ONLINE') {
        stateSeqRef.current = 0;
        const snapshot = stateRef.current;
        const sent = ws.sendHello({
          protocol_version: 1,
          connection_id: generateId('conn'),
          app_version: '1.0.0',
          platform: snapshot.platform,
          capabilities: [...GUARDED_CAPABILITIES],
          policy_version: snapshot.policyBundle?.policy_version ?? 0,
          timezone_offset_min: getDeviceTimezoneOffsetMin(),
          device_wall_time: new Date().toISOString(),
          monotonic_uptime_ms: Math.max(0, Date.now() - bootMsRef.current),
          permissions: snapshot.permissions,
        });
        if (sent) {
          setWsFramesSent((c) => c + 1);
        }
      }
    });

    const unsubAny = ws.onAny((msg) => {
      if (deviceWsRef.current !== ws) return;
      switch (msg.type) {
        case 'hello_ack': {
          setServerSkewMs(msg.clock_skew_ms ?? 0);
          serverSkewMsRef.current = msg.clock_skew_ms ?? 0;
          if (msg.config) {
            setProtocolConfig(msg.config);
            protocolConfigRef.current = msg.config;
          }
          const perms = stateRef.current.permissions;
          const missingPerm = !perms.usage_stats || !perms.overlay || !perms.accessibility;
          setPresenceState(missingPerm ? 'PERMISSION_REVOKED' : 'ACTIVE');

          if (!msg.policy_up_to_date && msg.policy_bundle) {
            const bundle = msg.policy_bundle;
            const nextState = updateState((prev) => ({
              ...prev,
              policyBundle: bundle,
              policyEtag: bundle.policy_hash || prev.policyEtag,
            }));
            reevaluateActiveApp(nextState);
            if (ws.sendPolicyAck(bundle.policy_version)) {
              setWsFramesSent((c) => c + 1);
            }
          }

          void syncAppsAndGroupsIfOnline(
            stateRef.current.deviceId,
            stateRef.current.deviceToken,
            stateRef.current.installedApps,
          );
          if (stateRef.current.outbox.length > 0) {
            void flushOutboxOverWsOrHttp(false);
          }
          scheduleHeartbeat();
          break;
        }
        case 'policy_update': {
          const bundle = msg.policy_bundle;
          if (bundle) {
            const nextState = updateState((prev) => ({
              ...prev,
              policyBundle: bundle,
              policyEtag: bundle.policy_hash || prev.policyEtag,
            }));
            reevaluateActiveApp(nextState);
            if (ws.sendPolicyAck(bundle.policy_version)) {
              setWsFramesSent((c) => c + 1);
              scheduleHeartbeat();
            }
            snackbarRef.current({
              message: `Policy updated to v${bundle.policy_version}`,
            });
          }
          break;
        }
        case 'telemetry_ack': {
          const ids = pendingBatchesRef.current.get(msg.batch_id);
          pendingBatchesRef.current.delete(msg.batch_id);
          if (ids && ids.size > 0) {
            updateState((prev) => ({
              ...prev,
              outbox: prev.outbox.filter((e) => !ids.has(e.event_id)),
            }));
          }
          if (telemetryAckWaiterRef.current?.batchId === msg.batch_id) {
            const waiter = telemetryAckWaiterRef.current;
            telemetryAckWaiterRef.current = null;
            waiter.resolve();
          }
          break;
        }
        case 'standby_ack': {
          if (
            standbyAckWaiterRef.current &&
            standbyAckWaiterRef.current.stateSeq === msg.state_seq
          ) {
            const waiter = standbyAckWaiterRef.current;
            standbyAckWaiterRef.current = null;
            waiter.resolve(true);
          }
          break;
        }
        case 'control_command': {
          if (msg.command_type === 'pause') {
            setPresenceState('PAUSED');
            clearAllTimers();
          } else if (msg.command_type === 'resume') {
            setPresenceState('ACTIVE');
          } else if (msg.command_type === 'unpair') {
            clearAllTimers();
            teardownDeviceWs(WS_CLOSE_CODES.DEVICE_UNPAIRED, 'unpaired');
            clearPersistedGuardedState();
            const empty = createEmptyPersistedState();
            stateRef.current = empty;
            setState(empty);
            setPresenceState('UNPAIRED');
            setBlockShield(null);
            setActiveAppPkg(null);
          } else if (msg.command_type === 'sync_inventory') {
            void syncAppsAndGroupsIfOnline(
              stateRef.current.deviceId,
              stateRef.current.deviceToken,
              stateRef.current.installedApps,
            );
          }
          break;
        }
        case 'pong':
        case 'error':
          break;
      }
    });

    const unsubClose = ws.onClose((code) => {
      if (deviceWsRef.current !== ws) return;
      clearAllTimers();
      if (code === WS_CLOSE_CODES.DEVICE_UNPAIRED) {
        clearPersistedGuardedState();
        const empty = createEmptyPersistedState();
        stateRef.current = empty;
        setState(empty);
        setPresenceState('UNPAIRED');
        setBlockShield(null);
        setActiveAppPkg(null);
        snackbarRef.current({
          message: 'This device was unpaired by the Guardian.',
          tone: 'warning',
        });
      } else if (code === WS_CLOSE_CODES.MONITORING_PAUSED) {
        setPresenceState('PAUSED');
      } else if (code === WS_CLOSE_CODES.STANDBY_QUIESCE) {
        setPresenceState('STANDBY');
      }
    });

    deviceWsUnsubsRef.current = [unsubStatus, unsubAny, unsubClose];
    ws.connect();
  }, [
    clearAllTimers,
    client.baseUrl,
    flushOutboxOverWsOrHttp,
    networkGate,
    reevaluateActiveApp,
    scheduleHeartbeat,
    syncAppsAndGroupsIfOnline,
    teardownDeviceWs,
    updateState,
  ]);

  // Auto-connect WS ONLY while actively in Guarded Mode, paired, and online; tear down otherwise.
  useEffect(() => {
    if (!active) {
      clearAllTimers();
      if (deviceWsRef.current) {
        teardownDeviceWs(1000, 'inactive_mode');
        setWsStatus('closed');
      }
      return;
    }
    if (state.deviceToken && state.deviceId && networkGate.getState() === 'ACTIVE_ONLINE') {
      connectDeviceWs();
    }
    return () => {
      clearAllTimers();
      teardownDeviceWs(1000, 'unmount');
    };
  }, [
    active,
    clearAllTimers,
    connectDeviceWs,
    networkGate,
    state.deviceId,
    state.deviceToken,
    teardownDeviceWs,
  ]);

  const finalizeCurrentSession = useCallback(
    (terminationReason: string, urgent = false) => {
      const pkg = activeAppPkgRef.current;
      const elapsedSec = activeSessionSecRef.current;
      if (!pkg || elapsedSec <= 0) return;

      const appInfo = stateRef.current.installedApps.find((a) => a.package_id === pkg);
      const endedMs = Date.now();
      const durationMs = Math.max(1000, Math.round(elapsedSec * 1000));
      const startedMs = Math.min(activeSessionStartMsRef.current, endedMs - durationMs);

      const ev: TelemetryEnvelope = {
        event_id: generateId('evt'),
        device_id: stateRef.current.deviceId,
        module_id: 'app_usage',
        event_type: 'usage_session_recorded',
        schema_version: 1,
        occurred_at: new Date(endedMs).toISOString(),
        monotonic_ms: Math.max(0, endedMs - bootMsRef.current),
        payload: {
          session_id: generateId('sess'),
          package_id: pkg,
          display_name: appInfo?.display_name ?? pkg,
          category: appInfo?.category ?? 'other',
          started_at: new Date(startedMs).toISOString(),
          ended_at: new Date(endedMs).toISOString(),
          duration_ms: durationMs,
          timezone_offset_min: getDeviceTimezoneOffsetMin(),
          termination_reason: terminationReason,
          source: 'realtime_event',
        },
      };
      enqueueTelemetryEvent(ev, urgent);
      activeSessionSecRef.current = 0;
      setActiveSessionSec(0);
    },
    [enqueueTelemetryEvent],
  );

  const pairDevice = useCallback(
    async (code: string, deviceName: string) => {
      networkGate.setState('ACTIVE_ONLINE');
      const res = await client.pairDevice({
        code: code.trim().toUpperCase(),
        device_name: deviceName.trim(),
        platform: 'web',
        app_version: '1.0.0',
        capabilities: [...GUARDED_CAPABILITIES],
      });
      const next: PersistedGuardedState = {
        ...createEmptyPersistedState(),
        deviceId: res.device.id,
        deviceName: res.device.device_name || res.device.name || deviceName.trim(),
        platform: 'web',
        deviceToken: res.device_token,
        offlineUnlockSecret: res.offline_unlock_secret,
        policyBundle: res.policy_bundle,
        policyEtag: res.policy_bundle?.policy_hash ?? '',
      };
      stateRef.current = next;
      savePersistedGuardedState(next);
      onDeviceTokenChange(res.device_token);
      setState(next);
      setPresenceState(res.device.presence_state || 'UNPAIRED');
    },
    [client, networkGate, onDeviceTokenChange],
  );

  const enterStandby = useCallback(
    async (reason = 'screen_off'): Promise<{ standbyAckReceived: boolean }> => {
      const curGate = networkGate.getState();
      if (curGate === 'STANDBY_SILENT' || curGate === 'PRE_STANDBY_FLUSH') {
        return { standbyAckReceived: false };
      }
      setStandbyTransitioning(true);
      let acked = false;
      try {
        // 1. Transition to PRE_STANDBY_FLUSH and cancel ALL timers immediately.
        networkGate.setState('PRE_STANDBY_FLUSH');
        clearAllTimers();

        // 2. Finalize any running simulated app session into outbox.
        finalizeCurrentSession('screen_off_standby', false);

        // 3. Flush outbox and send state_transition(STANDBY) -> await standby_ack BEFORE 4001 close!
        const ws = deviceWsRef.current;
        if (ws && ws.getStatus() === 'open') {
          if (stateRef.current.outbox.length > 0) {
            try {
              await flushOutboxOverWsOrHttp(true);
            } catch {
              // Bounded flush failure still proceeds cleanly into standby.
            }
          }
          stateSeqRef.current += 1;
          const targetSeq = stateSeqRef.current;
          const timeoutMs = Math.max(
            200,
            protocolConfigRef.current.standby_flush_timeout_ms || 2000,
          );
          const sent = ws.sendStateTransition({
            state_seq: targetSeq,
            to_state: 'STANDBY',
            reason,
            client_ts: new Date().toISOString(),
          });
          if (sent) {
            setWsFramesSent((c) => c + 1);
            acked = await new Promise<boolean>((resolve) => {
              const timer = setTimeout(() => {
                if (standbyAckWaiterRef.current?.stateSeq === targetSeq) {
                  standbyAckWaiterRef.current = null;
                }
                resolve(false);
              }, timeoutMs);
              standbyAckWaiterRef.current = {
                stateSeq: targetSeq,
                resolve: (ok) => {
                  clearTimeout(timer);
                  resolve(ok);
                },
              };
            });
          }
        }

        // 4. Quiesce WS with 4001 STANDBY_QUIESCE and lock NetworkGate to STANDBY_SILENT.
        if (deviceWsRef.current) {
          const activeWs = deviceWsRef.current;
          clearDeviceWsListeners();
          deviceWsRef.current = null;
          activeWs.quiesceForStandby();
        }
        clearAllTimers();
        networkGate.setState('STANDBY_SILENT');
        setWsStatus('closed');
        setPresenceState('STANDBY');
        updateState((prev) => ({
          ...prev,
          networkGateState: 'STANDBY_SILENT',
          presenceState: 'STANDBY',
        }));
        return { standbyAckReceived: acked };
      } finally {
        setStandbyTransitioning(false);
      }
    },
    [
      clearAllTimers,
      clearDeviceWsListeners,
      finalizeCurrentSession,
      flushOutboxOverWsOrHttp,
      networkGate,
      updateState,
    ],
  );

  const wakeFromStandby = useCallback(() => {
    networkGate.setState('ACTIVE_ONLINE');
    updateState((prev) => ({
      ...prev,
      networkGateState: 'ACTIVE_ONLINE',
      presenceState: prev.deviceToken ? 'ACTIVE' : 'UNPAIRED',
    }));
    if (stateRef.current.deviceToken && stateRef.current.deviceId) {
      connectDeviceWs();
    }
  }, [connectDeviceWs, networkGate, updateState]);

  const applyEvaluationSideEffects = useCallback(
    (pkg: string, result: EvaluationResult) => {
      setLastDecision(result);
      const appInfo = stateRef.current.installedApps.find((a) => a.package_id === pkg);
      const category = appInfo?.category ?? 'other';

      if (result.decision === 'WARN' && result.warningKey) {
        const wk = result.warningKey;
        updateState((prev) => ({
          ...prev,
          firedWarnings: { ...prev.firedWarnings, [wk]: true },
        }));
        enqueueTelemetryEvent(
          {
            event_id: generateId('evt'),
            device_id: stateRef.current.deviceId,
            module_id: 'app_usage',
            event_type: 'quota_warning',
            schema_version: 1,
            occurred_at: new Date().toISOString(),
            monotonic_ms: Math.max(0, Date.now() - bootMsRef.current),
            payload: {
              package_id: pkg,
              category,
              rule_id: result.ruleId,
              remaining_sec: result.remainingSec,
              warn_threshold_sec: result.warnThresholdSec,
              reason: 'quota_warning',
            },
          },
          false,
        );
        snackbarRef.current({
          message: `${appInfo?.display_name ?? pkg}: ${Math.max(1, Math.ceil(result.remainingSec / 60))}m remaining`,
          tone: 'warning',
        });
      }

      if (result.decision === 'HARD_BLOCK' || result.decision === 'SOFT_BLOCK') {
        if (result.decision === 'SOFT_BLOCK' && softBypassedPkgsRef.current.has(pkg)) {
          return;
        }
        if (result.ruleType === 'session_limit' && result.reason === 'session_limit_exhausted') {
          const rule = stateRef.current.policyBundle?.rules.find(
            (r) => (r.rule_id || r.id) === result.ruleId,
          );
          const cooldownSec =
            typeof rule?.payload?.['cooldown_sec'] === 'number'
              ? (rule.payload['cooldown_sec'] as number)
              : 0;
          if (cooldownSec > 0) {
            const untilMs = Date.now() - serverSkewMsRef.current + cooldownSec * 1000;
            updateState((prev) => ({
              ...prev,
              cooldownUntilByRuleMs: { ...prev.cooldownUntilByRuleMs, [result.ruleId]: untilMs },
            }));
          }
        }
        finalizeCurrentSession('policy_blocked', false);
        if (result.decision === 'HARD_BLOCK') {
          enqueueTelemetryEvent(
            {
              event_id: generateId('evt'),
              device_id: stateRef.current.deviceId,
              module_id: 'app_usage',
              event_type: 'hard_block_triggered',
              schema_version: 1,
              occurred_at: new Date().toISOString(),
              monotonic_ms: Math.max(0, Date.now() - bootMsRef.current),
              payload: {
                package_id: pkg,
                category,
                rule_id: result.ruleId,
                rule_type: result.ruleType,
                reason: result.reason,
              },
            },
            true,
          );
        }
        setBlockShield({
          packageId: pkg,
          displayName: appInfo?.display_name ?? pkg,
          category,
          decision: result.decision,
          ruleId: result.ruleId,
          ruleType: result.ruleType,
          reason: result.reason,
        });
      } else {
        setBlockShield((cur) => (cur && cur.packageId === pkg ? null : cur));
      }
    },
    [enqueueTelemetryEvent, finalizeCurrentSession, updateState],
  );

  const selectApp = useCallback(
    (packageId: string): EvaluationResult => {
      if (activeAppPkgRef.current && activeAppPkgRef.current !== packageId) {
        finalizeCurrentSession('app_switched', false);
        softBypassedPkgsRef.current.delete(activeAppPkgRef.current);
      }
      activeAppPkgRef.current = packageId;
      setActiveAppPkg(packageId);
      activeSessionSecRef.current = 0;
      setActiveSessionSec(0);
      activeSessionStartMsRef.current = Date.now();

      const res = evaluatePackageInternal(packageId, stateRef.current, 0);
      applyEvaluationSideEffects(packageId, res);
      return res;
    },
    [applyEvaluationSideEffects, evaluatePackageInternal, finalizeCurrentSession],
  );

  const tickUsage = useCallback(
    (seconds: number): EvaluationResult | null => {
      const pkg = activeAppPkgRef.current;
      if (!pkg || seconds <= 0) return null;
      const nextCont = activeSessionSecRef.current + seconds;
      activeSessionSecRef.current = nextCont;
      setActiveSessionSec(nextCont);

      let nextSnapshot = stateRef.current;
      updateState((prev) => {
        const nextDaily = {
          ...prev.dailyUsedByAppSec,
          [pkg]: (prev.dailyUsedByAppSec[pkg] ?? 0) + seconds,
        };
        nextSnapshot = { ...prev, dailyUsedByAppSec: nextDaily };
        return nextSnapshot;
      });

      const res = evaluatePackageInternal(pkg, nextSnapshot, nextCont);
      applyEvaluationSideEffects(pkg, res);
      return res;
    },
    [applyEvaluationSideEffects, evaluatePackageInternal, updateState],
  );

  const stopActiveApp = useCallback(
    (terminationReason = 'app_switched') => {
      finalizeCurrentSession(terminationReason, false);
      if (activeAppPkgRef.current) {
        softBypassedPkgsRef.current.delete(activeAppPkgRef.current);
      }
      activeAppPkgRef.current = null;
      setActiveAppPkg(null);
      setBlockShield(null);
    },
    [finalizeCurrentSession],
  );

  const dismissBlockShield = useCallback(() => {
    setBlockShield(null);
  }, []);

  const openBlockShieldForActiveApp = useCallback(() => {
    const pkg = activeAppPkgRef.current ?? stateRef.current.installedApps[0]?.package_id ?? 'com.demo.game';
    const appInfo = stateRef.current.installedApps.find((a) => a.package_id === pkg);
    const res = evaluatePackageInternal(pkg, stateRef.current, activeSessionSecRef.current);
    setBlockShield({
      packageId: pkg,
      displayName: appInfo?.display_name ?? pkg,
      category: appInfo?.category ?? 'other',
      decision: res.decision === 'SOFT_BLOCK' ? 'SOFT_BLOCK' : 'HARD_BLOCK',
      ruleId: res.ruleId,
      ruleType: res.ruleType || 'daily_quota',
      reason: res.reason || 'limit_reached',
    });
  }, [evaluatePackageInternal]);

  const requestExtraTime = useCallback(
    async (packageId: string, requestedSec: number, reason: string) => {
      const cur = stateRef.current;
      if (!cur.deviceId || !cur.deviceToken) {
        throw new Error('Device is not paired.');
      }
      await client.createUnlockRequest(
        cur.deviceId,
        {
          package_id: packageId,
          requested_sec: requestedSec,
          reason: reason.trim() || 'Requesting extra time',
        },
        { token: cur.deviceToken },
      );
      snackbarRef.current({
        message: `Extra-time request (${Math.round(requestedSec / 60)}m) sent to Guardian.`,
      });
    },
    [client],
  );

  const redeemOfflineCode = useCallback(
    async (
      code: string,
      packageId?: string,
    ): Promise<{ ok: true; bucketMin: number } | { ok: false; message: string }> => {
      const cur = stateRef.current;
      if (!cur.deviceId || !cur.offlineUnlockSecret) {
        return { ok: false, message: 'Device offline unlock secret is unavailable.' };
      }
      const nowMs = Date.now();
      const verified = await verifyOfflineUnlockCode(
        cur.offlineUnlockSecret,
        cur.deviceId,
        code,
        nowMs,
        serverSkewMsRef.current,
      );
      if (!verified.ok) {
        return {
          ok: false,
          message:
            verified.reason === 'invalid_format'
              ? 'Enter an 8-digit numeric unlock code.'
              : 'Invalid or expired offline unlock code.',
        };
      }
      const trimmed = code.trim();
      if (isOfflineCodeRedeemed(cur.deviceId, verified.matchedSlot, trimmed)) {
        return { ok: false, message: 'This offline unlock code has already been redeemed.' };
      }

      const targetPkg = packageId || activeAppPkgRef.current || '*';
      markOfflineCodeRedeemed(
        cur.deviceId,
        verified.matchedSlot,
        trimmed,
        verified.bucketMin,
        targetPkg,
        nowMs,
        serverSkewMsRef.current,
      );

      const grantId = generateId('grt_off');
      const durationSec = verified.bucketMin * 60;
      const adjustedNowMs = nowMs - serverSkewMsRef.current;
      const localGrant: TemporaryGrant = {
        id: grantId,
        grant_id: grantId,
        device_id: cur.deviceId,
        module_id: 'app_usage',
        grant_type: 'offline_unlock',
        duration_sec: durationSec,
        override_hard_block: true,
        expires_at: new Date(adjustedNowMs + durationSec * 1000).toISOString(),
        created_at: new Date(nowMs).toISOString(),
        payload: {
          package_id: targetPkg,
          extra_sec: durationSec,
          offline: true,
        },
      };

      let updatedSnapshot = cur;
      updateState((prev) => {
        updatedSnapshot = {
          ...prev,
          localGrants: [...prev.localGrants, localGrant],
        };
        return updatedSnapshot;
      });

      // Enqueue telemetry ONLY into outbox (flushed only when ACTIVE_ONLINE; 0 network calls in STANDBY_SILENT!).
      enqueueTelemetryEvent(
        {
          event_id: generateId('evt'),
          device_id: cur.deviceId,
          module_id: 'app_usage',
          event_type: 'offline_unlock_redeemed',
          schema_version: 1,
          occurred_at: new Date(nowMs).toISOString(),
          monotonic_ms: Math.max(0, nowMs - bootMsRef.current),
          payload: {
            package_id: targetPkg,
            duration_bucket_min: verified.bucketMin,
            duration_sec: durationSec,
            slot: verified.matchedSlot,
            grant_id: grantId,
          },
        },
        false,
      );

      reevaluateActiveApp(updatedSnapshot);
      setBlockShield(null);
      snackbarRef.current({
        message: `Offline unlock granted for ${verified.bucketMin} minutes (0 network calls).`,
      });
      return { ok: true, bucketMin: verified.bucketMin };
    },
    [enqueueTelemetryEvent, reevaluateActiveApp, updateState],
  );

  const bypassSoftBlock = useCallback(
    async (packageId: string) => {
      softBypassedPkgsRef.current.add(packageId);
      const appInfo = stateRef.current.installedApps.find((a) => a.package_id === packageId);
      const ruleId = blockShield?.ruleId ?? lastDecision?.ruleId ?? '';
      enqueueTelemetryEvent(
        {
          event_id: generateId('evt'),
          device_id: stateRef.current.deviceId,
          module_id: 'app_usage',
          event_type: 'soft_block_bypassed',
          schema_version: 1,
          occurred_at: new Date().toISOString(),
          monotonic_ms: Math.max(0, Date.now() - bootMsRef.current),
          payload: {
            package_id: packageId,
            category: appInfo?.category ?? 'other',
            rule_id: ruleId,
            reason: 'user_bypassed',
          },
        },
        true,
      );
      setBlockShield(null);
      snackbarRef.current({
        message: 'Continued past soft limit — Guardian has been notified.',
        tone: 'warning',
      });
    },
    [blockShield?.ruleId, enqueueTelemetryEvent, lastDecision?.ruleId],
  );

  const togglePermission = useCallback(
    (perm: keyof DevicePermissions, enabled: boolean) => {
      let nextPerms: DevicePermissions = { ...stateRef.current.permissions, [perm]: enabled };
      updateState((prev) => {
        nextPerms = { ...prev.permissions, [perm]: enabled };
        return { ...prev, permissions: nextPerms };
      });
      const missing: string[] = [];
      if (!nextPerms.usage_stats) missing.push('usage_stats');
      if (!nextPerms.overlay) missing.push('overlay');
      if (!nextPerms.accessibility) missing.push('accessibility');

      if (networkGate.getState() !== 'ACTIVE_ONLINE') return;
      const ws = deviceWsRef.current;
      if (ws && ws.getStatus() === 'open') {
        stateSeqRef.current += 1;
        const toState = missing.length > 0 ? 'PERMISSION_REVOKED' : 'ACTIVE';
        const sent = ws.sendStateTransition({
          state_seq: stateSeqRef.current,
          to_state: toState,
          reason: missing.length > 0 ? 'permission_revoked' : 'permissions_restored',
          missing_permissions: missing,
          client_ts: new Date().toISOString(),
        });
        if (sent) {
          setWsFramesSent((c) => c + 1);
          setPresenceState(toState);
          scheduleHeartbeat();
        }
      }
    },
    [networkGate, scheduleHeartbeat, updateState],
  );

  const flushOutboxNow = useCallback(async () => {
    await flushOutboxOverWsOrHttp(false);
  }, [flushOutboxOverWsOrHttp]);

  const refreshPolicyConditional = useCallback(async () => {
    const cur = stateRef.current;
    if (!cur.deviceId || !cur.deviceToken) {
      throw new Error('Device is not paired.');
    }
    const res = await client.getPolicy(cur.deviceId, {
      token: cur.deviceToken,
      ifNoneMatch: cur.policyEtag || undefined,
    });
    if (res.notModified) {
      return { notModified: true, version: cur.policyBundle?.policy_version ?? 0 };
    }
    const nextState = updateState((prev) => ({
      ...prev,
      policyBundle: res.bundle,
      policyEtag: res.etag || res.bundle.policy_hash,
    }));
    reevaluateActiveApp(nextState);
    return { notModified: false, version: res.bundle.policy_version };
  }, [client, reevaluateActiveApp, updateState]);

  const verifyGuardianPin = useCallback(
    async (pin: string) => {
      const cur = stateRef.current;
      if (!cur.deviceId || !cur.deviceToken) {
        throw new Error('Device is not paired.');
      }

      // Online-first ONLY when ACTIVE_ONLINE (NEVER touch NetworkGate in STANDBY_SILENT!).
      if (networkGate.getState() === 'ACTIVE_ONLINE') {
        try {
          await client.verifyDevicePin(cur.deviceId, pin, { token: cur.deviceToken });
          // Reset local lockout counters after verified online success.
          updateState((prev) => ({
            ...prev,
            pinFailedAttempts: 0,
            pinLockoutLevel: 0,
            pinLockedUntilMs: null,
          }));
          return;
        } catch (err) {
          if (isStandbyNetworkBlockedError(err)) {
            // Transitioned into standby mid-call -> fall through to offline Argon2id verification.
          } else if (isYueGuardApiError(err)) {
            // Mirror online 401/429 lockout outcomes into persisted local state (BE-03 3-way parity).
            if (err.status === 401 && typeof err.attemptsRemaining === 'number') {
              const failed = Math.min(
                MAX_PIN_FAILURES_BEFORE_LOCKOUT - 1,
                Math.max(1, MAX_PIN_FAILURES_BEFORE_LOCKOUT - Math.floor(err.attemptsRemaining)),
              );
              updateState((prev) => ({
                ...prev,
                pinFailedAttempts: failed,
                pinLockedUntilMs: null,
              }));
            } else if (err.status === 429) {
              const retrySec =
                typeof err.retryAfterSec === 'number' && err.retryAfterSec > 0
                  ? Math.ceil(err.retryAfterSec)
                  : PIN_LOCKOUT_DURATIONS_SEC[0];
              const inferredLevel = inferPinLockoutLevelFromRetrySec(retrySec);
              updateState((prev) => ({
                ...prev,
                pinFailedAttempts: 0,
                pinLockoutLevel: Math.max(1, prev.pinLockoutLevel, inferredLevel),
                pinLockedUntilMs: Date.now() + retrySec * 1000,
              }));
            }
            throw err;
          }
          // Non-API transport error (e.g., offline / TypeError: Failed to fetch) -> fall through to offline Argon2id!
        }
      }

      // Offline Argon2id PHC verification (0 network calls, 0 standbyBlockedAttempts increment!).
      const latest = stateRef.current;
      const pinHash = latest.policyBundle?.guardian_pin_hash?.trim() ?? '';
      if (!pinHash) {
        throw new YueGuardApiError({
          status: 400,
          code: 'PIN_NOT_CONFIGURED',
          message: 'Guardian protection PIN is not configured or cached on this device.',
        });
      }

      const nowMs = Date.now();
      const outcome = evaluateOfflinePinAttempt(
        {
          pinFailedAttempts: latest.pinFailedAttempts,
          pinLockoutLevel: latest.pinLockoutLevel,
          pinLockedUntilMs: latest.pinLockedUntilMs,
        },
        pin,
        pinHash,
        nowMs,
      );

      updateState((prev) => ({
        ...prev,
        pinFailedAttempts: outcome.nextState.pinFailedAttempts,
        pinLockoutLevel: outcome.nextState.pinLockoutLevel,
        pinLockedUntilMs: outcome.nextState.pinLockedUntilMs,
      }));

      if (outcome.triggeredTamper) {
        enqueueTelemetryEvent(
          {
            event_id: generateId('evt'),
            device_id: latest.deviceId,
            module_id: 'app_usage',
            event_type: 'tamper.auth_failed',
            schema_version: 1,
            occurred_at: new Date(nowMs).toISOString(),
            monotonic_ms: Math.max(0, nowMs - bootMsRef.current),
            payload: {
              device_id: latest.deviceId,
              device_name: latest.deviceName,
              lockout_level: outcome.lockoutLevel,
              retry_after_sec: outcome.retryAfterSec,
              failed_attempts: MAX_PIN_FAILURES_BEFORE_LOCKOUT,
              verified_offline: true,
            },
          },
          networkGate.getState() === 'ACTIVE_ONLINE',
        );
      }

      if (outcome.valid) {
        return;
      }
      if (outcome.locked) {
        throw new YueGuardApiError({
          status: 429,
          code: 'PIN_LOCKED',
          message: 'Too many invalid PIN attempts; device temporarily locked',
          retryAfterSec: outcome.retryAfterSec,
          attemptsRemaining: 0,
        });
      }
      throw new YueGuardApiError({
        status: 401,
        code: 'INVALID_PIN',
        message: 'Invalid Guardian protection PIN',
        attemptsRemaining: outcome.attemptsRemaining,
      });
    },
    [client, enqueueTelemetryEvent, networkGate, updateState],
  );

  const disconnectAndResetLocal = useCallback(() => {
    clearAllTimers();
    teardownDeviceWs(1000, 'reset');
    clearPersistedGuardedState();
    const empty = createEmptyPersistedState();
    stateRef.current = empty;
    onDeviceTokenChange(null);
    setState(empty);
    setPresenceState('UNPAIRED');
    setWsStatus('closed');
    setBlockShield(null);
    setActiveAppPkg(null);
    setLastDecision(null);
    networkGate.setState('ACTIVE_ONLINE');
  }, [clearAllTimers, networkGate, onDeviceTokenChange, teardownDeviceWs]);

  const unpairWithPin = useCallback(
    async (pin: string) => {
      const cur = stateRef.current;
      if (!cur.deviceId || !cur.deviceToken) {
        disconnectAndResetLocal();
        return;
      }
      await client.unpairDevice(cur.deviceId, { pin }, { token: cur.deviceToken });
      disconnectAndResetLocal();
    },
    [client, disconnectAndResetLocal],
  );

  const simulateTerminate = useCallback(
    (reason = 'task_removed') => {
      clearAllTimers();
      const ws = deviceWsRef.current;
      if (ws && ws.getStatus() === 'open' && networkGate.getState() === 'ACTIVE_ONLINE') {
        if (ws.sendClientTerminating({ reason, client_ts: new Date().toISOString() })) {
          setWsFramesSent((c) => c + 1);
        }
        ws.disconnect(1000, 'client_terminating');
      }
      setPresenceState('INTERRUPTED_KILLED');
      setWsStatus('closed');
      snackbarRef.current({
        message: 'Sent client_terminating signal (0s skip-grace kill alert to Guardian).',
        tone: 'error',
      });
    },
    [clearAllTimers, networkGate],
  );

  const evaluatePackageNow = useCallback(
    (packageId: string): EvaluationResult => {
      const cont = activeAppPkgRef.current === packageId ? activeSessionSecRef.current : 0;
      return evaluatePackageInternal(packageId, stateRef.current, cont);
    },
    [evaluatePackageInternal],
  );

  const value = useMemo<GuardedRuntimeContextValue>(
    () => ({
      client,
      networkGate,
      paired: Boolean(state.deviceToken && state.deviceId),
      state,
      presenceState,
      networkGateState,
      wsStatus,
      standbyBlockedAttempts,
      networkRequestsSent,
      wsFramesSent,
      serverSkewMs,
      protocolConfig,
      activeAppPkg,
      activeSessionSec,
      lastDecision,
      blockShield,
      standbyTransitioning,
      pairDevice,
      enterStandby,
      wakeFromStandby,
      selectApp,
      tickUsage,
      stopActiveApp,
      dismissBlockShield,
      openBlockShieldForActiveApp,
      requestExtraTime,
      redeemOfflineCode,
      bypassSoftBlock,
      togglePermission,
      flushOutboxNow,
      refreshPolicyConditional,
      verifyGuardianPin,
      unpairWithPin,
      disconnectAndResetLocal,
      simulateTerminate,
      evaluatePackageNow,
    }),
    [
      client,
      networkGate,
      state,
      presenceState,
      networkGateState,
      wsStatus,
      standbyBlockedAttempts,
      networkRequestsSent,
      wsFramesSent,
      serverSkewMs,
      protocolConfig,
      activeAppPkg,
      activeSessionSec,
      lastDecision,
      blockShield,
      standbyTransitioning,
      pairDevice,
      enterStandby,
      wakeFromStandby,
      selectApp,
      tickUsage,
      stopActiveApp,
      dismissBlockShield,
      openBlockShieldForActiveApp,
      requestExtraTime,
      redeemOfflineCode,
      bypassSoftBlock,
      togglePermission,
      flushOutboxNow,
      refreshPolicyConditional,
      verifyGuardianPin,
      unpairWithPin,
      disconnectAndResetLocal,
      simulateTerminate,
      evaluatePackageNow,
    ],
  );

  return <GuardedRuntimeContext.Provider value={value}>{children}</GuardedRuntimeContext.Provider>;
}

export function useGuardedRuntime(): GuardedRuntimeContextValue {
  const ctx = useContext(GuardedRuntimeContext);
  if (!ctx) {
    throw new Error('useGuardedRuntime must be used inside GuardedRuntimeProvider');
  }
  return ctx;
}
