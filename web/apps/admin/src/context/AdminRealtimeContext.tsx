import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AdminRealtimeClient,
  type RealtimeConnectionStatus,
  type RealtimeEvent,
  type SnapshotPayload,
} from '@yueguard/api-client';
import { useM3Snackbar } from '@yueguard/m3';
import { useAdminAuth } from './AdminAuthContext.tsx';

export type RealtimeEventListener = (event: RealtimeEvent) => void;

export interface RealtimeStreamLike {
  connect(): void;
  disconnect(): void;
  getStatus(): RealtimeConnectionStatus;
  onAny(handler: RealtimeEventListener): () => void;
  onStatus(handler: (status: RealtimeConnectionStatus) => void): () => void;
}

export interface AdminRealtimeContextValue {
  status: RealtimeConnectionStatus;
  snapshot: SnapshotPayload | null;
  unacknowledgedAlerts: number;
  lastEvent: RealtimeEvent | null;
  subscribe: (listener: RealtimeEventListener) => () => void;
}

const AdminRealtimeContext = createContext<AdminRealtimeContextValue | null>(null);

export interface AdminRealtimeProviderProps {
  children: React.ReactNode;
  createRealtimeClient?: () => RealtimeStreamLike;
}

export function AdminRealtimeProvider({
  children,
  createRealtimeClient,
}: AdminRealtimeProviderProps): React.JSX.Element {
  const { client, status: authStatus } = useAdminAuth();
  const { showSnackbar } = useM3Snackbar();
  const navigate = useNavigate();

  const [wsStatus, setWsStatus] = useState<RealtimeConnectionStatus>('connecting');
  const [snapshot, setSnapshot] = useState<SnapshotPayload | null>(null);
  const [unacknowledgedAlerts, setUnacknowledgedAlerts] = useState<number>(0);
  const [lastEvent, setLastEvent] = useState<RealtimeEvent | null>(null);

  const listenersRef = useRef<Set<RealtimeEventListener>>(new Set());
  const seenCreatedAlertIdsRef = useRef<Set<string>>(new Set());
  const navigateRef = useRef(navigate);
  const snackbarRef = useRef(showSnackbar);
  navigateRef.current = navigate;
  snackbarRef.current = showSnackbar;

  const subscribe = useCallback((listener: RealtimeEventListener) => {
    listenersRef.current.add(listener);
    return () => {
      listenersRef.current.delete(listener);
    };
  }, []);

  useEffect(() => {
    if (authStatus !== 'authenticated') {
      setSnapshot(null);
      setUnacknowledgedAlerts(0);
      seenCreatedAlertIdsRef.current.clear();
      return undefined;
    }

    const stream: RealtimeStreamLike = createRealtimeClient
      ? createRealtimeClient()
      : new AdminRealtimeClient({
          baseUrl: client.baseUrl,
          getToken: () => client.getAccessToken(),
        });

    const unsubStatus = stream.onStatus((nextStatus) => {
      setWsStatus(nextStatus);
    });

    const unsubAny = stream.onAny((event) => {
      setLastEvent(event);
      if (event.type === 'snapshot') {
        seenCreatedAlertIdsRef.current.clear();
        setSnapshot(event.payload);
        setUnacknowledgedAlerts(Math.max(0, event.payload.unacknowledged_alerts));
      } else if (event.type === 'alert.created') {
        const key = event.payload.alert_id || event.payload.id;
        if (!key || !seenCreatedAlertIdsRef.current.has(key)) {
          if (key) {
            seenCreatedAlertIdsRef.current.add(key);
          }
          setUnacknowledgedAlerts((prev) => prev + 1);
          setSnapshot((prev) =>
            prev
              ? { ...prev, unacknowledged_alerts: prev.unacknowledged_alerts + 1 }
              : prev,
          );
        }
        if (event.payload.severity === 'critical') {
          snackbarRef.current({
            message: `Critical: ${event.payload.title}`,
            tone: 'error',
            actionLabel: 'View Audit',
            onAction: () => navigateRef.current('/audit'),
            durationMs: 7000,
          });
        }
      } else if (event.type === 'alert.acknowledged') {
        const decrement = event.payload.count ?? 1;
        setUnacknowledgedAlerts((prev) => Math.max(0, prev - decrement));
        setSnapshot((prev) =>
          prev
            ? {
                ...prev,
                unacknowledged_alerts: Math.max(0, prev.unacknowledged_alerts - decrement),
              }
            : prev,
        );
      }
      for (const listener of listenersRef.current) {
        listener(event);
      }
    });

    stream.connect();

    return () => {
      unsubStatus();
      unsubAny();
      stream.disconnect();
    };
  }, [authStatus, client, createRealtimeClient]);

  const value = useMemo<AdminRealtimeContextValue>(
    () => ({
      status: wsStatus,
      snapshot,
      unacknowledgedAlerts,
      lastEvent,
      subscribe,
    }),
    [wsStatus, snapshot, unacknowledgedAlerts, lastEvent, subscribe],
  );

  return (
    <AdminRealtimeContext.Provider value={value}>
      {children}
    </AdminRealtimeContext.Provider>
  );
}

export function useAdminRealtime(): AdminRealtimeContextValue {
  const ctx = useContext(AdminRealtimeContext);
  if (!ctx) {
    throw new Error('useAdminRealtime must be used within AdminRealtimeProvider');
  }
  return ctx;
}
