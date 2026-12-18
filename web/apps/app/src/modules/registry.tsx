import React, { useEffect, useMemo, useState } from 'react';
import {
  isYueGuardApiError,
  type AlertSeverity,
  type ModuleDescriptor,
  type PolicyBundle,
  type YueGuardApiClient,
} from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Chip,
  M3Icon,
  M3SchemaForm,
  M3Select,
  M3TextField,
  buildSchemaDefaults,
  useM3Snackbar,
  type M3IconName,
  type M3JsonSchema,
} from '@yueguard/m3';
import { generateId } from '../utils/format.ts';

export interface ModuleDevicePanelProps {
  client: YueGuardApiClient;
  deviceId: string;
  groupId: string;
  descriptor: ModuleDescriptor;
  policyBundle: PolicyBundle;
  policyEtag: string;
  onPolicyMutated: () => Promise<void>;
}

export interface ClientModulePlugin {
  readonly id: string;
  readonly icon: M3IconName;
  readonly summaryLabel?: string;
  renderPolicyPanel?: (props: ModuleDevicePanelProps) => React.ReactNode;
  renderConfigPanel?: (props: ModuleDevicePanelProps) => React.ReactNode;
  renderAnalyticsPanel?: (props: {
    client: YueGuardApiClient;
    deviceId: string;
    groupId: string;
    lastUsageUpdatedAt?: string | null;
  }) => React.ReactNode;
  renderGuardedWidget?: (props: {
    policyBundle: PolicyBundle | null;
    dailyUsedByAppSec: Record<string, number>;
  }) => React.ReactNode;
}

export class ClientModuleRegistry {
  private readonly plugins = new Map<string, ClientModulePlugin>();

  register(plugin: ClientModulePlugin): void {
    this.plugins.set(plugin.id, plugin);
  }

  get(id: string): ClientModulePlugin | undefined {
    return this.plugins.get(id);
  }

  has(id: string): boolean {
    return this.plugins.has(id);
  }

  list(): ClientModulePlugin[] {
    return Array.from(this.plugins.values());
  }
}

function mergeConfigWithSchema(
  schema: M3JsonSchema | undefined,
  existing: Record<string, unknown> | undefined,
): Record<string, unknown> {
  if (!schema || schema.type !== 'object') {
    return { ...(existing ?? {}) };
  }
  const defaults = buildSchemaDefaults(schema);
  const base: Record<string, unknown> =
    defaults && typeof defaults === 'object' && !Array.isArray(defaults)
      ? { ...(defaults as Record<string, unknown>) }
      : {};
  const merged: Record<string, unknown> = { ...base, ...(existing ?? {}) };
  if (schema.additionalProperties === false && schema.properties) {
    const allowed = new Set(Object.keys(schema.properties));
    for (const key of Object.keys(merged)) {
      if (!allowed.has(key)) {
        delete merged[key];
      }
    }
  }
  return merged;
}

export function GenericSchemaModulePanel({
  client,
  deviceId,
  descriptor,
  policyBundle,
  policyEtag,
  onPolicyMutated,
}: ModuleDevicePanelProps) {
  const { showSnackbar } = useM3Snackbar();
  const schema = descriptor.config_schema as M3JsonSchema | undefined;
  const existingConfig = policyBundle.extension_configs?.[descriptor.id];

  const initialMerged = useMemo(
    () => mergeConfigWithSchema(schema, existingConfig),
    [existingConfig, schema],
  );

  const [formValue, setFormValue] = useState<Record<string, unknown>>(initialMerged);
  const [submitting, setSubmitting] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);

  // Inline test event emitter for dynamic module verification
  const [eventType, setEventType] = useState(descriptor.event_types[0] ?? 'custom_event');
  const [eventSeverity, setEventSeverity] = useState<AlertSeverity>('warning');
  const [eventTitle, setEventTitle] = useState(`${descriptor.name} Event`);
  const [eventMessage, setEventMessage] = useState('Triggered from Guardian Extension panel');
  const [emittingEvent, setEmittingEvent] = useState(false);

  useEffect(() => {
    setFormValue(mergeConfigWithSchema(schema, existingConfig));
  }, [existingConfig, schema, policyBundle.policy_version]);

  useEffect(() => {
    if (descriptor.event_types[0]) {
      setEventType(descriptor.event_types[0]);
    }
  }, [descriptor.event_types]);

  const handleSaveConfig = async (validated: Record<string, unknown>) => {
    setSubmitting(true);
    setErrorText(null);
    try {
      await client.setExtensionConfig(deviceId, descriptor.id, validated, {
        ifMatch: policyEtag || undefined,
        expectedPolicyVersion: policyBundle.policy_version,
      });
      showSnackbar({ message: `Saved ${descriptor.name} configuration.` });
      await onPolicyMutated();
    } catch (err) {
      const msg = isYueGuardApiError(err)
        ? `${err.code}: ${err.message}`
        : err instanceof Error
          ? err.message
          : 'Failed to save extension config.';
      setErrorText(msg);
      showSnackbar({ message: msg, tone: 'error' });
    } finally {
      setSubmitting(false);
    }
  };

  const handleEmitTestEvent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!eventType.trim()) return;
    setEmittingEvent(true);
    try {
      const res = await client.postExtensionEvent(deviceId, descriptor.id, {
        event_id: generateId('ext'),
        event_type: eventType.trim(),
        severity: eventSeverity,
        title: eventTitle.trim() || `${descriptor.name} Event`,
        message: eventMessage.trim(),
        payload: { source: 'guardian_ui', module_id: descriptor.id },
      });
      showSnackbar({
        message: res.alert_created
          ? `Emitted ${eventType.trim()} (alert created).`
          : `Emitted ${eventType.trim()}.`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to emit extension event.';
      showSnackbar({ message: msg, tone: 'error' });
    } finally {
      setEmittingEvent(false);
    }
  };

  return (
    <M3Card
      variant="outlined"
      padding="md"
      className="yg-module-card"
      data-module-id={descriptor.id}
    >
      <div className="yg-row-between yg-wrap-gap">
        <div className="yg-row-gap yg-minw0">
          <M3Icon name="extension" size={22} className="yg-shrink-0" />
          <div className="yg-minw0">
            <h4 className="m3-type-title-medium yg-break">{descriptor.name}</h4>
            <p className="m3-type-body-small yg-muted yg-break">
              {descriptor.id} · v{descriptor.version}
              {descriptor.description ? ` — ${descriptor.description}` : ''}
            </p>
          </div>
        </div>
        <div className="yg-row-gap yg-wrap-gap">
          <M3Chip
            label={descriptor.enabled ? 'Enabled' : 'Disabled'}
            variant="assist"
            leadingIcon={descriptor.enabled ? 'check_circle' : 'block'}
          />
          {descriptor.builtin && <M3Chip label="Built-in" variant="assist" />}
        </div>
      </div>

      {errorText && (
        <M3Banner
          tone="error"
          title="Configuration Error"
          message={errorText}
          onDismiss={() => setErrorText(null)}
        />
      )}

      {schema && schema.properties && Object.keys(schema.properties).length > 0 ? (
        <div className="yg-stack-sm">
          <M3SchemaForm
            schema={schema}
            value={formValue}
            onChange={setFormValue}
            onSubmit={handleSaveConfig}
            disabled={!descriptor.enabled}
            submitting={submitting}
            submitLabel="Save Module Config"
          />
        </div>
      ) : (
        <p className="m3-type-body-small yg-muted">
          This module defines no configurable schema fields.
        </p>
      )}

      <form className="yg-ext-event-box yg-stack-sm" onSubmit={handleEmitTestEvent}>
        <div className="m3-type-label-large">Emit Extension Event</div>
        <div className="yg-form-grid-2">
          {descriptor.event_types.length > 0 ? (
            <M3Select
              label="Event Type"
              value={eventType}
              onChange={setEventType}
              options={descriptor.event_types.map((et) => ({ value: et, label: et }))}
            />
          ) : (
            <M3TextField
              label="Event Type"
              value={eventType}
              onChange={setEventType}
              placeholder="custom_event"
              required
            />
          )}
          <M3Select
            label="Severity"
            value={eventSeverity}
            onChange={(v) => setEventSeverity(v as AlertSeverity)}
            options={[
              { value: 'info', label: 'Info' },
              { value: 'warning', label: 'Warning' },
              { value: 'critical', label: 'Critical' },
            ]}
          />
        </div>
        <div className="yg-form-grid-2">
          <M3TextField
            label="Alert Title"
            value={eventTitle}
            onChange={setEventTitle}
            placeholder="Event title"
          />
          <M3TextField
            label="Message"
            value={eventMessage}
            onChange={setEventMessage}
            placeholder="Event details"
          />
        </div>
        <div className="yg-row-end">
          <M3Button
            type="submit"
            variant="tonal"
            size="sm"
            leadingIcon="send"
            loading={emittingEvent}
            disabled={!descriptor.enabled}
          >
            Emit Test Event
          </M3Button>
        </div>
      </form>
    </M3Card>
  );
}
