import React, { useCallback, useEffect, useMemo, useState } from 'react';
import type {
  CreateModuleRequest,
  JsonSchemaObject,
  ModuleDescriptor,
} from '@yueguard/api-client';
import {
  M3Badge,
  M3Banner,
  M3Button,
  M3Card,
  M3Chip,
  M3CircularProgress,
  M3Dialog,
  M3Divider,
  M3Icon,
  M3SchemaForm,
  M3SideSheet,
  M3Switch,
  M3Tabs,
  M3TextField,
  buildSchemaDefaults,
  useM3Snackbar,
  type M3JsonSchema,
} from '@yueguard/m3';
import { useAdminAuth } from '../context/AdminAuthContext.tsx';
import { extractErrorMessage, formatTimestamp } from '../utils/format.ts';

const MODULE_ID_REGEX = /^[a-z][a-z0-9_]{1,47}$/;

interface ModulePreset {
  label: string;
  id: string;
  name: string;
  version: string;
  description: string;
  capabilities: string;
  eventTypes: string;
  schema: M3JsonSchema;
}

const MODULE_PRESETS: readonly ModulePreset[] = [
  {
    label: 'Focus Break Reminder',
    id: 'focus_break',
    name: 'Focus Break Reminder',
    version: '1.0.0',
    description: 'Reminds guarded users to take periodic eye-rest breaks during continuous sessions.',
    capabilities: 'focus_break.v1',
    eventTypes: 'break_triggered, break_completed',
    schema: {
      type: 'object',
      title: 'Focus Break Settings',
      required: ['interval_minutes', 'reminder_tone'],
      properties: {
        interval_minutes: {
          type: 'integer',
          title: 'Break Interval (minutes)',
          description: 'Minutes of active screen use before prompting a break.',
          minimum: 5,
          maximum: 120,
          default: 25,
        },
        strict_mode: {
          type: 'boolean',
          title: 'Strict Mode',
          description: 'Require a short cooldown before dismissing the reminder.',
          default: false,
        },
        reminder_tone: {
          type: 'string',
          title: 'Reminder Tone',
          enum: ['gentle', 'firm', 'silent'],
          default: 'gentle',
        },
        custom_message: {
          type: 'string',
          title: 'Custom Message',
          maxLength: 120,
          default: 'Take a 2-minute stretch and rest your eyes.',
        },
      },
    },
  },
  {
    label: 'Bedtime Screen Dimmer',
    id: 'bedtime_dimmer',
    name: 'Bedtime Screen Dimmer',
    version: '1.0.0',
    description: 'Gradually dims display brightness and enables grayscale before bedtime.',
    capabilities: 'bedtime_dimmer.v1',
    eventTypes: 'dimmer_activated, dimmer_overridden',
    schema: {
      type: 'object',
      title: 'Bedtime Dimmer Settings',
      required: ['dim_percent', 'start_hour'],
      properties: {
        dim_percent: {
          type: 'integer',
          title: 'Dim Percentage',
          minimum: 10,
          maximum: 90,
          default: 60,
        },
        start_hour: {
          type: 'integer',
          title: 'Start Hour (24h)',
          minimum: 18,
          maximum: 23,
          default: 21,
        },
        grayscale: {
          type: 'boolean',
          title: 'Enable Grayscale',
          default: true,
        },
      },
    },
  },
  {
    label: 'Blank Object Schema',
    id: '',
    name: '',
    version: '1.0.0',
    description: '',
    capabilities: '',
    eventTypes: '',
    schema: {
      type: 'object',
      properties: {},
    },
  },
];

function splitCommaList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function ModulesPage(): React.JSX.Element {
  const { client } = useAdminAuth();
  const { showSnackbar } = useM3Snackbar();

  const [modules, setModules] = useState<ModuleDescriptor[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [togglingIds, setTogglingIds] = useState<Record<string, boolean>>({});

  // Inspector SideSheet
  const [inspectedModule, setInspectedModule] = useState<ModuleDescriptor | null>(null);
  const [inspectorTab, setInspectorTab] = useState<'preview' | 'raw'>('preview');
  const [previewFormValue, setPreviewFormValue] = useState<Record<string, unknown>>({});

  // Register Dialog
  const [registerOpen, setRegisterOpen] = useState(false);
  const [dialogTab, setDialogTab] = useState<'editor' | 'preview'>('editor');
  const [modId, setModId] = useState('');
  const [modName, setModName] = useState('');
  const [modVersion, setModVersion] = useState('1.0.0');
  const [modDesc, setModDesc] = useState('');
  const [modCapabilities, setModCapabilities] = useState('');
  const [modEventTypes, setModEventTypes] = useState('');
  const [modEnabled, setModEnabled] = useState(true);
  const [modSchemaText, setModSchemaText] = useState(
    JSON.stringify({ type: 'object', properties: {} }, null, 2),
  );
  const [registerError, setRegisterError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadModules = useCallback(async () => {
    try {
      setErrorMsg(null);
      const res = await client.listModules();
      setModules(res.modules);
    } catch (err) {
      setErrorMsg(extractErrorMessage(err, 'Failed to load extension modules'));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadModules();
  }, [loadModules]);

  const openInspector = (mod: ModuleDescriptor): void => {
    setInspectedModule(mod);
    setInspectorTab('preview');
    const schema = (mod.config_schema ?? { type: 'object', properties: {} }) as M3JsonSchema;
    setPreviewFormValue(buildSchemaDefaults(schema));
  };

  const handleToggleEnabled = async (mod: ModuleDescriptor, nextEnabled: boolean): Promise<void> => {
    setTogglingIds((prev) => ({ ...prev, [mod.id]: true }));
    setModules((prev) =>
      prev.map((m) => (m.id === mod.id ? { ...m, enabled: nextEnabled } : m)),
    );
    try {
      const updated = await client.patchModule(mod.id, { enabled: nextEnabled });
      setModules((prev) => prev.map((m) => (m.id === mod.id ? updated : m)));
      if (inspectedModule?.id === mod.id) {
        setInspectedModule(updated);
      }
      showSnackbar({
        message: `Module "${updated.name}" ${updated.enabled ? 'enabled' : 'disabled'}`,
      });
    } catch (err) {
      // Roll back optimistic toggle
      setModules((prev) =>
        prev.map((m) => (m.id === mod.id ? { ...m, enabled: mod.enabled } : m)),
      );
      showSnackbar({
        message: extractErrorMessage(err, 'Failed to update module state'),
        tone: 'error',
      });
    } finally {
      setTogglingIds((prev) => {
        const copy = { ...prev };
        delete copy[mod.id];
        return copy;
      });
    }
  };

  const parsedDialogSchema = useMemo<{
    schema: M3JsonSchema | null;
    error: string | null;
  }>(() => {
    try {
      const parsed: unknown = JSON.parse(modSchemaText);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { schema: null, error: 'Config schema must be a JSON object.' };
      }
      return { schema: parsed as M3JsonSchema, error: null };
    } catch (err) {
      return {
        schema: null,
        error: err instanceof Error ? err.message : 'Invalid JSON syntax',
      };
    }
  }, [modSchemaText]);

  const applyPreset = (preset: ModulePreset): void => {
    setModId(preset.id);
    setModName(preset.name);
    setModVersion(preset.version);
    setModDesc(preset.description);
    setModCapabilities(preset.capabilities);
    setModEventTypes(preset.eventTypes);
    setModSchemaText(JSON.stringify(preset.schema, null, 2));
    setRegisterError(null);
  };

  const resetDialog = (): void => {
    applyPreset(MODULE_PRESETS[2]!);
    setModEnabled(true);
    setDialogTab('editor');
  };

  const handleRegisterSubmit = async (): Promise<void> => {
    setRegisterError(null);
    const trimmedId = modId.trim();
    const trimmedName = modName.trim();

    if (!MODULE_ID_REGEX.test(trimmedId) || trimmedId === 'core') {
      setRegisterError(
        'Module ID must match ^[a-z][a-z0-9_]{1,47}$ and cannot be "core".',
      );
      return;
    }
    if (!trimmedName || trimmedName.length > 120) {
      setRegisterError('Display Name is required (1–120 characters).');
      return;
    }
    if (!parsedDialogSchema.schema || parsedDialogSchema.error) {
      setRegisterError(`Invalid config_schema JSON: ${parsedDialogSchema.error}`);
      return;
    }

    const req: CreateModuleRequest = {
      id: trimmedId,
      name: trimmedName,
      version: modVersion.trim() || '1.0.0',
      description: modDesc.trim() || undefined,
      enabled: modEnabled,
      capabilities: splitCommaList(modCapabilities),
      event_types: splitCommaList(modEventTypes),
      config_schema: parsedDialogSchema.schema as JsonSchemaObject,
    };

    setSubmitting(true);
    try {
      const created = await client.registerModule(req);
      setModules((prev) =>
        [...prev.filter((m) => m.id !== created.id), created].sort((a, b) =>
          a.id.localeCompare(b.id),
        ),
      );
      setRegisterOpen(false);
      resetDialog();
      showSnackbar({ message: `Module "${created.name}" registered` });
    } catch (err) {
      setRegisterError(extractErrorMessage(err, 'Failed to register module'));
    } finally {
      setSubmitting(false);
    }
  };

  const inspectedSchema = (inspectedModule?.config_schema ?? {
    type: 'object',
    properties: {},
  }) as M3JsonSchema;

  return (
    <div className="admin-page">
      <div className="admin-page-header">
        <div>
          <h2 className="m3-type-title-large">Dynamic Extension Module Registry</h2>
          <p className="m3-type-body-small">
            Enable, inspect JSON Schema forms, or register pluggable runtime modules without core
            server restarts.
          </p>
        </div>
        <div className="admin-header-actions">
          <M3Button variant="tonal" leadingIcon="refresh" onClick={() => void loadModules()}>
            Refresh
          </M3Button>
          <M3Button
            variant="filled"
            leadingIcon="add"
            onClick={() => {
              setRegisterError(null);
              setRegisterOpen(true);
            }}
          >
            Register Module
          </M3Button>
        </div>
      </div>

      {errorMsg && <M3Banner tone="error" message={errorMsg} />}

      {loading && modules.length === 0 ? (
        <div className="admin-center-loader">
          <M3CircularProgress ariaLabel="Loading modules" />
        </div>
      ) : modules.length === 0 ? (
        <M3Card variant="filled" padding="lg">
          <div className="admin-empty-box">
            <M3Icon name="extension" size={36} />
            <div className="m3-type-title-medium">No Extension Modules Registered</div>
            <div className="m3-type-body-medium admin-muted">
              Register a dynamic module with a JSON Schema configuration to extend YueGuard
              capabilities immediately.
            </div>
            <M3Button
              variant="filled"
              leadingIcon="add"
              onClick={() => setRegisterOpen(true)}
            >
              Register First Module
            </M3Button>
          </div>
        </M3Card>
      ) : (
        <div className="admin-modules-grid">
          {modules.map((mod) => (
            <M3Card key={mod.id} variant="elevated" padding="md" className="admin-module-card">
              <div className="admin-module-card__header">
                <div className="admin-module-card__titles">
                  <div className="admin-module-card__title-row">
                    <h3 className="m3-type-title-medium">{mod.name}</h3>
                    <M3Badge
                      tone={mod.builtin ? 'primary' : 'secondary'}
                      label={mod.builtin ? 'Built-in' : 'Dynamic'}
                    />
                  </div>
                  <div className="admin-module-card__meta">
                    <code className="admin-mono-pill">{mod.id}</code>
                    <span className="m3-type-body-small">v{mod.version}</span>
                    <span className="m3-type-body-small">
                      · {formatTimestamp(mod.updated_at, mod.builtin ? 'Built-in' : '—')}
                    </span>
                  </div>
                </div>
                <M3Switch
                  checked={mod.enabled}
                  disabled={Boolean(togglingIds[mod.id])}
                  ariaLabel={`Enable ${mod.name}`}
                  onChange={(next) => void handleToggleEnabled(mod, next)}
                />
              </div>

              {mod.description && (
                <p className="m3-type-body-medium admin-module-card__desc">{mod.description}</p>
              )}

              <div className="admin-module-card__chips">
                {mod.capabilities.map((cap) => (
                  <M3Chip key={cap} variant="assist" leadingIcon="bolt" label={cap} />
                ))}
                {mod.event_types.map((et) => (
                  <M3Chip key={et} variant="assist" leadingIcon="notifications" label={et} />
                ))}
              </div>

              <div className="admin-module-card__footer">
                <M3Button
                  variant="tonal"
                  size="sm"
                  leadingIcon="code"
                  onClick={() => openInspector(mod)}
                >
                  Inspect Schema &amp; Preview
                </M3Button>
              </div>
            </M3Card>
          ))}
        </div>
      )}

      {/* Schema Viewer & Live M3SchemaForm Preview SideSheet */}
      <M3SideSheet
        open={Boolean(inspectedModule)}
        onClose={() => setInspectedModule(null)}
        title={inspectedModule?.name ?? 'Module Schema'}
        subtitle={inspectedModule ? `${inspectedModule.id} · v${inspectedModule.version}` : undefined}
        width={520}
      >
        {inspectedModule && (
          <div className="admin-schema-inspector">
            <M3Tabs
              ariaLabel="Schema inspection view"
              activeKey={inspectorTab}
              onChange={(k) => setInspectorTab(k as 'preview' | 'raw')}
              tabs={[
                { key: 'preview', label: 'Interactive Form Preview', icon: 'tune' },
                { key: 'raw', label: 'Raw JSON Schema', icon: 'code' },
              ]}
            />

            {inspectorTab === 'preview' ? (
              <div className="admin-schema-inspector__pane">
                <p className="m3-type-body-small">
                  Interactive preview generated directly from <code>config_schema</code> via{' '}
                  <code>M3SchemaForm</code>.
                </p>
                <M3SchemaForm
                  schema={inspectedSchema}
                  value={previewFormValue}
                  onChange={setPreviewFormValue}
                />
                <M3Divider />
                <div>
                  <div className="m3-type-label-large">Live Resulting Config JSON</div>
                  <pre className="admin-code-block">
                    {JSON.stringify(previewFormValue, null, 2)}
                  </pre>
                </div>
              </div>
            ) : (
              <div className="admin-schema-inspector__pane">
                <pre className="admin-code-block">
                  {JSON.stringify(inspectedSchema, null, 2)}
                </pre>
              </div>
            )}
          </div>
        )}
      </M3SideSheet>

      {/* Register New Module Dialog */}
      <M3Dialog
        open={registerOpen}
        closeOnBackdrop={!submitting}
        closeOnEscape={!submitting}
        onClose={() => {
          if (!submitting) setRegisterOpen(false);
        }}
        title="Register Dynamic Extension Module"
        icon="extension"
        size="lg"
        actions={
          <>
            <M3Button
              variant="text"
              disabled={submitting}
              onClick={() => setRegisterOpen(false)}
            >
              Cancel
            </M3Button>
            <M3Button
              variant="filled"
              leadingIcon="add"
              loading={submitting}
              onClick={() => void handleRegisterSubmit()}
            >
              Register Module
            </M3Button>
          </>
        }
      >
        <div className="admin-register-dialog">
          <div className="admin-register-dialog__presets">
            <span className="m3-type-label-medium admin-muted">Quick Templates:</span>
            <div className="admin-chip-row">
              {MODULE_PRESETS.map((preset) => (
                <M3Chip
                  key={preset.label}
                  variant="assist"
                  leadingIcon="extension"
                  label={preset.label}
                  onClick={() => applyPreset(preset)}
                />
              ))}
            </div>
          </div>

          {registerError && <M3Banner tone="error" message={registerError} />}

          <div className="admin-form-grid">
            <M3TextField
              label="Module ID"
              required
              placeholder="e.g. focus_break"
              supportingText="Lowercase snake_case (^[a-z][a-z0-9_]{1,47}$)"
              value={modId}
              onChange={setModId}
            />
            <M3TextField
              label="Display Name"
              required
              placeholder="e.g. Focus Break Reminder"
              value={modName}
              onChange={setModName}
            />
            <M3TextField
              label="Version"
              placeholder="1.0.0"
              value={modVersion}
              onChange={setModVersion}
            />
            <div className="admin-switch-cell">
              <M3Switch
                label="Enabled on Registration"
                checked={modEnabled}
                onChange={setModEnabled}
              />
            </div>
          </div>

          <M3TextField
            label="Description"
            value={modDesc}
            onChange={setModDesc}
          />

          <div className="admin-form-grid">
            <M3TextField
              label="Capabilities (comma-separated)"
              placeholder="focus_break.v1"
              value={modCapabilities}
              onChange={setModCapabilities}
            />
            <M3TextField
              label="Event Types (comma-separated)"
              placeholder="break_triggered, break_completed"
              value={modEventTypes}
              onChange={setModEventTypes}
            />
          </div>

          <M3Tabs
            ariaLabel="Module schema editor tabs"
            activeKey={dialogTab}
            onChange={(k) => setDialogTab(k as 'editor' | 'preview')}
            tabs={[
              { key: 'editor', label: 'Config Schema (JSON)', icon: 'code' },
              { key: 'preview', label: 'Live M3SchemaForm Preview', icon: 'tune' },
            ]}
          />

          {dialogTab === 'editor' ? (
            <M3TextField
              label="Config Schema (JSON)"
              multiline
              rows={8}
              value={modSchemaText}
              onChange={setModSchemaText}
              errorText={parsedDialogSchema.error ?? undefined}
            />
          ) : parsedDialogSchema.schema ? (
            <M3Card variant="outlined" padding="md">
              <M3SchemaForm schema={parsedDialogSchema.schema} readOnly />
            </M3Card>
          ) : (
            <M3Banner
              tone="error"
              message={`Fix JSON schema syntax to preview: ${parsedDialogSchema.error}`}
            />
          )}
        </div>
      </M3Dialog>
    </div>
  );
}
