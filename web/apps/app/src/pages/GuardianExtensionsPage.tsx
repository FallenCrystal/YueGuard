import React, { useCallback, useEffect, useState } from 'react';
import {
  isYueGuardApiError,
  type AppGroup,
  type JsonSchemaObject,
  type ModuleDescriptor,
} from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Chip,
  M3CircularProgress,
  M3Dialog,
  M3IconButton,
  M3List,
  M3ListItem,
  M3SchemaForm,
  M3Switch,
  M3TextField,
  buildSchemaDefaults,
  useM3Snackbar,
  type M3JsonSchema,
} from '@yueguard/m3';
import { useAppAuth } from '../context/AppAuthContext.tsx';

const DEFAULT_CUSTOM_SCHEMA = JSON.stringify(
  {
    type: 'object',
    properties: {
      interval_minutes: { type: 'integer', title: 'Interval (minutes)', minimum: 5, maximum: 120, default: 25 },
      strict_mode: { type: 'boolean', title: 'Strict Reminder', default: true },
    },
    required: ['interval_minutes'],
    additionalProperties: false,
  },
  null,
  2,
);

export function GuardianExtensionsPage() {
  const { client, user, group } = useAppAuth();
  const { showSnackbar } = useM3Snackbar();
  const [modules, setModules] = useState<ModuleDescriptor[]>([]);
  const [appGroups, setAppGroups] = useState<AppGroup[]>([]);
  const [loading, setLoading] = useState(true);
  const [inspectMod, setInspectMod] = useState<ModuleDescriptor | null>(null);

  // Register custom module dialog
  const [regOpen, setRegOpen] = useState(false);
  const [modId, setModId] = useState('');
  const [modName, setModName] = useState('');
  const [modVersion, setModVersion] = useState('1.0.0');
  const [modDesc, setModDesc] = useState('');
  const [modEvents, setModEvents] = useState('break_triggered');
  const [modSchemaText, setModSchemaText] = useState(DEFAULT_CUSTOM_SCHEMA);
  const [regError, setRegError] = useState<string | null>(null);
  const [savingMod, setSavingMod] = useState(false);

  // App group dialog
  const [agDialogOpen, setAgDialogOpen] = useState(false);
  const [editingAg, setEditingAg] = useState<AppGroup | null>(null);
  const [agName, setAgName] = useState('');
  const [agPackages, setAgPackages] = useState('');
  const [savingAg, setSavingAg] = useState(false);

  const canManageModules = user?.is_admin || user?.role === 'OWNER';

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [modRes, agRes] = await Promise.all([
        client.listModules(),
        group?.id ? client.listAppGroups(group.id) : Promise.resolve({ app_groups: [] }),
      ]);
      setModules(modRes.modules ?? []);
      setAppGroups(agRes.app_groups ?? []);
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to load extensions.',
        tone: 'error',
      });
    } finally {
      setLoading(false);
    }
  }, [client, group?.id, showSnackbar]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleToggleModule = async (mod: ModuleDescriptor, enabled: boolean) => {
    try {
      const updated = await client.patchModule(mod.id, { enabled });
      setModules((prev) => prev.map((m) => (m.id === mod.id ? updated : m)));
      showSnackbar({ message: `${mod.name} ${enabled ? 'enabled' : 'disabled'}.` });
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to toggle module.',
        tone: 'error',
      });
    }
  };

  const handleRegisterModule = async (e: React.FormEvent) => {
    e.preventDefault();
    setRegError(null);
    let parsedSchema: JsonSchemaObject | undefined;
    try {
      parsedSchema = JSON.parse(modSchemaText) as JsonSchemaObject;
    } catch {
      setRegError('Config Schema must be valid JSON.');
      return;
    }
    setSavingMod(true);
    try {
      const created = await client.registerModule({
        id: modId.trim(),
        name: modName.trim(),
        version: modVersion.trim() || '1.0.0',
        description: modDesc.trim() || undefined,
        enabled: true,
        capabilities: [`${modId.trim()}.v1`],
        config_schema: parsedSchema,
        event_types: modEvents
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setModules((prev) => [...prev, created]);
      setRegOpen(false);
      setModId('');
      setModName('');
      setModDesc('');
      showSnackbar({ message: `Registered extension module "${created.name}".` });
    } catch (err) {
      setRegError(
        isYueGuardApiError(err) ? `${err.code}: ${err.message}` : 'Failed to register module.',
      );
    } finally {
      setSavingMod(false);
    }
  };

  const openAgDialog = (ag?: AppGroup) => {
    setEditingAg(ag ?? null);
    setAgName(ag?.name ?? '');
    setAgPackages((ag?.packages ?? []).join('\n'));
    setAgDialogOpen(true);
  };

  const handleSaveAg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!group?.id || !agName.trim()) return;
    const packages = agPackages
      .split(/[\n,]/)
      .map((p) => p.trim())
      .filter(Boolean);
    setSavingAg(true);
    try {
      if (editingAg) {
        // CRITICAL: Always pass BOTH name and full packages on PUT.
        await client.updateAppGroup(group.id, editingAg.id, { name: agName.trim(), packages });
        showSnackbar({ message: `Updated App Group "${agName.trim()}".` });
      } else {
        await client.createAppGroup(group.id, { name: agName.trim(), packages });
        showSnackbar({ message: `Created App Group "${agName.trim()}".` });
      }
      setAgDialogOpen(false);
      await loadData();
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to save App Group.',
        tone: 'error',
      });
    } finally {
      setSavingAg(false);
    }
  };

  const handleDeleteAg = async (ag: AppGroup) => {
    if (!group?.id) return;
    try {
      await client.deleteAppGroup(group.id, ag.id);
      showSnackbar({ message: `Deleted App Group "${ag.name}".` });
      await loadData();
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to delete App Group.',
        tone: 'error',
      });
    }
  };

  if (loading && modules.length === 0) {
    return (
      <div className="yg-center-pad">
        <M3CircularProgress ariaLabel="Loading extension modules" />
      </div>
    );
  }

  return (
    <div className="yg-stack-md">
      <M3Card variant="outlined" padding="md" className="yg-stack-sm">
        <div className="yg-row-between yg-wrap-gap">
          <div>
            <h2 className="m3-type-title-medium">Extension Module Registry</h2>
            <p className="m3-type-body-small yg-muted">
              Pluggable GuardModules dynamically render device configuration forms from JSON Schema.
            </p>
          </div>
          {canManageModules && (
            <M3Button
              variant="filled"
              size="sm"
              leadingIcon="add"
              onClick={() => {
                setRegError(null);
                setRegOpen(true);
              }}
            >
              Register Module
            </M3Button>
          )}
        </div>

        <div className="yg-device-grid">
          {modules.map((mod) => (
            <M3Card key={mod.id} variant="filled" padding="md" className="yg-stack-sm">
              <div className="yg-row-between yg-wrap-gap">
                <div className="yg-minw0">
                  <h3 className="m3-type-title-medium yg-break">{mod.name}</h3>
                  <div className="m3-type-body-small yg-muted yg-break">
                    {mod.id} · v{mod.version}
                  </div>
                </div>
                {canManageModules ? (
                  <M3Switch
                    checked={mod.enabled}
                    onChange={(checked) => void handleToggleModule(mod, checked)}
                    ariaLabel={`Enable ${mod.name}`}
                  />
                ) : (
                  <M3Chip label={mod.enabled ? 'Enabled' : 'Disabled'} variant="assist" />
                )}
              </div>
              {mod.description && (
                <p className="m3-type-body-small yg-break">{mod.description}</p>
              )}
              <div className="yg-chip-wrap">
                {mod.builtin && <M3Chip label="Built-in" variant="assist" />}
                {mod.event_types.slice(0, 3).map((et) => (
                  <M3Chip key={et} label={et} variant="assist" />
                ))}
              </div>
              <div className="yg-row-end">
                <M3Button
                  variant="text"
                  size="sm"
                  leadingIcon="code"
                  onClick={() => setInspectMod(mod)}
                >
                  Inspect Schema
                </M3Button>
              </div>
            </M3Card>
          ))}
        </div>
      </M3Card>

      {/* Group-Level App Groups CRUD */}
      <M3Card variant="outlined" padding="md" className="yg-stack-sm">
        <div className="yg-row-between yg-wrap-gap">
          <div>
            <h2 className="m3-type-title-medium">Guard Group App Groups</h2>
            <p className="m3-type-body-small yg-muted">
              Changes bump group policy version and sync to active devices immediately.
            </p>
          </div>
          <M3Button
            variant="tonal"
            size="sm"
            leadingIcon="add"
            onClick={() => openAgDialog()}
          >
            New App Group
          </M3Button>
        </div>

        {appGroups.length === 0 ? (
          <p className="m3-type-body-small yg-muted">No App Groups defined in this Guard Group.</p>
        ) : (
          <M3List divided ariaLabel="Guard group app groups">
            {appGroups.map((ag) => (
              <M3ListItem
                key={ag.id}
                headline={<span className="yg-break">{ag.name}</span>}
                supportingText={
                  <span className="yg-break">
                    {ag.packages.length > 0 ? ag.packages.join(', ') : 'Empty'}
                  </span>
                }
                trailing={
                  <div className="yg-row-gap">
                    <M3IconButton
                      icon="edit"
                      ariaLabel={`Edit ${ag.name}`}
                      onClick={() => openAgDialog(ag)}
                    />
                    <M3IconButton
                      icon="delete"
                      ariaLabel={`Delete ${ag.name}`}
                      onClick={() => void handleDeleteAg(ag)}
                    />
                  </div>
                }
              />
            ))}
          </M3List>
        )}
      </M3Card>

      {/* Schema Preview Dialog */}
      <M3Dialog
        open={Boolean(inspectMod)}
        onClose={() => setInspectMod(null)}
        title={inspectMod ? `${inspectMod.name} Schema` : 'Module Schema'}
        icon="extension"
        size="md"
      >
        {inspectMod?.config_schema ? (
          <M3SchemaForm
            schema={inspectMod.config_schema as M3JsonSchema}
            value={
              (buildSchemaDefaults(inspectMod.config_schema as M3JsonSchema) as Record<
                string,
                unknown
              >) ?? {}
            }
            readOnly
          />
        ) : (
          <p className="m3-type-body-small yg-muted">No JSON Schema defined for this module.</p>
        )}
      </M3Dialog>

      {/* Register Custom Module Dialog */}
      <M3Dialog
        open={regOpen}
        onClose={() => setRegOpen(false)}
        title="Register Dynamic Extension Module"
        icon="extension"
        size="md"
      >
        <form className="yg-stack-md" onSubmit={handleRegisterModule}>
          {regError && <M3Banner tone="error" message={regError} />}
          <div className="yg-form-grid-2">
            <M3TextField
              label="Module ID"
              value={modId}
              onChange={setModId}
              placeholder="focus_break"
              required
            />
            <M3TextField
              label="Display Name"
              value={modName}
              onChange={setModName}
              placeholder="Focus Break Reminder"
              required
            />
          </div>
          <div className="yg-form-grid-2">
            <M3TextField
              label="Version"
              value={modVersion}
              onChange={setModVersion}
              placeholder="1.0.0"
            />
            <M3TextField
              label="Event Types (comma-separated)"
              value={modEvents}
              onChange={setModEvents}
              placeholder="break_triggered, break_completed"
            />
          </div>
          <M3TextField
            label="Description"
            value={modDesc}
            onChange={setModDesc}
            placeholder="Reminds guarded user to take periodic breaks"
          />
          <M3TextField
            label="JSON Config Schema"
            value={modSchemaText}
            onChange={setModSchemaText}
            multiline
            rows={7}
          />
          <div className="yg-row-end yg-row-gap yg-wrap-gap">
            <M3Button variant="text" onClick={() => setRegOpen(false)}>
              Cancel
            </M3Button>
            <M3Button type="submit" variant="filled" loading={savingMod}>
              Register Module
            </M3Button>
          </div>
        </form>
      </M3Dialog>

      {/* App Group Dialog */}
      <M3Dialog
        open={agDialogOpen}
        onClose={() => setAgDialogOpen(false)}
        title={editingAg ? 'Edit App Group' : 'Create App Group'}
        icon="category"
        size="sm"
      >
        <form className="yg-stack-md" onSubmit={handleSaveAg}>
          <M3TextField
            label="Group Name"
            value={agName}
            onChange={setAgName}
            required
          />
          <M3TextField
            label="Packages (one per line or comma-separated)"
            value={agPackages}
            onChange={setAgPackages}
            multiline
            rows={4}
          />
          <div className="yg-row-end yg-row-gap yg-wrap-gap">
            <M3Button variant="text" onClick={() => setAgDialogOpen(false)}>
              Cancel
            </M3Button>
            <M3Button type="submit" variant="filled" loading={savingAg}>
              Save Group
            </M3Button>
          </div>
        </form>
      </M3Dialog>
    </div>
  );
}
