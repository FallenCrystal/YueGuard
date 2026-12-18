import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ModuleDescriptor } from '@yueguard/api-client';
import { ADMIN_ME, jsonResponse, renderAdminApp } from '../test/harness.tsx';

afterEach(() => {
  cleanup();
});

describe('ModulesPage (/admin/modules)', () => {
  it('toggles module switch, inspects schema via M3SchemaForm, and registers a dynamic module', async () => {
    const user = userEvent.setup();
    const store: ModuleDescriptor[] = [
      {
        id: 'app_usage',
        name: 'App Usage Guard',
        version: '1.0.0',
        description: 'Built-in app usage tracking and enforcement',
        enabled: true,
        builtin: true,
        capabilities: ['app_usage.v1'],
        event_types: ['session_ended'],
        config_schema: {
          type: 'object',
          properties: {
            strict_lock: { type: 'boolean', title: 'Strict Lock', default: true },
          },
        },
        created_at: '0001-01-01T00:00:00Z',
        updated_at: '0001-01-01T00:00:00Z',
      },
    ];

    let patchedEnabled: boolean | null = null;
    let registeredPayload: Record<string, unknown> | null = null;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) return jsonResponse(ADMIN_ME);
      if (url.endsWith('/api/v1/modules') && (!init?.method || init.method === 'GET')) {
        return jsonResponse({ modules: [...store] });
      }
      if (url.endsWith('/api/v1/modules/app_usage') && init?.method === 'PATCH') {
        const body = JSON.parse(String(init.body)) as { enabled: boolean };
        patchedEnabled = body.enabled;
        store[0] = { ...store[0]!, enabled: body.enabled };
        return jsonResponse(store[0]);
      }
      if (url.endsWith('/api/v1/modules') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as Record<string, unknown>;
        registeredPayload = body;
        const created: ModuleDescriptor = {
          id: String(body['id']),
          name: String(body['name']),
          version: String(body['version'] ?? '1.0.0'),
          description: typeof body['description'] === 'string' ? body['description'] : undefined,
          enabled: Boolean(body['enabled'] ?? true),
          builtin: false,
          capabilities: (body['capabilities'] as string[]) ?? [],
          event_types: (body['event_types'] as string[]) ?? [],
          config_schema: body['config_schema'] as ModuleDescriptor['config_schema'],
          created_at: '2026-12-18T10:30:00Z',
          updated_at: '2026-12-18T10:30:00Z',
        };
        store.push(created);
        return jsonResponse(created, 201);
      }
      return jsonResponse({});
    });

    renderAdminApp({
      initialRoute: '/modules',
      fetchImpl: fetchMock,
    });

    expect(await screen.findByText('App Usage Guard')).toBeInTheDocument();
    // Go zero-time ("0001-01-01T00:00:00Z") must NOT render year 0001
    expect(screen.queryByText(/0001/)).not.toBeInTheDocument();

    // Toggle M3Switch
    const modSwitch = screen.getByRole('switch', { name: 'Enable App Usage Guard' });
    await user.click(modSwitch);
    expect(patchedEnabled).toBe(false);

    // Open Schema Inspector & test interactive M3SchemaForm + Raw JSON tab
    await user.click(screen.getByRole('button', { name: /Inspect Schema/i }));
    expect(await screen.findByRole('switch', { name: 'Strict Lock' })).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: 'Raw JSON Schema' }));
    expect(screen.getByText(/"strict_lock"/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Close side sheet' }));

    // Register a new module via preset template in M3Dialog
    await user.click(screen.getByRole('button', { name: 'Register Module' }));
    await user.click(screen.getByRole('button', { name: 'Focus Break Reminder' }));
    await user.click(screen.getByRole('tab', { name: 'Live M3SchemaForm Preview' }));
    expect(await screen.findByText('Focus Break Settings')).toBeInTheDocument();

    const submitButtons = screen.getAllByRole('button', { name: 'Register Module' });
    await user.click(submitButtons[submitButtons.length - 1]!);

    expect(registeredPayload).toMatchObject({
      id: 'focus_break',
      name: 'Focus Break Reminder',
    });
    expect(await screen.findByText('Focus Break Reminder')).toBeInTheDocument();
  });
});
