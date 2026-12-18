import React, { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  M3Banner,
  M3BottomSheet,
  M3Button,
  M3Chip,
  M3DataTable,
  M3Dialog,
  M3NavigationBar,
  M3NavigationDrawer,
  M3NavigationRail,
  M3PresenceTimeline,
  M3SegmentedButton,
  M3Select,
  M3SideSheet,
  M3SnackbarProvider,
  M3StatusPill,
  M3Switch,
  M3Tabs,
  M3TextField,
  M3ThemeProvider,
  M3UsageBarChart,
  M3_PRESENCE_STATES,
  useM3Snackbar,
} from '../../index.ts';

afterEach(() => {
  cleanup();
});

function withTheme(node: React.ReactNode): React.JSX.Element {
  return (
    <M3ThemeProvider>
      <M3SnackbarProvider>{node}</M3SnackbarProvider>
    </M3ThemeProvider>
  );
}

describe('@yueguard/m3 component primitives', () => {
  it('renders M3StatusPill for all 8 YueGuard PresenceState values with distinct data-presence-state', () => {
    const { container } = render(
      withTheme(
        <div>
          {M3_PRESENCE_STATES.map((st) => (
            <M3StatusPill key={st} state={st} />
          ))}
        </div>,
      ),
    );

    for (const st of M3_PRESENCE_STATES) {
      const el = container.querySelector(`[data-presence-state="${st}"]`);
      expect(el, `missing pill for ${st}`).not.toBeNull();
    }
    expect(screen.getByText('Interrupted (Killed)')).toBeInTheDocument();
    expect(screen.getByText('Standby')).toBeInTheDocument();
  });

  it('toggles M3Switch role=switch and respects disabled state', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    function Demo(): React.JSX.Element {
      const [checked, setChecked] = useState(false);
      return (
        <>
          <M3Switch
            label="Enable Module"
            checked={checked}
            onChange={(next) => {
              setChecked(next);
              onChange(next);
            }}
          />
          <M3Switch label="Locked Switch" checked={true} disabled onChange={onChange} />
        </>
      );
    }

    render(withTheme(<Demo />));
    const sw = screen.getByRole('switch', { name: 'Enable Module' });
    expect(sw).toHaveAttribute('aria-checked', 'false');
    await user.click(sw);
    expect(sw).toHaveAttribute('aria-checked', 'true');
    expect(onChange).toHaveBeenCalledWith(true);

    const locked = screen.getByRole('switch', { name: 'Locked Switch' });
    expect(locked).toBeDisabled();
    await user.click(locked);
    expect(onChange).toHaveBeenCalledTimes(1);
  });

  it('opens and dismisses M3Dialog, M3SideSheet, and M3BottomSheet via Escape and backdrop', async () => {
    const user = userEvent.setup();
    const onDialogClose = vi.fn();
    const onSideClose = vi.fn();
    const onBottomClose = vi.fn();

    const { rerender } = render(
      withTheme(
        <M3Dialog open title="Confirm Revoke" description="Permanent action" onClose={onDialogClose}>
          <p>Body</p>
        </M3Dialog>,
      ),
    );

    expect(screen.getByRole('dialog', { name: 'Confirm Revoke' })).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(onDialogClose).toHaveBeenCalledTimes(1);

    rerender(
      withTheme(
        <M3SideSheet open title="Device Inspector" subtitle="dev_1" onClose={onSideClose}>
          <p>Inspector body</p>
        </M3SideSheet>,
      ),
    );
    expect(screen.getByRole('dialog', { name: 'Device Inspector' })).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(onSideClose).toHaveBeenCalledTimes(1);

    rerender(
      withTheme(
        <M3BottomSheet open title="Quick Action" onClose={onBottomClose}>
          <p>Bottom content</p>
        </M3BottomSheet>,
      ),
    );
    expect(screen.getByRole('dialog', { name: 'Quick Action' })).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(onBottomClose).toHaveBeenCalledTimes(1);
  });

  it('supports keyboard ArrowRight/ArrowLeft/Home/End navigation in M3Tabs', async () => {
    const user = userEvent.setup();
    function TabsDemo(): React.JSX.Element {
      const [active, setActive] = useState('preview');
      return (
        <M3Tabs
          activeKey={active}
          onChange={setActive}
          tabs={[
            { key: 'preview', label: 'Preview' },
            { key: 'schema', label: 'JSON Schema' },
            { key: 'events', label: 'Events' },
          ]}
        />
      );
    }

    render(withTheme(<TabsDemo />));
    const tab1 = screen.getByRole('tab', { name: 'Preview' });
    tab1.focus();
    expect(tab1).toHaveAttribute('aria-selected', 'true');

    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('tab', { name: 'JSON Schema' })).toHaveAttribute('aria-selected', 'true');

    await user.keyboard('{End}');
    expect(screen.getByRole('tab', { name: 'Events' })).toHaveAttribute('aria-selected', 'true');

    await user.keyboard('{Home}');
    expect(screen.getByRole('tab', { name: 'Preview' })).toHaveAttribute('aria-selected', 'true');
  });

  it('renders M3NavigationBar, M3NavigationRail, and M3NavigationDrawer with aria-current="page"', async () => {
    const user = userEvent.setup();
    const onSelect = vi.fn();
    const items = [
      { key: 'dash', label: 'Dashboard', icon: 'dashboard' as const },
      { key: 'fleet', label: 'Fleet', icon: 'devices' as const, badge: 3 },
    ];

    render(
      withTheme(
        <div>
          <M3NavigationBar items={items} activeKey="dash" onSelect={onSelect} ariaLabel="Bottom nav" />
          <M3NavigationRail items={items} activeKey="fleet" onSelect={onSelect} ariaLabel="Rail nav" />
          <M3NavigationDrawer items={items} activeKey="dash" onSelect={onSelect} ariaLabel="Drawer nav" />
        </div>,
      ),
    );

    const activeButtons = screen.getAllByRole('button', { current: 'page' });
    expect(activeButtons).toHaveLength(3);

    await user.click(screen.getAllByRole('button', { name: /Fleet/i })[0]!);
    expect(onSelect).toHaveBeenCalledWith('fleet');
  });

  it('sorts, filters, and clicks rows in M3DataTable', async () => {
    const user = userEvent.setup();
    const onRowClick = vi.fn();
    const rows = [
      { id: '1', name: 'Zulu Phone', count: 5 },
      { id: '2', name: 'Alpha Tablet', count: 1 },
    ];

    render(
      withTheme(
        <M3DataTable
          rows={rows}
          getRowKey={(r) => r.id}
          searchable
          searchPlaceholder="Find device"
          onRowClick={onRowClick}
          columns={[
            { key: 'name', header: 'Device', sortable: true, sortValue: (r) => r.name, render: (r) => r.name },
            { key: 'count', header: 'Interruptions', sortable: true, sortValue: (r) => r.count, render: (r) => r.count },
          ]}
        />,
      ),
    );

    const sortBtn = screen.getByRole('button', { name: 'Device' });
    await user.click(sortBtn);
    const th = sortBtn.closest('th');
    expect(th).toHaveAttribute('aria-sort', 'ascending');

    const cellsAsc = screen.getAllByRole('cell');
    expect(cellsAsc[0]).toHaveTextContent('Alpha Tablet');

    await user.type(screen.getByLabelText('Find device'), 'Zulu');
    expect(screen.queryByText('Alpha Tablet')).not.toBeInTheDocument();
    await user.click(screen.getByText('Zulu Phone'));
    expect(onRowClick).toHaveBeenCalledWith(rows[0]);
  });

  it('renders M3UsageBarChart SVG bars with threshold and M3PresenceTimeline entries', async () => {
    const user = userEvent.setup();
    const onBarClick = vi.fn();

    render(
      withTheme(
        <div>
          <M3UsageBarChart
            title="Daily Usage"
            unit="min"
            thresholdValue={60}
            thresholdLabel="Quota 60m"
            onBarClick={onBarClick}
            data={[
              { id: 'mon', label: 'Mon', value: 45, tone: 'primary' },
              { id: 'tue', label: 'Tue', value: 75, tone: 'error' },
            ]}
          />
          <M3PresenceTimeline
            entries={[
              {
                id: 'e1',
                timestamp: '2026-12-18 10:00',
                state: 'INTERRUPTED_KILLED',
                title: 'Process killed',
                downtimeMs: 12400,
                exitReason: 'SIGKILL',
              },
            ]}
          />
        </div>,
      ),
    );

    expect(screen.getByRole('img', { name: /Daily Usage/i })).toBeInTheDocument();
    expect(screen.getByText('Quota 60m')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Mon: 45 min' }));
    expect(onBarClick).toHaveBeenCalledWith(expect.objectContaining({ id: 'mon' }));

    expect(screen.getByText('12.4s downtime')).toBeInTheDocument();
    expect(screen.getByText('Exit: SIGKILL')).toBeInTheDocument();
  });

  it('safely escapes untrusted HTML/XSS strings and drives Snackbar, Banner, TextField, Select, Chip, SegmentedButton', async () => {
    const user = userEvent.setup();
    const xssPayload = '<img src=x onerror="window.__xss=1">';

    function ControlsDemo(): React.JSX.Element {
      const { showSnackbar } = useM3Snackbar();
      const [val, setVal] = useState(xssPayload);
      const [sel, setSel] = useState('a');
      const [seg, setSeg] = useState('one');
      return (
        <div>
          <M3Banner tone="error" title={xssPayload} message="Safe text rendering" />
          <M3TextField label="Device Name" value={val} onChange={setVal} errorText="Invalid input" />
          <M3Select
            label="Category"
            value={sel}
            onChange={setSel}
            options={[
              { value: 'a', label: 'Alpha' },
              { value: 'b', label: 'Beta' },
            ]}
          />
          <M3Chip variant="filter" selected label="Critical" onClick={() => {}} />
          <M3SegmentedButton
            value={seg}
            onChange={setSeg}
            options={[
              { value: 'one', label: 'One' },
              { value: 'two', label: 'Two' },
            ]}
          />
          <M3Button onClick={() => showSnackbar({ message: 'Saved OK', tone: 'default' })}>
            Trigger Toast
          </M3Button>
        </div>
      );
    }

    render(withTheme(<ControlsDemo />));
    expect(screen.getByText(xssPayload)).toBeInTheDocument();
    expect((window as unknown as Record<string, unknown>)['__xss']).toBeUndefined();
    expect(screen.getByLabelText('Device Name')).toHaveAttribute('aria-invalid', 'true');

    await user.click(screen.getByRole('button', { name: 'Trigger Toast' }));
    expect(screen.getByText('Saved OK')).toBeInTheDocument();
  });

  it('dismisses only the top-most stacked overlay on Escape and blocks Escape leakage when closeOnEscape=false', async () => {
    const user = userEvent.setup();
    const onSheetClose = vi.fn();
    const onDialogClose = vi.fn();

    function StackedDemo({ lockDialog }: { lockDialog: boolean }): React.JSX.Element {
      const [sheetOpen, setSheetOpen] = useState(true);
      const [dialogOpen, setDialogOpen] = useState(true);
      return (
        <>
          <M3SideSheet
            open={sheetOpen}
            title="Device Inspector"
            onClose={() => {
              onSheetClose();
              setSheetOpen(false);
            }}
          >
            <p>Inspector body</p>
          </M3SideSheet>
          <M3Dialog
            open={dialogOpen}
            title="Confirm Revoke"
            closeOnEscape={!lockDialog}
            onClose={() => {
              onDialogClose();
              setDialogOpen(false);
            }}
          >
            <p>Confirm body</p>
          </M3Dialog>
        </>
      );
    }

    // 1. When top dialog has closeOnEscape=false (e.g. revoking in-flight), Escape dismisses NEITHER
    const { rerender } = render(withTheme(<StackedDemo lockDialog={true} />));
    await user.keyboard('{Escape}');
    expect(onDialogClose).not.toHaveBeenCalled();
    expect(onSheetClose).not.toHaveBeenCalled();
    expect(screen.getByRole('dialog', { name: 'Confirm Revoke' })).toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Device Inspector' })).toBeInTheDocument();

    // 2. When top dialog allows Escape, first Escape closes ONLY the dialog; second closes the side sheet
    rerender(withTheme(<StackedDemo lockDialog={false} />));
    await user.keyboard('{Escape}');
    expect(onDialogClose).toHaveBeenCalledTimes(1);
    expect(onSheetClose).not.toHaveBeenCalled();
    expect(screen.queryByRole('dialog', { name: 'Confirm Revoke' })).not.toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Device Inspector' })).toBeInTheDocument();

    await user.keyboard('{Escape}');
    expect(onSheetClose).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('dialog', { name: 'Device Inspector' })).not.toBeInTheDocument();
  });

  it('draws zero-value bars at height 0 on the baseline and applies scrollable minWidth for 24-bar charts', () => {
    const hourlyData = Array.from({ length: 24 }, (_, hr) => ({
      id: `h-${hr}`,
      label: `${hr}h`,
      value: hr === 0 ? 0 : hr * 2,
    }));

    const { container } = render(
      withTheme(<M3UsageBarChart title="24h Hourly Usage" data={hourlyData} height={220} />),
    );

    const svg = container.querySelector('svg.m3-chart__svg');
    expect(svg).not.toBeNull();
    expect(svg?.getAttribute('style')).toContain('min-width:');

    const rects = container.querySelectorAll('svg.m3-chart__svg rect');
    expect(rects).toHaveLength(24);
    // First bar has value 0 -> height must be 0 at baseline y = 220 - 34 = 186 (never protruding below baseline)
    expect(rects[0]?.getAttribute('height')).toBe('0');
    expect(rects[0]?.getAttribute('y')).toBe('186');
    // Non-zero bar draws upward above baseline
    expect(Number(rects[1]?.getAttribute('height'))).toBeGreaterThan(0);
    expect(Number(rects[1]?.getAttribute('y'))).toBeLessThan(186);
  });
});
