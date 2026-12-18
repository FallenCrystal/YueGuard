import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  M3SchemaForm,
  M3ThemeProvider,
  buildSchemaDefaults,
  validateAgainstJsonSchema,
  type M3JsonSchema,
} from '../../index.ts';

afterEach(() => {
  cleanup();
});

const FOCUS_BREAK_SCHEMA: M3JsonSchema = {
  type: 'object',
  title: 'Focus Break Configuration',
  required: ['reminder_message', 'interval_minutes'],
  properties: {
    reminder_message: {
      type: 'string',
      title: 'Reminder Message',
      minLength: 3,
      maxLength: 50,
      default: 'Time to rest your eyes',
    },
    interval_minutes: {
      type: 'integer',
      title: 'Interval Minutes',
      minimum: 5,
      maximum: 120,
      default: 25,
    },
    strict_mode: {
      type: 'boolean',
      title: 'Strict Mode',
      default: true,
    },
    tone: {
      type: 'string',
      title: 'Reminder Tone',
      enum: ['gentle', 'firm', 'silent'],
      default: 'gentle',
    },
    exempt_tags: {
      type: 'array',
      title: 'Exempt Tags',
      minItems: 1,
      maxItems: 3,
      items: { type: 'string' },
      default: ['study'],
    },
    quiet_hours: {
      type: 'object',
      title: 'Quiet Hours',
      properties: {
        enabled: { type: 'boolean', title: 'Quiet Enabled', default: false },
      },
    },
  },
};

describe('M3SchemaForm & JSON Schema helpers', () => {
  it('hydrates defaults via buildSchemaDefaults and validates constraints accurately', () => {
    const defaults = buildSchemaDefaults(FOCUS_BREAK_SCHEMA);
    expect(defaults).toEqual({
      reminder_message: 'Time to rest your eyes',
      interval_minutes: 25,
      strict_mode: true,
      tone: 'gentle',
      exempt_tags: ['study'],
      quiet_hours: { enabled: false },
    });

    expect(validateAgainstJsonSchema(FOCUS_BREAK_SCHEMA, defaults)).toEqual({});

    const bad = {
      reminder_message: 'hi',
      interval_minutes: 25.5,
      strict_mode: true,
      tone: 'loud',
      exempt_tags: [],
      quiet_hours: { enabled: false },
    };
    const errs = validateAgainstJsonSchema(FOCUS_BREAK_SCHEMA, bad);
    expect(errs['reminder_message']).toContain('Minimum length');
    expect(errs['interval_minutes']).toContain('integer');
    expect(errs['tone']).toContain('Must be one of');
    expect(errs['exempt_tags']).toContain('at least 1');
  });

  it('renders controls for all schema types, blocks invalid submit, and submits valid data', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn();

    render(
      <M3ThemeProvider>
        <M3SchemaForm schema={FOCUS_BREAK_SCHEMA} onSubmit={onSubmit} />
      </M3ThemeProvider>,
    );

    expect(screen.getByText('Focus Break Configuration')).toBeInTheDocument();
    const msgInput = screen.getByLabelText(/Reminder Message/i);
    expect(msgInput).toHaveValue('Time to rest your eyes');

    // Make message too short and verify submit is blocked with inline alert
    await user.clear(msgInput);
    await user.type(msgInput, 'ab');
    await user.click(screen.getByRole('button', { name: 'Save Configuration' }));
    expect(onSubmit).not.toHaveBeenCalled();
    expect(screen.getByText(/Minimum length is 3/i)).toBeInTheDocument();

    // Fix message and add an array chip
    await user.clear(msgInput);
    await user.type(msgInput, 'Stretch break');
    await user.type(screen.getByLabelText('Add Exempt Tags'), 'reading');
    await user.click(screen.getByRole('button', { name: 'Add' }));
    expect(screen.getByText('reading')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Save Configuration' }));
    expect(onSubmit).toHaveBeenCalledWith(
      expect.objectContaining({
        reminder_message: 'Stretch break',
        interval_minutes: 25,
        strict_mode: true,
        tone: 'gentle',
        exempt_tags: ['study', 'reading'],
      }),
    );
  });

  it('disables edits and hides submit button in readOnly preview mode', () => {
    render(
      <M3ThemeProvider>
        <M3SchemaForm schema={FOCUS_BREAK_SCHEMA} readOnly onSubmit={vi.fn()} />
      </M3ThemeProvider>,
    );

    expect(screen.getByLabelText(/Reminder Message/i)).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Save Configuration' })).not.toBeInTheDocument();
  });

  it('coerces integer and boolean array items cleanly (app_usage default_warn_thresholds_sec)', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn();

    const APP_USAGE_SCHEMA: M3JsonSchema = {
      type: 'object',
      title: 'App Usage Configuration',
      properties: {
        default_unlock_ttl_sec: {
          type: 'integer',
          minimum: 60,
          maximum: 86400,
          default: 900,
        },
        default_warn_thresholds_sec: {
          type: 'array',
          title: 'Warn Thresholds',
          maxItems: 10,
          items: { type: 'integer', minimum: 1, maximum: 86400 },
        },
        flag_sequence: {
          type: 'array',
          title: 'Flag Sequence',
          items: { type: 'boolean' },
        },
      },
    };

    render(
      <M3ThemeProvider>
        <M3SchemaForm schema={APP_USAGE_SCHEMA} onSubmit={onSubmit} />
      </M3ThemeProvider>,
    );

    const thresholdInput = screen.getByLabelText('Add Warn Thresholds');
    expect(thresholdInput).toHaveAttribute('type', 'number');
    expect(thresholdInput).toHaveAttribute('step', '1');

    // Non-integer value rejected inline
    await user.type(thresholdInput, '12.5');
    const addButtons = screen.getAllByRole('button', { name: 'Add' });
    await user.click(addButtons[0]!);
    expect(screen.getByText(/whole integer/i)).toBeInTheDocument();

    // Valid integer value coerced to real number 300
    await user.clear(thresholdInput);
    await user.type(thresholdInput, '300');
    await user.click(addButtons[0]!);
    expect(screen.getByText('300')).toBeInTheDocument();

    // Boolean array item coerced to real boolean true
    const boolSelect = screen.getByLabelText('Add Flag Sequence');
    await user.selectOptions(boolSelect, 'true');
    await user.click(addButtons[1]!);

    await user.click(screen.getByRole('button', { name: 'Save Configuration' }));
    expect(onSubmit).toHaveBeenCalledTimes(1);
    const submitted = onSubmit.mock.calls[0]![0] as Record<string, unknown>;
    expect(submitted['default_warn_thresholds_sec']).toEqual([300]);
    expect(typeof (submitted['default_warn_thresholds_sec'] as unknown[])[0]).toBe('number');
    expect(submitted['flag_sequence']).toEqual([true]);
    expect(typeof (submitted['flag_sequence'] as unknown[])[0]).toBe('boolean');
  });

  it('catches nested object array item errors, respects optional minLength, clamps exclusiveMinimum, and handles null type', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn();

    const EDGE_SCHEMA: M3JsonSchema = {
      type: 'object',
      properties: {
        optional_note: {
          type: 'string',
          title: 'Optional Note',
          minLength: 3,
        },
        ratio: {
          type: 'number',
          title: 'Ratio',
          exclusiveMinimum: 0,
          maximum: 0.5,
        },
        reserved_null: {
          type: 'null',
          title: 'Reserved Null Field',
        },
        schedules: {
          type: 'array',
          items: {
            type: 'object',
            required: ['label'],
            properties: {
              label: { type: 'string', minLength: 2 },
              minutes: { type: 'integer', minimum: 1 },
            },
          },
        },
      },
    };

    const defaults = buildSchemaDefaults(EDGE_SCHEMA);
    // Optional minLength string omitted from defaults
    expect('optional_note' in defaults).toBe(false);
    // Bounded exclusiveMinimum (0, 0.5] clamped safely in range
    expect(typeof defaults['ratio']).toBe('number');
    expect(defaults['ratio'] as number).toBeGreaterThan(0);
    expect(defaults['ratio'] as number).toBeLessThanOrEqual(0.5);
    expect(defaults['reserved_null']).toBeNull();
    expect(validateAgainstJsonSchema(EDGE_SCHEMA, defaults)).toEqual({});

    // Nested object array validation errors must NOT be silently dropped
    const nestedErrs = validateAgainstJsonSchema(EDGE_SCHEMA, {
      ...defaults,
      schedules: [{ label: '', minutes: 5 }],
      reserved_null: 'not-null',
    });
    expect(nestedErrs['schedules']).toMatch(/Item 1:/i);
    expect(nestedErrs['reserved_null']).toMatch(/null/i);

    // Optional minLength string submits cleanly when untouched
    render(
      <M3ThemeProvider>
        <M3SchemaForm schema={EDGE_SCHEMA} onSubmit={onSubmit} />
      </M3ThemeProvider>,
    );
    expect(screen.getByLabelText('Reserved Null Field is null')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save Configuration' }));
    expect(onSubmit).toHaveBeenCalledTimes(1);
    expect(onSubmit.mock.calls[0]![0]).not.toHaveProperty('optional_note');
  });
});
