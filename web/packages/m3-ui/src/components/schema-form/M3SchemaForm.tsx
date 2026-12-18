import React, { useEffect, useState } from 'react';
import { M3Button } from '../actions/M3Button.tsx';
import { M3Card } from '../containment/M3Card.tsx';
import { M3Chip } from '../inputs/M3Chip.tsx';
import { M3Select } from '../inputs/M3Select.tsx';
import { M3Slider } from '../inputs/M3Slider.tsx';
import { M3Switch } from '../inputs/M3Switch.tsx';
import { M3TextField } from '../inputs/M3TextField.tsx';

export interface M3JsonSchema {
  type?: 'object' | 'string' | 'number' | 'integer' | 'boolean' | 'array' | 'null';
  title?: string;
  description?: string;
  default?: unknown;
  enum?: unknown[];
  required?: string[];
  properties?: Record<string, M3JsonSchema>;
  additionalProperties?: boolean | M3JsonSchema;
  items?: M3JsonSchema;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  [key: string]: unknown;
}

export interface M3SchemaFormProps {
  schema: M3JsonSchema;
  value?: Record<string, unknown>;
  onChange?: (next: Record<string, unknown>) => void;
  onSubmit?: (validated: Record<string, unknown>) => void | Promise<void>;
  readOnly?: boolean;
  disabled?: boolean;
  submitLabel?: string;
  submitting?: boolean;
  externalErrors?: Record<string, string>;
  className?: string;
}

const MAX_SCHEMA_DEPTH = 16;

function deepEqualJson(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

function buildFieldDefault(
  schema: M3JsonSchema,
  depth: number,
  isRequired = true,
): unknown {
  if (depth > MAX_SCHEMA_DEPTH) return undefined;
  if (schema.default !== undefined) {
    return structuredCloneSafe(schema.default);
  }
  if (schema.enum && schema.enum.length > 0) {
    return schema.enum[0];
  }
  switch (schema.type) {
    case 'boolean':
      return false;
    case 'integer':
    case 'number': {
      const lowerMin =
        typeof schema.minimum === 'number' && Number.isFinite(schema.minimum)
          ? schema.minimum
          : undefined;
      const lowerExcl =
        typeof schema.exclusiveMinimum === 'number' && Number.isFinite(schema.exclusiveMinimum)
          ? schema.exclusiveMinimum
          : undefined;
      const upperMax =
        typeof schema.maximum === 'number' && Number.isFinite(schema.maximum)
          ? schema.maximum
          : undefined;
      const upperExcl =
        typeof schema.exclusiveMaximum === 'number' && Number.isFinite(schema.exclusiveMaximum)
          ? schema.exclusiveMaximum
          : undefined;

      if (lowerMin !== undefined) {
        return lowerMin;
      }
      if (lowerExcl !== undefined) {
        if (schema.type === 'integer') {
          const candidate = Math.floor(lowerExcl) + 1;
          if (upperMax !== undefined && candidate > upperMax) return Math.floor(upperMax);
          if (upperExcl !== undefined && candidate >= upperExcl) return Math.ceil(upperExcl) - 1;
          return candidate;
        }
        const upper =
          upperMax !== undefined && upperExcl !== undefined
            ? Math.min(upperMax, upperExcl)
            : (upperMax ?? upperExcl);
        if (upper !== undefined && upper - lowerExcl <= 1) {
          return (lowerExcl + upper) / 2;
        }
        return lowerExcl + 1;
      }
      if (upperMax !== undefined && 0 > upperMax) return upperMax;
      if (upperExcl !== undefined && 0 >= upperExcl) {
        return schema.type === 'integer' ? Math.ceil(upperExcl) - 1 : upperExcl - 1;
      }
      return 0;
    }
    case 'string':
      if (!isRequired && typeof schema.minLength === 'number' && schema.minLength > 0) {
        return undefined;
      }
      return '';
    case 'array':
      return [];
    case 'object': {
      const obj: Record<string, unknown> = {};
      const requiredSet = new Set(schema.required ?? []);
      if (schema.properties) {
        for (const [k, propSchema] of Object.entries(schema.properties)) {
          const def = buildFieldDefault(propSchema, depth + 1, requiredSet.has(k));
          if (def !== undefined) {
            obj[k] = def;
          }
        }
      }
      return obj;
    }
    case 'null':
      return null;
    default:
      if (schema.properties) {
        const obj: Record<string, unknown> = {};
        const requiredSet = new Set(schema.required ?? []);
        for (const [k, propSchema] of Object.entries(schema.properties)) {
          const def = buildFieldDefault(propSchema, depth + 1, requiredSet.has(k));
          if (def !== undefined) {
            obj[k] = def;
          }
        }
        return obj;
      }
      return '';
  }
}

function structuredCloneSafe<T>(val: T): T {
  try {
    return JSON.parse(JSON.stringify(val)) as T;
  } catch {
    return val;
  }
}

export function buildSchemaDefaults(schema: M3JsonSchema): Record<string, unknown> {
  const result = buildFieldDefault({ type: 'object', ...schema }, 0, true);
  if (result && typeof result === 'object' && !Array.isArray(result)) {
    return result as Record<string, unknown>;
  }
  return {};
}

function countRunes(str: string): number {
  return Array.from(str).length;
}

function validateNode(
  schema: M3JsonSchema,
  value: unknown,
  path: string,
  errors: Record<string, string>,
  depth: number,
  isRequired = true,
): void {
  if (depth > MAX_SCHEMA_DEPTH) return;

  if (schema.enum && schema.enum.length > 0) {
    const matched = schema.enum.some((candidate) => deepEqualJson(candidate, value));
    if (!matched) {
      errors[path] = `Must be one of: ${schema.enum.map((e) => String(e)).join(', ')}`;
      return;
    }
  }

  const expectedType = schema.type ?? (schema.properties ? 'object' : undefined);

  if (expectedType === 'null') {
    if (value !== null && value !== undefined) {
      errors[path] = 'Expected null value';
    }
    return;
  }

  if (expectedType === 'object') {
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      errors[path] = 'Expected an object';
      return;
    }
    const record = value as Record<string, unknown>;
    const requiredSet = new Set(schema.required ?? []);

    for (const reqKey of requiredSet) {
      const v = record[reqKey];
      const fieldPath = path ? `${path}.${reqKey}` : reqKey;
      const propSchema = schema.properties?.[reqKey];
      const missingString = propSchema?.type === 'string' && typeof v === 'string' && v.trim() === '';
      const validExplicitNull = propSchema?.type === 'null' && v === null;
      if ((v === undefined || v === null || missingString) && !validExplicitNull) {
        errors[fieldPath] = 'This field is required';
      }
    }

    if (schema.properties) {
      for (const [key, propSchema] of Object.entries(schema.properties)) {
        const fieldPath = path ? `${path}.${key}` : key;
        const fieldVal = record[key];
        if (fieldVal === undefined || fieldVal === null) {
          continue;
        }
        if (errors[fieldPath]) continue;
        validateNode(propSchema, fieldVal, fieldPath, errors, depth + 1, requiredSet.has(key));
      }
    }
    return;
  }

  if (expectedType === 'string') {
    if (typeof value !== 'string') {
      errors[path] = 'Expected text value';
      return;
    }
    const len = countRunes(value);
    if (
      typeof schema.minLength === 'number' &&
      !( !isRequired && value === '' ) &&
      len < schema.minLength
    ) {
      errors[path] = `Minimum length is ${schema.minLength} characters`;
      return;
    }
    if (typeof schema.maxLength === 'number' && len > schema.maxLength) {
      errors[path] = `Maximum length is ${schema.maxLength} characters`;
      return;
    }
    return;
  }

  if (expectedType === 'integer' || expectedType === 'number') {
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      errors[path] = 'Must be a valid number';
      return;
    }
    if (expectedType === 'integer' && !Number.isInteger(value)) {
      errors[path] = 'Must be a whole integer';
      return;
    }
    if (typeof schema.minimum === 'number' && value < schema.minimum) {
      errors[path] = `Must be at least ${schema.minimum}`;
      return;
    }
    if (typeof schema.maximum === 'number' && value > schema.maximum) {
      errors[path] = `Must be at most ${schema.maximum}`;
      return;
    }
    if (typeof schema.exclusiveMinimum === 'number' && value <= schema.exclusiveMinimum) {
      errors[path] = `Must be greater than ${schema.exclusiveMinimum}`;
      return;
    }
    if (typeof schema.exclusiveMaximum === 'number' && value >= schema.exclusiveMaximum) {
      errors[path] = `Must be less than ${schema.exclusiveMaximum}`;
      return;
    }
    return;
  }

  if (expectedType === 'boolean') {
    if (typeof value !== 'boolean') {
      errors[path] = 'Expected boolean value';
    }
    return;
  }

  if (expectedType === 'array') {
    if (!Array.isArray(value)) {
      errors[path] = 'Expected a list of values';
      return;
    }
    if (typeof schema.minItems === 'number' && value.length < schema.minItems) {
      errors[path] = `Requires at least ${schema.minItems} item(s)`;
      return;
    }
    if (typeof schema.maxItems === 'number' && value.length > schema.maxItems) {
      errors[path] = `Allows at most ${schema.maxItems} item(s)`;
      return;
    }
    if (schema.items) {
      for (let i = 0; i < value.length; i++) {
        const itemErrors: Record<string, string> = {};
        validateNode(schema.items, value[i], 'item', itemErrors, depth + 1, true);
        const firstErr = Object.values(itemErrors)[0];
        if (firstErr) {
          errors[path] = `Item ${i + 1}: ${firstErr}`;
          return;
        }
      }
    }
  }
}

export function validateAgainstJsonSchema(
  schema: M3JsonSchema,
  data: Record<string, unknown>,
): Record<string, string> {
  const errors: Record<string, string> = {};
  validateNode({ type: 'object', ...schema }, data, '', errors, 0, true);
  return errors;
}

function formatFieldLabel(key: string, schema: M3JsonSchema): string {
  if (schema.title && schema.title.trim()) return schema.title;
  return key
    .replace(/_/g, ' ')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function coerceEnumValue(raw: string, enumValues: readonly unknown[]): unknown {
  const match = enumValues.find((v) => String(v) === raw);
  return match !== undefined ? match : raw;
}

interface ArrayFieldProps {
  fieldPath: string;
  label: string;
  schema: M3JsonSchema;
  items: unknown[];
  required: boolean;
  disabled: boolean;
  errorText?: string;
  onUpdate: (next: unknown[]) => void;
}

function SchemaArrayField({
  label,
  schema,
  items,
  required,
  disabled,
  errorText,
  onUpdate,
}: ArrayFieldProps): React.JSX.Element {
  const [draft, setDraft] = useState('');
  const [draftError, setDraftError] = useState<string | undefined>(undefined);
  const itemEnum = schema.items?.enum;
  const itemType = schema.items?.type;
  const isNumericItem = itemType === 'integer' || itemType === 'number';
  const isBooleanItem = itemType === 'boolean';

  const handleDraftChange = (next: string): void => {
    setDraft(next);
    if (draftError) setDraftError(undefined);
  };

  const handleAdd = (): void => {
    const trimmed = draft.trim();
    if (!trimmed) return;
    if (typeof schema.maxItems === 'number' && items.length >= schema.maxItems) {
      setDraftError(`Allows at most ${schema.maxItems} item(s)`);
      return;
    }

    let nextVal: unknown;
    if (itemEnum && itemEnum.length > 0) {
      nextVal = coerceEnumValue(trimmed, itemEnum);
    } else if (isNumericItem) {
      const parsed = Number(trimmed);
      if (!Number.isFinite(parsed)) {
        setDraftError('Must be a valid number');
        return;
      }
      if (itemType === 'integer' && !Number.isInteger(parsed)) {
        setDraftError('Must be a whole integer');
        return;
      }
      nextVal = parsed;
    } else if (isBooleanItem) {
      if (trimmed !== 'true' && trimmed !== 'false') {
        setDraftError('Expected true or false');
        return;
      }
      nextVal = trimmed === 'true';
    } else {
      nextVal = trimmed;
    }

    setDraftError(undefined);
    onUpdate([...items, nextVal]);
    setDraft('');
  };

  const combinedError = draftError ?? errorText;

  return (
    <div className="m3-schema-array m3-schema-form__array">
      <div className="m3-schema-array__header">
        <span className="m3-schema-array__label">
          {label}
          {required ? ' *' : ''}
        </span>
        {schema.description && (
          <span className="m3-schema-array__desc">{schema.description}</span>
        )}
      </div>

      <div className="m3-schema-array__chips m3-schema-form__chips">
        {items.length === 0 ? (
          <span className="m3-schema-array__empty">No items added</span>
        ) : (
          items.map((item, idx) => (
            <M3Chip
              key={`${String(item)}-${idx}`}
              variant="input"
              label={
                typeof item === 'object' && item !== null ? JSON.stringify(item) : String(item)
              }
              disabled={disabled}
              onRemove={
                disabled
                  ? undefined
                  : () => onUpdate(items.filter((_, i) => i !== idx))
              }
            />
          ))
        )}
      </div>

      {!disabled && (
        <div className="m3-schema-array__add-row">
          {itemEnum && itemEnum.length > 0 ? (
            <M3Select
              label={`Add ${label}`}
              value={draft}
              onChange={handleDraftChange}
              placeholder="Choose option…"
              options={itemEnum.map((e) => ({ value: String(e), label: String(e) }))}
            />
          ) : isBooleanItem ? (
            <M3Select
              label={`Add ${label}`}
              value={draft}
              onChange={handleDraftChange}
              placeholder="Choose boolean…"
              options={[
                { value: 'true', label: 'true' },
                { value: 'false', label: 'false' },
              ]}
            />
          ) : (
            <M3TextField
              label={`Add ${label}`}
              type={isNumericItem ? 'number' : 'text'}
              min={isNumericItem ? schema.items?.minimum : undefined}
              max={isNumericItem ? schema.items?.maximum : undefined}
              step={isNumericItem ? (itemType === 'integer' ? 1 : 'any') : undefined}
              value={draft}
              onChange={handleDraftChange}
              onKeyDown={(ev) => {
                if (ev.key === 'Enter') {
                  ev.preventDefault();
                  handleAdd();
                }
              }}
            />
          )}
          <M3Button
            variant="tonal"
            leadingIcon="add"
            disabled={!draft.trim()}
            onClick={handleAdd}
          >
            Add
          </M3Button>
        </div>
      )}

      {combinedError && (
        <div role="alert" className="m3-schema-form__error m3-text-field__supporting m3-text-field__supporting--error">
          {combinedError}
        </div>
      )}
    </div>
  );
}

export function M3SchemaForm({
  schema,
  value,
  onChange,
  onSubmit,
  readOnly = false,
  disabled = false,
  submitLabel = 'Save Configuration',
  submitting = false,
  externalErrors,
  className,
}: M3SchemaFormProps): React.JSX.Element {
  const isControlled = value !== undefined;
  const [internalValue, setInternalValue] = useState<Record<string, unknown>>(() =>
    buildSchemaDefaults(schema),
  );
  const [validationErrors, setValidationErrors] = useState<Record<string, string>>({});

  useEffect(() => {
    if (!isControlled) {
      setInternalValue(buildSchemaDefaults(schema));
      setValidationErrors({});
    }
  }, [schema, isControlled]);

  const currentData = isControlled ? value : internalValue;
  const isLocked = disabled || readOnly;
  const mergedErrors = { ...validationErrors, ...(externalErrors ?? {}) };

  const updateRootData = (next: Record<string, unknown>): void => {
    if (!isControlled) {
      setInternalValue(next);
    }
    onChange?.(next);
  };

  const renderObjectFields = (
    objSchema: M3JsonSchema,
    objValue: Record<string, unknown>,
    prefix: string,
    onObjChange: (nextObj: Record<string, unknown>) => void,
    depth: number,
  ): React.ReactNode => {
    if (depth > MAX_SCHEMA_DEPTH) return null;
    const propsMap = objSchema.properties ?? {};
    const propEntries = Object.entries(propsMap);
    const requiredSet = new Set(objSchema.required ?? []);

    if (propEntries.length === 0) {
      return (
        <div className="m3-schema-form__empty">
          No configurable properties defined in schema.
        </div>
      );
    }

    return propEntries.map(([key, propSchema]) => {
      const fieldPath = prefix ? `${prefix}.${key}` : key;
      const fieldLabel = formatFieldLabel(key, propSchema);
      const isReq = requiredSet.has(key);
      const fieldError = mergedErrors[fieldPath];
      const fieldVal = objValue[key];

      const setFieldVal = (nextVal: unknown): void => {
        const nextObj = { ...objValue };
        if (nextVal === undefined) {
          delete nextObj[key];
        } else {
          nextObj[key] = nextVal;
        }
        if (validationErrors[fieldPath]) {
          setValidationErrors((prev) => {
            const copy = { ...prev };
            delete copy[fieldPath];
            return copy;
          });
        }
        onObjChange(nextObj);
      };

      // Enum -> M3Select
      if (propSchema.enum && propSchema.enum.length > 0) {
        const strVal = fieldVal !== undefined && fieldVal !== null ? String(fieldVal) : '';
        return (
          <M3Select
            key={fieldPath}
            label={fieldLabel}
            value={strVal}
            required={isReq}
            disabled={isLocked}
            supportingText={propSchema.description}
            errorText={fieldError}
            options={propSchema.enum.map((opt) => ({
              value: String(opt),
              label: String(opt),
            }))}
            onChange={(raw) => setFieldVal(coerceEnumValue(raw, propSchema.enum!))}
          />
        );
      }

      // Boolean -> M3Switch
      if (propSchema.type === 'boolean') {
        const checked = typeof fieldVal === 'boolean' ? fieldVal : Boolean(propSchema.default ?? false);
        return (
          <div key={fieldPath} className="m3-schema-form__switch-wrap">
            <M3Switch
              checked={checked}
              disabled={isLocked}
              label={fieldLabel}
              supportingText={propSchema.description}
              onChange={(nextChecked) => setFieldVal(nextChecked)}
            />
            {fieldError && (
              <div role="alert" className="m3-text-field__supporting m3-text-field__supporting--error">
                {fieldError}
              </div>
            )}
          </div>
        );
      }

      // Integer / Number -> M3Slider + synchronized numeric M3TextField when bounded, else M3TextField
      if (propSchema.type === 'integer' || propSchema.type === 'number') {
        const hasBounds =
          typeof propSchema.minimum === 'number' &&
          Number.isFinite(propSchema.minimum) &&
          typeof propSchema.maximum === 'number' &&
          Number.isFinite(propSchema.maximum);

        const numericVal =
          typeof fieldVal === 'number' && Number.isFinite(fieldVal)
            ? fieldVal
            : typeof propSchema.minimum === 'number'
              ? propSchema.minimum
              : 0;
        const stringVal =
          fieldVal === undefined || fieldVal === null
            ? ''
            : typeof fieldVal === 'number' && Number.isNaN(fieldVal)
              ? ''
              : String(fieldVal);

        const handleNumericTextChange = (raw: string): void => {
          if (raw.trim() === '') {
            setFieldVal(undefined);
            return;
          }
          const parsed = Number(raw);
          setFieldVal(Number.isNaN(parsed) ? raw : parsed);
        };

        return (
          <div key={fieldPath} className="m3-schema-form__number-group">
            {hasBounds && (
              <M3Slider
                label={fieldLabel}
                min={propSchema.minimum!}
                max={propSchema.maximum!}
                step={propSchema.type === 'integer' ? 1 : 0.1}
                value={numericVal}
                disabled={isLocked}
                onChange={(v) => setFieldVal(v)}
              />
            )}
            <M3TextField
              label={hasBounds ? `${fieldLabel} (exact)` : fieldLabel}
              type="number"
              value={stringVal}
              min={propSchema.minimum}
              max={propSchema.maximum}
              step={propSchema.type === 'integer' ? 1 : 'any'}
              required={isReq}
              disabled={isLocked}
              supportingText={propSchema.description}
              errorText={fieldError}
              onChange={handleNumericTextChange}
            />
          </div>
        );
      }

      // Array -> Chip list + Add control
      if (propSchema.type === 'array') {
        const arr = Array.isArray(fieldVal) ? fieldVal : [];
        return (
          <SchemaArrayField
            key={fieldPath}
            fieldPath={fieldPath}
            label={fieldLabel}
            schema={propSchema}
            items={arr}
            required={isReq}
            disabled={isLocked}
            errorText={fieldError}
            onUpdate={(nextArr) => setFieldVal(nextArr)}
          />
        );
      }

      // Explicit null type -> read-only indicator
      if (propSchema.type === 'null') {
        return (
          <div key={fieldPath} className="m3-schema-form__null-field">
            <div className="m3-schema-form__null-meta">
              <span className="m3-schema-array__label">{fieldLabel}</span>
              {propSchema.description && (
                <span className="m3-schema-array__desc">{propSchema.description}</span>
              )}
              {fieldError && (
                <span role="alert" className="m3-schema-form__error">
                  {fieldError}
                </span>
              )}
            </div>
            <span className="m3-schema-form__null-badge" aria-label={`${fieldLabel} is null`}>
              null
            </span>
          </div>
        );
      }

      // Nested Object -> Recursive M3Card fieldset
      if (propSchema.type === 'object' || propSchema.properties) {
        const nestedVal =
          fieldVal && typeof fieldVal === 'object' && !Array.isArray(fieldVal)
            ? (fieldVal as Record<string, unknown>)
            : {};
        return (
          <M3Card
            key={fieldPath}
            variant="outlined"
            padding="md"
            className="m3-schema-form__nested m3-schema-form__object-card"
          >
            <div className="m3-schema-form__nested-title">{fieldLabel}</div>
            {propSchema.description && (
              <div className="m3-schema-form__nested-desc">{propSchema.description}</div>
            )}
            <div className="m3-schema-form__fields">
              {renderObjectFields(
                propSchema,
                nestedVal,
                fieldPath,
                (nextNested) => setFieldVal(nextNested),
                depth + 1,
              )}
            </div>
          </M3Card>
        );
      }

      // String (default) -> M3TextField
      const strVal = typeof fieldVal === 'string' ? fieldVal : fieldVal != null ? String(fieldVal) : '';
      return (
        <M3TextField
          key={fieldPath}
          label={fieldLabel}
          value={strVal}
          required={isReq}
          disabled={isLocked}
          supportingText={propSchema.description}
          errorText={fieldError}
          onChange={(nextStr) => {
            if (
              !isReq &&
              typeof propSchema.minLength === 'number' &&
              propSchema.minLength > 0 &&
              nextStr === ''
            ) {
              setFieldVal(undefined);
            } else {
              setFieldVal(nextStr);
            }
          }}
        />
      );
    });
  };

  const handleSubmit = (ev: React.FormEvent): void => {
    ev.preventDefault();
    if (isLocked) return;
    const errs = validateAgainstJsonSchema(schema, currentData);
    setValidationErrors(errs);
    if (Object.keys(errs).length > 0) {
      return;
    }
    void onSubmit?.(currentData);
  };

  return (
    <form
      noValidate
      onSubmit={handleSubmit}
      className={['m3-schema-form', className ?? ''].filter(Boolean).join(' ')}
    >
      {schema.title && <h3 className="m3-schema-form__title">{schema.title}</h3>}
      {schema.description && <p className="m3-schema-form__description">{schema.description}</p>}

      <div className="m3-schema-form__fields">
        {renderObjectFields(schema, currentData, '', updateRootData, 0)}
      </div>

      {!readOnly && onSubmit && (
        <div className="m3-schema-form__footer">
          <M3Button type="submit" variant="filled" loading={submitting} disabled={disabled}>
            {submitLabel}
          </M3Button>
        </div>
      )}
    </form>
  );
}
