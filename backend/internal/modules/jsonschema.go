package modules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxSchemaDepth = 16

var validSchemaTypes = map[string]struct{}{
	"object":  {},
	"array":   {},
	"string":  {},
	"number":  {},
	"integer": {},
	"boolean": {},
	"null":    {},
}

// ValidateSchemaDefinition verifies that raw is a valid JSON Schema object definition
// supporting YueGuard's dynamic module config_schema dialect.
func ValidateSchemaDefinition(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("config_schema must be a JSON object")
	}
	v, err := decodeWithNumbers(trimmed)
	if err != nil {
		return fmt.Errorf("invalid config_schema JSON: %w", err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("config_schema root must be a JSON object")
	}
	return validateSchemaObject(obj, "$", 0)
}

func validateSchemaObject(schema map[string]any, path string, depth int) error {
	if depth > maxSchemaDepth {
		return fmt.Errorf("%s: schema exceeds maximum nesting depth of %d", path, maxSchemaDepth)
	}

	if tVal, exists := schema["type"]; exists {
		ts, ok := tVal.(string)
		if !ok {
			return fmt.Errorf("%s.type: must be a string", path)
		}
		if _, valid := validSchemaTypes[ts]; !valid {
			return fmt.Errorf("%s.type: unsupported type %q", path, ts)
		}
	}

	if titleVal, exists := schema["title"]; exists {
		if _, ok := titleVal.(string); !ok {
			return fmt.Errorf("%s.title: must be a string", path)
		}
	}
	if descVal, exists := schema["description"]; exists {
		if _, ok := descVal.(string); !ok {
			return fmt.Errorf("%s.description: must be a string", path)
		}
	}

	var (
		hasMin, hasMax bool
		minVal, maxVal float64
	)
	if v, exists := schema["minimum"]; exists {
		n, err := parseFiniteNumber(v)
		if err != nil {
			return fmt.Errorf("%s.minimum: %w", path, err)
		}
		hasMin, minVal = true, n
	}
	if v, exists := schema["maximum"]; exists {
		n, err := parseFiniteNumber(v)
		if err != nil {
			return fmt.Errorf("%s.maximum: %w", path, err)
		}
		hasMax, maxVal = true, n
	}
	if hasMin && hasMax && minVal > maxVal {
		return fmt.Errorf("%s: minimum (%v) cannot exceed maximum (%v)", path, minVal, maxVal)
	}

	var (
		hasExMin, hasExMax bool
		exMinVal, exMaxVal float64
	)
	if v, exists := schema["exclusiveMinimum"]; exists {
		n, err := parseFiniteNumber(v)
		if err != nil {
			return fmt.Errorf("%s.exclusiveMinimum: %w", path, err)
		}
		hasExMin, exMinVal = true, n
	}
	if v, exists := schema["exclusiveMaximum"]; exists {
		n, err := parseFiniteNumber(v)
		if err != nil {
			return fmt.Errorf("%s.exclusiveMaximum: %w", path, err)
		}
		hasExMax, exMaxVal = true, n
	}
	if hasExMin && hasExMax && exMinVal >= exMaxVal {
		return fmt.Errorf("%s: exclusiveMinimum (%v) must be < exclusiveMaximum (%v)", path, exMinVal, exMaxVal)
	}

	var (
		hasMinLen, hasMaxLen bool
		minLen, maxLen       int64
	)
	if v, exists := schema["minLength"]; exists {
		n, err := parseNonNegativeInt(v)
		if err != nil {
			return fmt.Errorf("%s.minLength: %w", path, err)
		}
		hasMinLen, minLen = true, n
	}
	if v, exists := schema["maxLength"]; exists {
		n, err := parseNonNegativeInt(v)
		if err != nil {
			return fmt.Errorf("%s.maxLength: %w", path, err)
		}
		hasMaxLen, maxLen = true, n
	}
	if hasMinLen && hasMaxLen && minLen > maxLen {
		return fmt.Errorf("%s: minLength (%d) cannot exceed maxLength (%d)", path, minLen, maxLen)
	}

	var (
		hasMinItems, hasMaxItems bool
		minItems, maxItems       int64
	)
	if v, exists := schema["minItems"]; exists {
		n, err := parseNonNegativeInt(v)
		if err != nil {
			return fmt.Errorf("%s.minItems: %w", path, err)
		}
		hasMinItems, minItems = true, n
	}
	if v, exists := schema["maxItems"]; exists {
		n, err := parseNonNegativeInt(v)
		if err != nil {
			return fmt.Errorf("%s.maxItems: %w", path, err)
		}
		hasMaxItems, maxItems = true, n
	}
	if hasMinItems && hasMaxItems && minItems > maxItems {
		return fmt.Errorf("%s: minItems (%d) cannot exceed maxItems (%d)", path, minItems, maxItems)
	}

	if v, exists := schema["enum"]; exists {
		arr, ok := v.([]any)
		if !ok || len(arr) == 0 {
			return fmt.Errorf("%s.enum: must be a non-empty array", path)
		}
	}

	if v, exists := schema["required"]; exists {
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s.required: must be an array of strings", path)
		}
		for i, item := range arr {
			s, ok := item.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return fmt.Errorf("%s.required[%d]: must be a non-empty string", path, i)
			}
		}
	}

	if v, exists := schema["properties"]; exists {
		props, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s.properties: must be an object", path)
		}
		for k, propVal := range props {
			propObj, ok := propVal.(map[string]any)
			if !ok {
				return fmt.Errorf("%s.properties.%s: must be a schema object", path, k)
			}
			if err := validateSchemaObject(propObj, path+".properties."+k, depth+1); err != nil {
				return err
			}
		}
	}

	if v, exists := schema["additionalProperties"]; exists {
		switch ap := v.(type) {
		case bool:
		case map[string]any:
			if err := validateSchemaObject(ap, path+".additionalProperties", depth+1); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s.additionalProperties: must be a boolean or schema object", path)
		}
	}

	if v, exists := schema["items"]; exists {
		itemObj, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s.items: must be a schema object", path)
		}
		if err := validateSchemaObject(itemObj, path+".items", depth+1); err != nil {
			return err
		}
	}

	return nil
}

// ValidateAgainstSchema validates dataRaw against schemaRaw using pure-Go recursive schema validation.
func ValidateAgainstSchema(schemaRaw, dataRaw json.RawMessage) error {
	trimmedSchema := bytes.TrimSpace(schemaRaw)
	if len(trimmedSchema) == 0 {
		trimmedSchema = []byte(`{"type":"object"}`)
	}
	schemaVal, err := decodeWithNumbers(trimmedSchema)
	if err != nil {
		return fmt.Errorf("invalid schema: %w", err)
	}
	schemaObj, ok := schemaVal.(map[string]any)
	if !ok {
		return fmt.Errorf("schema root must be an object")
	}

	trimmedData := bytes.TrimSpace(dataRaw)
	if len(trimmedData) == 0 {
		return fmt.Errorf("$: data is empty")
	}
	dataVal, err := decodeWithNumbers(trimmedData)
	if err != nil {
		return fmt.Errorf("$: invalid JSON: %w", err)
	}

	return validateValue(schemaObj, dataVal, "$", 0)
}

func validateValue(schema map[string]any, data any, path string, depth int) error {
	if depth > maxSchemaDepth {
		return fmt.Errorf("%s: value exceeds maximum validation depth of %d", path, maxSchemaDepth)
	}

	if tVal, exists := schema["type"]; exists {
		expectedType, _ := tVal.(string)
		if !matchesType(expectedType, data) {
			return fmt.Errorf("%s: expected type %q", path, expectedType)
		}
	}

	if enumVal, exists := schema["enum"]; exists {
		if arr, ok := enumVal.([]any); ok {
			matched := false
			for _, candidate := range arr {
				if jsonValuesEqual(data, candidate) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("%s: value is not in allowed enum set", path)
			}
		}
	}

	switch val := data.(type) {
	case json.Number:
		num, err := parseFiniteNumber(val)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if v, ok := schema["minimum"]; ok {
			minV, _ := parseFiniteNumber(v)
			if num < minV {
				return fmt.Errorf("%s: value %v is less than minimum %v", path, num, minV)
			}
		}
		if v, ok := schema["maximum"]; ok {
			maxV, _ := parseFiniteNumber(v)
			if num > maxV {
				return fmt.Errorf("%s: value %v exceeds maximum %v", path, num, maxV)
			}
		}
		if v, ok := schema["exclusiveMinimum"]; ok {
			exMin, _ := parseFiniteNumber(v)
			if num <= exMin {
				return fmt.Errorf("%s: value %v must be > %v", path, num, exMin)
			}
		}
		if v, ok := schema["exclusiveMaximum"]; ok {
			exMax, _ := parseFiniteNumber(v)
			if num >= exMax {
				return fmt.Errorf("%s: value %v must be < %v", path, num, exMax)
			}
		}

	case string:
		runeLen := int64(utf8.RuneCountInString(val))
		if v, ok := schema["minLength"]; ok {
			minL, _ := parseNonNegativeInt(v)
			if runeLen < minL {
				return fmt.Errorf("%s: string length %d is less than minLength %d", path, runeLen, minL)
			}
		}
		if v, ok := schema["maxLength"]; ok {
			maxL, _ := parseNonNegativeInt(v)
			if runeLen > maxL {
				return fmt.Errorf("%s: string length %d exceeds maxLength %d", path, runeLen, maxL)
			}
		}

	case []any:
		arrLen := int64(len(val))
		if v, ok := schema["minItems"]; ok {
			minI, _ := parseNonNegativeInt(v)
			if arrLen < minI {
				return fmt.Errorf("%s: array length %d is less than minItems %d", path, arrLen, minI)
			}
		}
		if v, ok := schema["maxItems"]; ok {
			maxI, _ := parseNonNegativeInt(v)
			if arrLen > maxI {
				return fmt.Errorf("%s: array length %d exceeds maxItems %d", path, arrLen, maxI)
			}
		}
		if itemSchemaRaw, ok := schema["items"]; ok {
			if itemSchema, ok := itemSchemaRaw.(map[string]any); ok {
				for i, elem := range val {
					elemPath := fmt.Sprintf("%s[%d]", path, i)
					if err := validateValue(itemSchema, elem, elemPath, depth+1); err != nil {
						return err
					}
				}
			}
		}

	case map[string]any:
		if reqRaw, ok := schema["required"]; ok {
			if reqArr, ok := reqRaw.([]any); ok {
				for _, r := range reqArr {
					key, _ := r.(string)
					if _, present := val[key]; !present {
						return fmt.Errorf("%s: missing required property %q", path, key)
					}
				}
			}
		}

		props, _ := schema["properties"].(map[string]any)
		for k, propVal := range val {
			propPath := path + "." + k
			if propSchemaRaw, defined := props[k]; defined {
				if propSchema, ok := propSchemaRaw.(map[string]any); ok {
					if err := validateValue(propSchema, propVal, propPath, depth+1); err != nil {
						return err
					}
				}
				continue
			}
			if ap, exists := schema["additionalProperties"]; exists {
				switch apTyped := ap.(type) {
				case bool:
					if !apTyped {
						return fmt.Errorf("%s: additional property %q is not allowed", path, k)
					}
				case map[string]any:
					if err := validateValue(apTyped, propVal, propPath, depth+1); err != nil {
						return err
					}
				}
			}
		}
	}

	return nil
}

func decodeWithNumbers(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func matchesType(expected string, data any) bool {
	switch expected {
	case "null":
		return data == nil
	case "boolean":
		_, ok := data.(bool)
		return ok
	case "string":
		_, ok := data.(string)
		return ok
	case "array":
		_, ok := data.([]any)
		return ok
	case "object":
		_, ok := data.(map[string]any)
		return ok
	case "number":
		_, err := parseFiniteNumber(data)
		return err == nil
	case "integer":
		return isIntegralNumber(data)
	default:
		return false
	}
}

func parseFiniteNumber(v any) (float64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("must be a number")
	}
	f, err := strconv.ParseFloat(n.String(), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("must be a finite number")
	}
	return f, nil
}

func isIntegralNumber(v any) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	if _, err := strconv.ParseInt(n.String(), 10, 64); err == nil {
		return true
	}
	f, err := strconv.ParseFloat(n.String(), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return false
	}
	return math.Trunc(f) == f
}

func parseNonNegativeInt(v any) (int64, error) {
	if !isIntegralNumber(v) {
		return 0, fmt.Errorf("must be a non-negative integer")
	}
	f, err := parseFiniteNumber(v)
	if err != nil || f < 0 || f > float64(math.MaxInt64) {
		return 0, fmt.Errorf("must be a non-negative integer")
	}
	return int64(f), nil
}

func jsonValuesEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	switch av := a.(type) {
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv
	case string:
		bv, ok := b.(string)
		return ok && av == bv
	case json.Number:
		bv, ok := b.(json.Number)
		if !ok {
			return false
		}
		af, errA := parseFiniteNumber(av)
		bf, errB := parseFiniteNumber(bv)
		return errA == nil && errB == nil && af == bf
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !jsonValuesEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, valA := range av {
			valB, exists := bv[k]
			if !exists || !jsonValuesEqual(valA, valB) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
