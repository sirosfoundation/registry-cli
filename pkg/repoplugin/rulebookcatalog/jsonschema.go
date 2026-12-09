package rulebookcatalog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
)

// jsonSchema represents the subset of JSON Schema 2020-12 we need to parse
// from EUDI-style credential validation schemas.
type jsonSchema struct {
	Schema      string                 `json:"$schema"`
	ID          string                 `json:"$id"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Type        schemaType             `json:"type"`
	Version     string                 `json:"version"`
	Properties  properties             `json:"properties"`
	Required    []string               `json:"required"`
	Defs        map[string]*jsonSchema `json:"$defs"`
	Definitions map[string]*jsonSchema `json:"definitions"`
	Ref         string                 `json:"$ref"`
	OneOf       []subschema            `json:"oneOf"`
	AnyOf       []subschema            `json:"anyOf"`
	AllOf       []subschema            `json:"allOf"`
}

// subschema is an entry of oneOf, anyOf or allOf: a schema, or a boolean
// (true or false, valid JSON Schema), which is left as nil.
type subschema struct {
	*jsonSchema
}

func (s *subschema) UnmarshalJSON(data []byte) error {
	var b bool
	if json.Unmarshal(data, &b) == nil {
		s.jsonSchema = nil
		return nil
	}
	var js jsonSchema
	if err := json.Unmarshal(data, &js); err != nil {
		return fmt.Errorf("subschema must be an object or a boolean: %w", err)
	}
	s.jsonSchema = &js
	return nil
}

// resolveRootObject returns the object schema that describes the credential
// payload. That is schema itself when it has properties. Otherwise it is
// built from the root's subschemas, each one inline or a "#/$defs/<name>" or
// "#/definitions/<name>" reference: allOf merges every subschema, constraints
// on a repeated property included, and oneOf or anyOf adds its one branch
// that declares vct, or its only branch (a schema covering both the issued
// payload and a presentation wrapper). The root's required list applies too,
// and its title and description fill in where a subschema has none.
//
// A reference that does not resolve, two branches declaring vct, or allOf
// subschemas that contradict each other are an error, so that no VCTM is
// published with claims missing. A schema without properties or subschemas
// is returned unchanged.
func resolveRootObject(schema *jsonSchema) (*jsonSchema, error) {
	if len(schema.Properties.names) > 0 {
		return schema, nil
	}
	if len(schema.AllOf)+len(schema.OneOf)+len(schema.AnyOf) == 0 {
		return schema, nil
	}
	// resolve returns the schema a subschema stands for, nil for a boolean.
	resolve := func(sub subschema) (*jsonSchema, string, error) {
		if sub.jsonSchema == nil {
			return nil, "", nil
		}
		if sub.Ref == "" {
			return sub.jsonSchema, "an inline subschema", nil
		}
		if name, ok := strings.CutPrefix(sub.Ref, "#/$defs/"); ok && schema.Defs[name] != nil {
			return schema.Defs[name], sub.Ref, nil
		}
		if name, ok := strings.CutPrefix(sub.Ref, "#/definitions/"); ok && schema.Definitions[name] != nil {
			return schema.Definitions[name], sub.Ref, nil
		}
		return nil, "", fmt.Errorf("cannot resolve $ref %q", sub.Ref)
	}

	out := jsonSchema{Title: schema.Title, Description: schema.Description}
	merge := func(def *jsonSchema) error {
		if out.Title == "" {
			out.Title = def.Title
		}
		if out.Description == "" {
			out.Description = def.Description
		}
		if err := mergeProperties(&out.Properties, def.Properties); err != nil {
			return err
		}
		out.Required = append(out.Required, def.Required...)
		return nil
	}

	for _, sub := range schema.AllOf {
		def, _, err := resolve(sub)
		if err != nil {
			return nil, fmt.Errorf("allOf: %w", err)
		}
		if def != nil {
			if err := merge(def); err != nil {
				return nil, fmt.Errorf("allOf: %w", err)
			}
		}
	}
	for _, alts := range []struct {
		keyword string
		subs    []subschema
	}{{"oneOf", schema.OneOf}, {"anyOf", schema.AnyOf}} {
		var branches []*jsonSchema
		var payload *jsonSchema
		var payloadName string
		for _, sub := range alts.subs {
			def, name, err := resolve(sub)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", alts.keyword, err)
			}
			if def == nil {
				continue
			}
			branches = append(branches, def)
			if _, hasVCT := def.Properties.defs["vct"]; !hasVCT {
				continue
			}
			if payload != nil && payload != def {
				return nil, fmt.Errorf("%s: both %s and %s declare vct: cannot tell which is the credential payload", alts.keyword, payloadName, name)
			}
			payload, payloadName = def, name
		}
		if payload == nil && len(branches) == 1 {
			payload = branches[0]
		}
		if payload != nil {
			if err := merge(payload); err != nil {
				return nil, fmt.Errorf("%s: %w", alts.keyword, err)
			}
		}
	}
	if len(out.Properties.names) == 0 {
		return schema, nil
	}
	out.Required = append(out.Required, schema.Required...)
	return &out, nil
}

// mergeProperties adds src's properties to dst. A property both declare gets
// the constraints of both (see mergeProperty).
func mergeProperties(dst *properties, src properties) error {
	for _, n := range src.names {
		def := src.defs[n]
		if dst.defs == nil {
			dst.defs = make(map[string]*propertyDef)
		}
		prev, dup := dst.defs[n]
		if !dup {
			dst.names = append(dst.names, n)
			dst.defs[n] = def
			continue
		}
		merged, err := mergeProperty(prev, def)
		if err != nil {
			return fmt.Errorf("property %q: %w", n, err)
		}
		dst.defs[n] = merged
	}
	return nil
}

// sameMembers reports whether a and b hold the same values in any order:
// JSON Schema "type" arrays and enums are sets.
func sameMembers[T any](a, b []T) bool {
	count := func(list []T) map[string]int {
		m := make(map[string]int, len(list))
		for _, v := range list {
			k, err := json.Marshal(v)
			if err != nil {
				k = []byte(fmt.Sprint(v))
			}
			m[string(k)]++
		}
		return m
	}
	ca, cb := count(a), count(b)
	if len(ca) != len(cb) {
		return false
	}
	for k := range ca {
		if cb[k] == 0 {
			return false
		}
	}
	return true
}

// mergeProperty combines two declarations of one property, both of which
// apply: what only one sets is kept, and a type, const or enum that the two
// set differently is an error.
func mergeProperty(a, b *propertyDef) (*propertyDef, error) {
	if a == nil {
		return b, nil
	}
	if b == nil {
		return a, nil
	}
	out := *a
	switch {
	case len(a.Type) == 0:
		out.Type = b.Type
	case len(b.Type) > 0 && !sameMembers(a.Type, b.Type):
		return nil, fmt.Errorf("type %v and %v", a.Type, b.Type)
	}
	switch {
	case a.Const == nil:
		out.Const = b.Const
	case b.Const != nil && !reflect.DeepEqual(a.Const, b.Const):
		return nil, fmt.Errorf("const %v and %v", a.Const, b.Const)
	}
	switch {
	case len(a.Enum) == 0:
		out.Enum = b.Enum
	case len(b.Enum) > 0 && !sameMembers(a.Enum, b.Enum):
		return nil, fmt.Errorf("enum %v and %v", a.Enum, b.Enum)
	}
	if out.Description == "" {
		out.Description = b.Description
	}
	if out.Format == "" {
		out.Format = b.Format
	}
	if len(out.Examples) == 0 {
		out.Examples = b.Examples
	}
	if out.Items == nil {
		out.Items = b.Items
	}
	out.Properties = properties{names: append([]string(nil), a.Properties.names...), defs: make(map[string]*propertyDef, len(a.Properties.defs))}
	for k, v := range a.Properties.defs {
		out.Properties.defs[k] = v
	}
	if err := mergeProperties(&out.Properties, b.Properties); err != nil {
		return nil, err
	}
	out.Required = append(append([]string(nil), a.Required...), b.Required...)
	return &out, nil
}

// propertyDef represents a property definition within a JSON Schema.
type propertyDef struct {
	Type        schemaType    `json:"type"`
	Const       interface{}   `json:"const"`
	Enum        []interface{} `json:"enum"`
	Description string        `json:"description"`
	Format      string        `json:"format"`
	Examples    []interface{} `json:"examples"`
	Properties  properties    `json:"properties"`
	Items       *propertyDef  `json:"items"`
	Required    []string      `json:"required"`
}

// properties is a JSON Schema "properties" keyword. It keeps the order the
// schema lists them in, so that the generated claims come out in that order
// on every build: a VCTM's bytes, and any "extends#integrity" over them, must
// not change between builds of the same schema.
type properties struct {
	names []string
	defs  map[string]*propertyDef
}

// UnmarshalJSON reads the properties object, recording its key order.
func (p *properties) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		*p = properties{}
		return nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("properties: expected an object")
	}
	out := properties{defs: make(map[string]*propertyDef)}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := tok.(string)
		if !ok {
			return fmt.Errorf("properties: expected a name")
		}
		var def propertyDef
		if err := dec.Decode(&def); err != nil {
			return fmt.Errorf("properties: %s: %w", name, err)
		}
		if _, dup := out.defs[name]; !dup {
			out.names = append(out.names, name)
		}
		out.defs[name] = &def
	}
	*p = out
	return nil
}

// schemaType is a JSON Schema "type" keyword: a single type name or an array
// of them (e.g. ["string", "null"]). It keeps every listed type, since the
// order of a type array carries no meaning.
type schemaType []string

func (t *schemaType) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*t = schemaType{single}
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("type must be a string or an array of strings: %w", err)
	}
	*t = list
	return nil
}

// has reports whether name is one of the listed types.
func (t schemaType) has(name string) bool {
	for _, v := range t {
		if v == name {
			return true
		}
	}
	return false
}

// vctmOutput is the VCTM JSON structure per draft-ietf-oauth-sd-jwt-vc §6.
type vctmOutput struct {
	VCT              string        `json:"vct"`
	Name             string        `json:"name,omitempty"`
	Description      string        `json:"description,omitempty"`
	Extends          string        `json:"extends,omitempty"`
	ExtendsIntegrity string        `json:"extends#integrity,omitempty"`
	Display          []vctmDisplay `json:"display,omitempty"`
	Claims           []vctmClaim   `json:"claims,omitempty"`
}

type vctmDisplay struct {
	Locale      string         `json:"locale"`
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Rendering   *vctmRendering `json:"rendering,omitempty"`
}

type vctmRendering struct {
	Simple       *vctmSimple       `json:"simple,omitempty"`
	SVGTemplates []vctmSVGTemplate `json:"svg_templates,omitempty"`
}

type vctmSimple struct {
	Logo            *vctmImage `json:"logo,omitempty"`
	BackgroundColor string     `json:"background_color,omitempty"`
	TextColor       string     `json:"text_color,omitempty"`
}

type vctmImage struct {
	URI     string `json:"uri"`
	AltText string `json:"alt_text,omitempty"`
}

type vctmSVGTemplate struct {
	URI        string             `json:"uri"`
	Properties *vctmTemplateProps `json:"properties,omitempty"`
}

type vctmTemplateProps struct {
	Orientation string `json:"orientation,omitempty"`
	ColorScheme string `json:"color_scheme,omitempty"`
}

type vctmClaim struct {
	Path        []interface{}  `json:"path"`
	Display     []claimDisplay `json:"display,omitempty"`
	Description string         `json:"description,omitempty"`
	Mandatory   bool           `json:"mandatory,omitempty"`
	SD          string         `json:"sd,omitempty"`
}

type claimDisplay struct {
	Locale string `json:"locale"`
	Label  string `json:"label"`
}

// infrastructureClaims are standard JWT/SD-JWT claims that should not appear
// in the VCTM claims list (they're infrastructure, not credential content).
var infrastructureClaims = map[string]bool{
	"vct":    true,
	"iss":    true,
	"sub":    true,
	"iat":    true,
	"exp":    true,
	"nbf":    true,
	"jti":    true,
	"cnf":    true,
	"status": true,
}

// sdPattern matches descriptions indicating selective disclosure.
var sdPattern = regexp.MustCompile(`(?i)(MUST be selectively disclos|selectively disclosable|SD claim)`)

// convertJSONSchemaToVCTM reads a JSON Schema file and produces VCTM JSON bytes.
// assets maps discovered asset keys to their registry URLs (already resolved).
// fallbackVCT is used when the schema's vct property carries no value (no
// const, examples or enum); the returned bool reports that it was used.
func convertJSONSchemaToVCTM(schemaPath, slug, baseURL, org string, assets map[string]string, fallbackVCT string) ([]byte, bool, error) {
	data, err := os.ReadFile(schemaPath)
	if err != nil {
		return nil, false, fmt.Errorf("reading schema file: %w", err)
	}

	var root jsonSchema
	if err = json.Unmarshal(data, &root); err != nil {
		return nil, false, fmt.Errorf("parsing JSON Schema: %w", err)
	}
	resolved, err := resolveRootObject(&root)
	if err != nil {
		return nil, false, fmt.Errorf("schema %s: %w", schemaPath, err)
	}
	schema := *resolved

	// Extract VCT
	vct := extractVCT(&schema)
	usedFallback := false
	if vct == "" {
		if fallbackVCT == "" {
			return nil, false, fmt.Errorf("no vct value found in schema %s", schemaPath)
		}
		vct = fallbackVCT
		usedFallback = true
	}

	// Build required set for mandatory detection
	requiredSet := make(map[string]bool)
	for _, r := range schema.Required {
		requiredSet[r] = true
	}

	// Build claims from properties
	var claims []vctmClaim
	for _, propName := range schema.Properties.names {
		propDef := schema.Properties.defs[propName]
		if infrastructureClaims[propName] {
			continue
		}

		claim := vctmClaim{
			Path: []interface{}{propName},
			Display: []claimDisplay{
				{Locale: "en-US", Label: slugToLabel(propName)},
			},
		}

		if propDef.Description != "" {
			claim.Description = propDef.Description
		}

		// Mandatory if in required array
		if requiredSet[propName] {
			claim.Mandatory = true
		}

		// Detect selective disclosure from description
		if propDef.Description != "" && sdPattern.MatchString(propDef.Description) {
			claim.SD = "always"
		}

		// Handle nested objects — add child claims
		if propDef.Type.has("object") && len(propDef.Properties.names) > 0 {
			for _, childName := range propDef.Properties.names {
				childDef := propDef.Properties.defs[childName]
				childClaim := vctmClaim{
					Path: []interface{}{propName, childName},
					Display: []claimDisplay{
						{Locale: "en-US", Label: slugToLabel(childName)},
					},
				}
				if childDef.Description != "" {
					childClaim.Description = childDef.Description
				}
				if childDef.Description != "" && sdPattern.MatchString(childDef.Description) {
					childClaim.SD = "always"
				}
				claims = append(claims, childClaim)
			}
		}

		claims = append(claims, claim)
	}

	// Derive name from title
	name := schema.Title
	if name == "" {
		name = slugToLabel(slug)
	}

	output := vctmOutput{
		VCT:         vct,
		Name:        name,
		Description: schema.Description,
		Display: []vctmDisplay{
			{
				Locale:      "en-US",
				Name:        cleanDisplayName(name),
				Description: schema.Description,
				Rendering:   buildRendering(assets),
			},
		},
		Claims: claims,
	}

	result, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return nil, false, fmt.Errorf("marshaling VCTM: %w", err)
	}

	return result, usedFallback, nil
}

// extractVCT gets the VCT identifier from the schema's vct property.
func extractVCT(schema *jsonSchema) string {
	prop, ok := schema.Properties.defs["vct"]
	if !ok {
		return ""
	}

	// Try const value first
	if prop.Const != nil {
		if s, ok := prop.Const.(string); ok {
			return s
		}
	}

	// Try examples
	if len(prop.Examples) > 0 {
		if s, ok := prop.Examples[0].(string); ok {
			return s
		}
	}

	// Try enum
	if len(prop.Enum) > 0 {
		if s, ok := prop.Enum[0].(string); ok {
			return s
		}
	}

	return ""
}

// slugToLabel converts snake_case or kebab-case to a display label.
// "given_name" → "Given Name", "birth-date" → "Birth Date"
func slugToLabel(s string) string {
	// Replace separators with spaces
	s = strings.ReplaceAll(s, "_", " ")
	s = strings.ReplaceAll(s, "-", " ")

	// Title case
	words := strings.Fields(s)
	for i, w := range words {
		if len(w) > 0 {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

// cleanDisplayName strips technical prefixes from schema titles for display.
// "ds002 - Person Identification Data (PID) – SD-JWT VC payload" → "Person Identification Data (PID)"
func cleanDisplayName(title string) string {
	// Strip "dsNNN - " prefix
	if idx := strings.Index(title, " - "); idx != -1 && idx < 10 {
		title = title[idx+3:]
	}

	// Strip trailing format indicators
	for _, suffix := range []string{" – SD-JWT VC payload", " SD-JWT VC payload", " - SD-JWT VC Schema"} {
		title = strings.TrimSuffix(title, suffix)
	}

	// Also handle " SD-JWT VC Schema" pattern
	if idx := strings.Index(title, " SD-JWT VC"); idx != -1 {
		title = title[:idx]
	}

	return strings.TrimSpace(title)
}

// buildRendering constructs VCTM rendering from discovered assets.
// Returns nil if no assets are available.
func buildRendering(assets map[string]string) *vctmRendering {
	if len(assets) == 0 {
		return nil
	}

	rendering := &vctmRendering{}

	// SVG templates
	if uri, ok := assets["svg_template"]; ok {
		tmpl := vctmSVGTemplate{
			URI:        uri,
			Properties: &vctmTemplateProps{Orientation: "landscape", ColorScheme: "light"},
		}
		rendering.SVGTemplates = append(rendering.SVGTemplates, tmpl)
	}
	if uri, ok := assets["svg_template_dark"]; ok {
		tmpl := vctmSVGTemplate{
			URI:        uri,
			Properties: &vctmTemplateProps{Orientation: "landscape", ColorScheme: "dark"},
		}
		rendering.SVGTemplates = append(rendering.SVGTemplates, tmpl)
	}

	// Logo for simple rendering
	if uri, ok := assets["logo"]; ok {
		rendering.Simple = &vctmSimple{
			Logo: &vctmImage{URI: uri},
		}
	}

	if rendering.Simple == nil && len(rendering.SVGTemplates) == 0 {
		return nil
	}
	return rendering
}

// rulebookVCTPatterns find the type-level VCT a rulebook names, used when the
// data schema leaves vct open (issuer-specific VCTs that extend a base type)
// or when there is no data schema. In order of preference: an explicit "base
// VCT is: `<uri>`", the "MUST extend `<uri>`" requirement on issuer VCTs, an
// "extends" claim in an example, and the rulebook's statement of its
// "Verifiable Credential Type (vct)".
var rulebookVCTPatterns = []*regexp.Regexp{
	regexp.MustCompile("(?i)base VCT is:?\\s*`([^`\\s]+)`"),
	regexp.MustCompile("(?i)MUST extend\\s*`([^`\\s]+)`"),
	regexp.MustCompile(`"extends"\s*:\s*"([^"\s]+)"`),
	// "**Verifiable Credential Type (`vct`):** `<vct>`", the value sometimes
	// written as "vct: <vct>".
	regexp.MustCompile("(?i)Verifiable Credential Type\\s*\\(\\s*`?vct`?\\s*\\)\\s*:?\\s*(?:\\*\\*)?\\s*:?\\s*`(?:vct:\\s*)?([^`\\s]+)`"),
	// "The Verifiable Credential Type (`vct`) ... is:" and a code block.
	regexp.MustCompile("(?i)Verifiable Credential Type\\s*\\(\\s*`?vct`?\\s*\\)[^:\\n]{0,60}\\bis:\\s*```[a-z]*\\s*(\\S+)\\s*```"),
}

// rulebookBaseVCT returns the base VCT a rulebook names, or "" when the
// rulebook cannot be read or names none.
func rulebookBaseVCT(rulebookPath string) string {
	if rulebookPath == "" {
		return ""
	}
	data, err := os.ReadFile(rulebookPath)
	if err != nil {
		return ""
	}
	for _, re := range rulebookVCTPatterns {
		if m := re.FindSubmatch(data); m != nil {
			return string(m[1])
		}
	}
	return ""
}
