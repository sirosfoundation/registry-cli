package rulebookcatalog

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirosfoundation/registry-cli/pkg/repoplugin"
)

// discoverBySlug runs Discover over root with TS11 options and returns the
// credentials by slug.
func discoverBySlug(t *testing.T, root string, logs *bytes.Buffer) map[string]repoplugin.DiscoveredCredential {
	t.Helper()
	creds, err := (&RulebookCatalog{}).Discover(repoplugin.Context{
		RepoDir: root, Organization: "org", BaseURL: "https://r.example",
		Options: map[string]string{"attestation_los": "iso_18045_high", "binding_type": "key"},
		Logger:  slog.New(slog.NewTextHandler(logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]repoplugin.DiscoveredCredential)
	for _, c := range creds {
		if _, dup := out[c.Slug]; dup {
			t.Fatalf("slug %q discovered twice", c.Slug)
		}
		out[c.Slug] = c
	}
	return out
}

// rulebookNaming is a rulebook in the catalogue's own phrasing, naming vct.
func rulebookNaming(vct string) string {
	return strings.Replace(templateRulebook, "MUST extend `https://example.eu/thing/1.0` via `\"extends\"`",
		"**Verifiable Credential Type (`vct`):** `"+vct+"`", 1)
}

func TestRulebookBaseVCT_VCTStatement(t *testing.T) {
	tests := []struct{ name, text, want string }{
		{"bold, code vct", "**Verifiable Credential Type (`vct`):** `eu.we-build:einvoice:1`\n", "eu.we-build:einvoice:1"},
		{"bold, plain vct", "- **Verifiable Credential Type (vct):** `eu.webuildconsortium.helloworld.v1`\n", "eu.webuildconsortium.helloworld.v1"},
		{"value prefixed vct:", "**Verifiable Credential Type (`vct`):** `vct: eu.we-build.pda1.1`\n", "eu.we-build.pda1.1"},
		{"code block", "The Verifiable Credential Type (`vct`) for this attestation type is:\n\n```text\nurn:eu.europa.ec.eudi:ferry_boarding_pass:1\n```\n", "urn:eu.europa.ec.eudi:ferry_boarding_pass:1"},
		{"code block, short", "The Verifiable Credential Type (`vct`) is:\n\n```text\nVerifiableVerifiedSkill\n```\n", "VerifiableVerifiedSkill"},
		{"base VCT wins", "**Verifiable Credential Type (`vct`):** `urn:a`\n\nThe base VCT is: `urn:b`\n", "urn:b"},
		{"no value", "*In this section, a Verifiable Credential Type (`vct`) SHALL be defined,\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, "README.md", tt.text)
			if got := rulebookBaseVCT(filepath.Join(root, "README.md")); got != tt.want {
				t.Errorf("rulebookBaseVCT = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDiscover_RulebookFoundByLink(t *testing.T) {
	root := t.TempDir()
	// The schema leaves vct open; the rulebook named differently links it
	// and names the vct.
	writeFile(t, root, "data-schemas/sd-jwt/pda1-sd-jwt.json",
		`{"title":"PD A1","type":"object","properties":{"vct":{"type":"string"},"a":{"type":"string"}}}`)
	writeFile(t, root, "rulebooks/rb-a1/README.md",
		rulebookNaming("vct: eu.we-build.pda1.1")+"\nSee [schema](../../data-schemas/sd-jwt/pda1-sd-jwt.json).\n")

	var logs bytes.Buffer
	got := discoverBySlug(t, root, &logs)
	if len(got) != 1 {
		t.Fatalf("got slugs %v, want pda1 only (rb-a1 belongs to it):\n%s", keys(got), logs.String())
	}
	c := got["pda1"]
	if c.RulebookPath != filepath.Join(root, "rulebooks/rb-a1/README.md") {
		t.Errorf("RulebookPath = %q", c.RulebookPath)
	}
	if v := vctOf(c.GeneratedVCTM); v != "eu.we-build.pda1.1" {
		t.Errorf("vct = %q", v)
	}
	if c.SchemaMetaSource == nil || c.SchemaMetaSource.RulebookURI != "https://r.example/org/pda1/rulebook.html" {
		t.Errorf("SchemaMetaSource = %+v", c.SchemaMetaSource)
	}
}

func TestDiscover_RulebookFoundByVCT(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "data-schemas/sd-jwt/esg-certificate-sd-jwt.json",
		`{"title":"ESG","type":"object","properties":{"vct":{"const":"eu.we-build:esgcertificate:1"}}}`)
	writeFile(t, root, "rulebooks/rb-esg/README.md", rulebookNaming("eu.we-build:esgcertificate:1"))

	var logs bytes.Buffer
	got := discoverBySlug(t, root, &logs)
	if len(got) != 1 || got["esg-certificate"].RulebookPath != filepath.Join(root, "rulebooks/rb-esg/README.md") {
		t.Fatalf("got %v (rulebook %q), want esg-certificate with rb-esg:\n%s",
			keys(got), got["esg-certificate"].RulebookPath, logs.String())
	}
}

func TestDiscover_LowercaseReadme(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "data-schemas/sd-jwt/eInvoice-sd-jwt.json", minimalSDJWT)
	writeFile(t, root, "rulebooks/rb-eInvoice/readme.md", templateRulebook)

	var logs bytes.Buffer
	got := discoverBySlug(t, root, &logs)
	if got["eInvoice"].RulebookPath != filepath.Join(root, "rulebooks/rb-eInvoice/readme.md") {
		t.Fatalf("eInvoice rulebook = %q:\n%s", got["eInvoice"].RulebookPath, logs.String())
	}
}

func TestDiscover_RulebookNotGuessed(t *testing.T) {
	root := t.TempDir()
	// Two rulebooks name the schema's vct: neither is chosen.
	writeFile(t, root, "data-schemas/sd-jwt/two-sd-jwt.json", minimalSDJWT)
	writeFile(t, root, "rulebooks/rb-x/README.md", rulebookNaming("urn:test:1"))
	writeFile(t, root, "rulebooks/rb-y/README.md", rulebookNaming("urn:test:1"))
	// A rulebook named after another schema is not given away by link.
	writeFile(t, root, "data-schemas/sd-jwt/other-sd-jwt.json",
		`{"title":"O","type":"object","properties":{"vct":{"const":"urn:other:1"}}}`)
	writeFile(t, root, "data-schemas/sd-jwt/linked-sd-jwt.json",
		`{"title":"L","type":"object","properties":{"vct":{"const":"urn:linked:1"}}}`)
	writeFile(t, root, "rulebooks/rb-other/README.md",
		rulebookNaming("urn:other:1")+"\nSee data-schemas/sd-jwt/linked-sd-jwt.json.\n")

	var logs bytes.Buffer
	got := discoverBySlug(t, root, &logs)
	if p := got["two"].RulebookPath; p != "" {
		t.Errorf("two: rulebook %q chosen from two candidates", p)
	}
	if p := got["linked"].RulebookPath; p != "" {
		t.Errorf("linked: took %q, the rulebook of other", p)
	}
	if p := got["other"].RulebookPath; p != filepath.Join(root, "rulebooks/rb-other/README.md") {
		t.Errorf("other: rulebook %q", p)
	}
}

func TestDiscover_ClaimedRulebookNotPublishedAlone(t *testing.T) {
	root := t.TempDir()
	// The schema links its rulebook but fails to convert (it is not JSON):
	// the rulebook still belongs to it and is not published on its own.
	writeFile(t, root, "data-schemas/sd-jwt/pda1-sd-jwt.json", `{"title":`)
	writeFile(t, root, "rulebooks/rb-a1/README.md",
		templateRulebook+"\nSee data-schemas/sd-jwt/pda1-sd-jwt.json.\n")

	var logs bytes.Buffer
	got := discoverBySlug(t, root, &logs)
	if len(got) != 0 {
		t.Fatalf("got %v, want nothing (rb-a1 belongs to the broken pda1):\n%s", keys(got), logs.String())
	}

	// Without the link, rb-a1 is a type of its own.
	writeFile(t, root, "rulebooks/rb-a1/README.md", templateRulebook)
	logs.Reset()
	got = discoverBySlug(t, root, &logs)
	if got["a1"].Slug == "" {
		t.Fatalf("got %v, want a1 published from its rulebook:\n%s", keys(got), logs.String())
	}
}

func TestDiscover_TypeMetadataVCT(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "data-schemas/sd-jwt/poa-pox-sd-jwt.json",
		`{"title":"PoX","type":"object","properties":{"vct":{"type":"string","format":"uri"},"a":{"type":"string"}}}`)
	writeFile(t, root, "data-schemas/sd-jwt/poa-pox-sd-jwt-type-metadata.json",
		`{"vct":"https://credentials.example/pox/v7","extends":null}`)
	// The type metadata document comes before the rulebook's base VCT.
	writeFile(t, root, "rulebooks/rb-poa-pox/README.md", rulebookNaming("urn:rulebook:1"))

	var logs bytes.Buffer
	got := discoverBySlug(t, root, &logs)
	c := got["poa-pox"]
	if v := vctOf(c.GeneratedVCTM); v != "https://credentials.example/pox/v7" {
		t.Fatalf("vct = %q:\n%s", v, logs.String())
	}
	if len(got) != 1 {
		t.Errorf("got %v, want poa-pox only", keys(got))
	}
	if !strings.Contains(logs.String(), "using the vct of the type metadata document next to it") {
		t.Errorf("missing warning:\n%s", logs.String())
	}
}

// convertPaths converts schema and returns the VCTM's vct and its claims as
// "path" or "path*" when mandatory.
func convertPaths(t *testing.T, schema, fallbackVCT string) (string, []string, error) {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, "s.json", schema)
	out, _, err := convertJSONSchemaToVCTM(filepath.Join(root, "s.json"), "s", "https://r.example", "org", nil, fallbackVCT)
	if err != nil {
		return "", nil, err
	}
	var v vctmOutput
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, c := range v.Claims {
		p := c.Path[len(c.Path)-1].(string)
		if c.Mandatory {
			p += "*"
		}
		paths = append(paths, p)
	}
	return v.VCT, paths, nil
}

const helloDefs = `"$defs": {
	    "issuance": {"type": "object", "required": ["message"], "properties": {
	      "vct": {"const": "urn:hello:1"}, "message": {"type": "string"}, "extra": {"type": "string"}}},
	    "presentation": {"type": "object", "properties": {"sd_jwt": {"type": "string"}}}
	  }`

func TestConvert_PropertiesUnderDefs(t *testing.T) {
	tests := []struct {
		name, schema, fallback, wantVCT, wantClaims string
	}{
		{"oneOf payload first", `{"title":"Hello","oneOf":[{"$ref":"#/$defs/issuance"},{"$ref":"#/$defs/presentation"}],` + helloDefs + `}`, "",
			"urn:hello:1", "message*,extra"},
		{"oneOf payload last", `{"title":"Hello","oneOf":[{"$ref":"#/$defs/presentation"},{"$ref":"#/$defs/issuance"}],` + helloDefs + `}`, "",
			"urn:hello:1", "message*,extra"},
		{"root required applies", `{"title":"Hello","required":["extra"],"anyOf":[{"$ref":"#/$defs/issuance"}],` + helloDefs + `}`, "",
			"urn:hello:1", "message*,extra*"},
		{"allOf merges", `{"title":"A","required":["c"],"allOf":[{"$ref":"#/$defs/base"},{"$ref":"#/$defs/attrs"}],"$defs":{
			"base":{"required":["vct"],"properties":{"vct":{"const":"urn:a:1"}}},
			"attrs":{"required":["b"],"properties":{"b":{"type":"string"},"c":{"type":"string"}}}}}`, "",
			"urn:a:1", "b*,c*"},
		{"two payloads", `{"title":"Hello","oneOf":[{"$ref":"#/$defs/issuance"},{"$ref":"#/$defs/other"}],"$defs":{
			"issuance":{"properties":{"vct":{"const":"urn:hello:1"}}},"other":{"properties":{"vct":{"const":"urn:other:1"}}}}}`, "",
			"", ""},
		{"two payloads, fallback set", `{"title":"Hello","oneOf":[{"$ref":"#/$defs/issuance"},{"$ref":"#/$defs/other"}],"$defs":{
			"issuance":{"properties":{"vct":{"const":"urn:hello:1"}}},"other":{"properties":{"vct":{"const":"urn:other:1"}}}}}`, "urn:fallback:1",
			"", ""},
		{"boolean subschemas", `{"title":"B","properties":{"vct":{"const":"urn:b:1"},"x":{"type":"string"}},"allOf":[true],"oneOf":[false,{"$ref":"#/$defs/z"}]}`, "",
			"urn:b:1", "x"},
		{"allOf constraints merge", `{"title":"A","allOf":[{"$ref":"#/$defs/base"},{"$ref":"#/$defs/fixed"}],"$defs":{
			"base":{"properties":{"vct":{"type":"string"},"b":{"type":"string"}}},
			"fixed":{"required":["b"],"properties":{"vct":{"const":"urn:a:2"},"b":{"description":"B"}}}}}`, "urn:fallback:1",
			"urn:a:2", "b*"},
		{"allOf and oneOf payload", `{"title":"A","allOf":[{"$ref":"#/$defs/base"}],"oneOf":[{"$ref":"#/$defs/wrapper"},{"$ref":"#/$defs/payload"}],"$defs":{
			"base":{"properties":{"vct":{"const":"urn:a:3"},"common":{"type":"string"}}},
			"wrapper":{"properties":{"sd_jwt":{"type":"string"}}},
			"payload":{"required":["message"],"properties":{"vct":{"type":"string"},"message":{"type":"string"}}}}}`, "",
			"urn:a:3", "common,message*"},
		{"type and enum as sets", `{"title":"A","allOf":[{"$ref":"#/$defs/one"},{"$ref":"#/$defs/two"}],"$defs":{
			"one":{"properties":{"vct":{"enum":["urn:a","urn:b"]},"o":{"type":["object","null"]}}},
			"two":{"properties":{"vct":{"enum":["urn:b","urn:a"]},"o":{"type":["null","object"]}}}}}`, "",
			"urn:a", "o"},
		{"inline allOf", `{"title":"A","allOf":[{"$ref":"#/$defs/payload"},{"required":["message"],"properties":{"extra":{"type":"string"}}}],"$defs":{
			"payload":{"properties":{"vct":{"const":"urn:a:4"},"message":{"type":"string"}}}}}`, "",
			"urn:a:4", "message*,extra"},
		{"sole oneOf branch without vct", `{"title":"A","oneOf":[{"$ref":"#/definitions/p"}],"definitions":{
			"p":{"required":["m"],"properties":{"m":{"type":"string"}}}}}`, "urn:fallback:1",
			"urn:fallback:1", "m*"},
		{"unresolvable ref", `{"title":"A","allOf":[{"$ref":"https://example.org/other.json"}]}`, "urn:fallback:1",
			"", ""},
		{"allOf conflict", `{"title":"A","allOf":[{"$ref":"#/$defs/one"},{"$ref":"#/$defs/two"}],"$defs":{
			"one":{"properties":{"vct":{"const":"urn:a:1"}}},"two":{"properties":{"vct":{"const":"urn:a:2"}}}}}`, "urn:fallback:1",
			"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vct, claims, err := convertPaths(t, tt.schema, tt.fallback)
			if tt.wantVCT == "" {
				if err == nil {
					t.Fatalf("converted to vct %q claims %v, want no vct", vct, claims)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if vct != tt.wantVCT || strings.Join(claims, ",") != tt.wantClaims {
				t.Errorf("vct %q claims %v, want %q %s", vct, claims, tt.wantVCT, tt.wantClaims)
			}
		})
	}
}

func TestDiscover_AmbiguousLinkStopsLookup(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "data-schemas/sd-jwt/s-sd-jwt.json", minimalSDJWT)
	// Two rulebooks link the schema; only one names its vct.
	writeFile(t, root, "rulebooks/rb-x/README.md", rulebookNaming("urn:test:1")+"\ndata-schemas/sd-jwt/s-sd-jwt.json\n")
	writeFile(t, root, "rulebooks/rb-y/README.md", rulebookNaming("urn:y:1")+"\ndata-schemas/sd-jwt/s-sd-jwt.json\n")

	var logs bytes.Buffer
	if p := discoverBySlug(t, root, &logs)["s"].RulebookPath; p != "" {
		t.Errorf("rulebook %q chosen although two rulebooks link the schema", p)
	}
}

func TestDiscover_TypeMetadataVCTFindsRulebook(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "data-schemas/sd-jwt/pox-sd-jwt.json",
		`{"title":"PoX","type":"object","properties":{"vct":{"type":"string"},"a":{"type":"string"}}}`)
	writeFile(t, root, "data-schemas/sd-jwt/pox-sd-jwt-type-metadata.json", `{"vct":"urn:pox:7"}`)
	writeFile(t, root, "rulebooks/rb-power-of-x/README.md", rulebookNaming("urn:pox:7"))

	var logs bytes.Buffer
	got := discoverBySlug(t, root, &logs)
	if p := got["pox"].RulebookPath; p != filepath.Join(root, "rulebooks/rb-power-of-x/README.md") {
		t.Fatalf("pox rulebook = %q, slugs %v:\n%s", p, keys(got), logs.String())
	}
}
