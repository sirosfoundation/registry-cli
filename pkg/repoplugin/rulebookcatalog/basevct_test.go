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

func TestSchemaType_UnmarshalJSON(t *testing.T) {
	tests := []struct {
		in      string
		want    schemaType
		wantErr bool
	}{
		{`"string"`, "string", false},
		{`["string","null"]`, "string", false},
		{`["null","object"]`, "object", false},
		{`["null"]`, "null", false},
		{`[]`, "", false},
		{`42`, "", true},
		{`[1]`, "", true},
	}
	for _, tt := range tests {
		var got schemaType
		err := json.Unmarshal([]byte(tt.in), &got)
		if (err != nil) != tt.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.in, got, tt.want)
		}
	}
}

// A nullable object property ("type": ["object","null"]) must parse and still
// yield its child claims.
func TestConvert_TypeArray(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "s.json", `{"title":"T","type":"object","properties":{
		"vct":{"const":"urn:test:1"},
		"share":{"type":["number","null"]},
		"addr":{"type":["object","null"],"properties":{"city":{"type":"string"}}}}}`)
	out, _, err := convertJSONSchemaToVCTM(filepath.Join(root, "s.json"), "s", "https://r.example", "org", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var v vctmOutput
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range v.Claims {
		if len(c.Path) == 2 && c.Path[0] == "addr" && c.Path[1] == "city" {
			found = true
		}
	}
	if !found {
		t.Errorf("child claim addr.city missing: %+v", v.Claims)
	}
}

func TestConvert_FallbackVCT(t *testing.T) {
	root := t.TempDir()
	open := filepath.Join(root, "open.json")
	fixed := filepath.Join(root, "fixed.json")
	writeFile(t, root, "open.json", `{"title":"T","type":"object","properties":{"vct":{"type":"string","format":"uri"}}}`)
	writeFile(t, root, "fixed.json", `{"title":"T","type":"object","properties":{"vct":{"const":"urn:schema:1"}}}`)

	tests := []struct {
		name, path, fallback, wantVCT string
		wantFallback, wantErr         bool
	}{
		{"open vct uses fallback", open, "urn:base:1", "urn:base:1", true, false},
		{"open vct without fallback is refused", open, "", "", false, true},
		{"schema vct wins over fallback", fixed, "urn:base:1", "urn:schema:1", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, used, err := convertJSONSchemaToVCTM(tt.path, "s", "https://r.example", "org", nil, tt.fallback)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			var v vctmOutput
			if err := json.Unmarshal(out, &v); err != nil {
				t.Fatal(err)
			}
			if v.VCT != tt.wantVCT || used != tt.wantFallback {
				t.Errorf("vct = %q (fallback %v), want %q (fallback %v)", v.VCT, used, tt.wantVCT, tt.wantFallback)
			}
		})
	}
}

func TestRulebookBaseVCT(t *testing.T) {
	tests := []struct{ name, doc, want string }{
		{"base VCT is", "For SCA-IBAN the proposed base VCT is: `https://example.eu/sca/sca-iban/1.0`\n", "https://example.eu/sca/sca-iban/1.0"},
		{"MUST extend", "(issuer-specific; MUST extend `https://example.eu/sca/sca-user/1.0` via `\"extends\"`)", "https://example.eu/sca/sca-user/1.0"},
		{"extends claim", "```json\n{\n  \"extends\": \"https://example.eu/x/1.0\"\n}\n```", "https://example.eu/x/1.0"},
		{"base VCT is preferred over the others",
			"\"extends\": \"https://example.eu/sca/1.0\"\nMUST extend `https://example.eu/b/1.0`\nthe base VCT is: `https://example.eu/a/1.0`",
			"https://example.eu/a/1.0"},
		{"MUST extend preferred over extends claim",
			"\"extends\": \"https://example.eu/sca/1.0\"\nMUST extend `https://example.eu/b/1.0`",
			"https://example.eu/b/1.0"},
		{"none", "Unique vct for this attestation type; extending the WE BUILD base VCT", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, "README.md", tt.doc)
			if got := rulebookBaseVCT(filepath.Join(root, "README.md")); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
	if got := rulebookBaseVCT(""); got != "" {
		t.Errorf("empty path: got %q", got)
	}
	if got := rulebookBaseVCT(filepath.Join(t.TempDir(), "missing.md")); got != "" {
		t.Errorf("missing file: got %q", got)
	}
}

// A schema whose vct is left open is published under its rulebook's base VCT,
// with a warning; without a usable rulebook it is still skipped, with a warning.
func TestDiscover_RulebookBaseVCT(t *testing.T) {
	const openSchema = `{"title":"T","type":"object","properties":{"vct":{"type":"string","format":"uri"},"a":{"type":"string"}}}`
	root := t.TempDir()
	writeFile(t, root, "data-schemas/sd-jwt/sca-card-sd-jwt.json", openSchema)
	writeFile(t, root, "rulebooks/rb-sca-card/README.md", "the proposed base VCT is: `https://example.eu/sca/sca-card/1.0`")
	writeFile(t, root, "data-schemas/sd-jwt/orphan-sd-jwt.json", openSchema)

	var logs bytes.Buffer
	creds, err := (&RulebookCatalog{}).Discover(repoplugin.Context{
		RepoDir: root, Organization: "org", BaseURL: "https://r.example",
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].Slug != "sca-card" {
		t.Fatalf("got %d credentials, want only sca-card: %+v", len(creds), creds)
	}
	var v vctmOutput
	if err := json.Unmarshal(creds[0].GeneratedVCTM, &v); err != nil {
		t.Fatal(err)
	}
	if v.VCT != "https://example.eu/sca/sca-card/1.0" {
		t.Errorf("vct = %q", v.VCT)
	}
	if creds[0].RulebookPath == "" {
		t.Error("rulebook not attached")
	}
	l := logs.String()
	if !strings.Contains(l, "level=WARN") || !strings.Contains(l, "using the base VCT named in the rulebook") || !strings.Contains(l, "slug=sca-card") {
		t.Errorf("no fallback warning logged for sca-card:\n%s", l)
	}
	if !strings.Contains(l, "skipping credential") || !strings.Contains(l, "slug=orphan") {
		t.Errorf("no skip warning logged for orphan:\n%s", l)
	}
}
