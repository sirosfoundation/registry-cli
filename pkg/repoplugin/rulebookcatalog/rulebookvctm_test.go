package rulebookcatalog

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirosfoundation/registry-cli/pkg/repoplugin"
)

// The real SCA-IBAN rulebook (testdata/README.md gives its source).
func TestParseRulebook_SCAIBAN(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "rb-sca-iban.md"))
	if err != nil {
		t.Fatal(err)
	}
	in := parseRulebook(string(data))

	if in.name != "SCA IBAN" {
		t.Errorf("name = %q", in.name)
	}
	if !strings.HasPrefix(in.description, "SCA-IBAN is a simple attestation type") ||
		!strings.HasSuffix(in.description, "authentication and user confirmation in banking applications.") {
		t.Errorf("description = %q", in.description)
	}

	// Chapter 3: sub (3.2) is an infrastructure claim and is left out.
	want := []struct {
		id        string
		mandatory bool
	}{
		{"masked_iban", true},
		{"iban", false},
		{"national_bank_code", false},
		{"bic", false},
		{"scheme_identifier", false},
		{"display_name", false},
		{"currency", false},
	}
	if len(in.claims) != len(want) {
		t.Fatalf("got %d claims, want %d: %+v", len(in.claims), len(want), in.claims)
	}
	for i, w := range want {
		c := in.claims[i]
		if len(c.Path) != 1 || c.Path[0] != w.id || c.Mandatory != w.mandatory {
			t.Errorf("claim %d = %v mandatory=%v, want %s mandatory=%v", i, c.Path, c.Mandatory, w.id, w.mandatory)
		}
		// 5.1 marks every one of these "MUST" be disclosable.
		if c.SD != "always" {
			t.Errorf("%s: sd = %q, want always", w.id, c.SD)
		}
	}
	if in.claims[0].Description != "Masked IBAN where first 4 and last 4 characters are unmasked" {
		t.Errorf("masked_iban description = %q", in.claims[0].Description)
	}
	if got := rulebookBaseVCT(filepath.Join("testdata", "rb-sca-iban.md")); got != "https://webuildconsortium.eu/sca/sca-iban/1.0" {
		t.Errorf("base VCT = %q", got)
	}
}

const templateRulebook = "# Attestation Rulebook for attestations of type Thing\n\n" +
	"## 3 Attestation attributes\n\n" +
	"### 3.1 Introduction\n\n" +
	"Thing is a test type.\nIt has two lines.\n\nSecond paragraph.\n\n" +
	"### 3.2 Mandatory attributes\n\n" +
	"#### 3.2.1 Group\n\n" +
	"| **Data Identifier** | **Definition** | **Optionality** |\n| --- | --- | --- |\n" +
	"| `name` | The name | M |\n" +
	"| address.city | City | O |\n" +
	"| iat | Issued at | M |\n\n" +
	"### 3.3 Optional attributes\n\n" +
	"| Data Identifier | Definition |\n|---|---|\n" +
	"| nick\\_name | Nickname |\n" +
	"| name | Repeated | \n\n" +
	"### 3.4 Conditional attributes\n\n" +
	"## 5 Formats\n\n" +
	"### 5.1 SD-JWT VC-based encoding\n\n" +
	"MUST extend `https://example.eu/thing/1.0` via `\"extends\"`\n\n" +
	"| **Data Identifier** | **Disclosable** |\n| --- | --- |\n" +
	"| name | MUST NOT |\n| address.city | MAY |\n| nick_name | MUST |\n\n" +
	"### 5.2 mdoc\n\n" +
	"| Data Identifier | Disclosable |\n|---|---|\n| name | MUST |\n"

func TestParseRulebook_Template(t *testing.T) {
	in := parseRulebook(templateRulebook)
	if in.name != "Thing" {
		t.Errorf("name = %q", in.name)
	}
	if in.description != "Thing is a test type. It has two lines." {
		t.Errorf("description = %q", in.description)
	}
	type claim struct {
		path      string
		mandatory bool
		sd        string
	}
	want := []claim{
		{"name", true, "never"}, // 5.2 row is ignored
		{"address/city", false, "allowed"},
		{"nick_name", false, "always"},
	}
	var got []claim
	for _, c := range in.claims {
		parts := make([]string, len(c.Path))
		for i, p := range c.Path {
			parts[i] = p.(string)
		}
		got = append(got, claim{strings.Join(parts, "/"), c.Mandatory, c.SD})
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("claim %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if in.claims[1].Display[0].Label != "City" {
		t.Errorf("nested label = %q", in.claims[1].Display[0].Label)
	}
}

func TestConvertRulebookToVCTM(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "ok.md", templateRulebook)
	writeFile(t, root, "empty.md", "# Attestation Rulebook for attestations of type Empty\n\n## 3 Attributes\n\n### 3.2 Mandatory attributes\n\nTODO\n")

	out, err := convertRulebookToVCTM(filepath.Join(root, "ok.md"), "thing", "https://example.eu/thing/1.0", nil)
	if err != nil {
		t.Fatal(err)
	}
	var v vctmOutput
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatal(err)
	}
	if v.VCT != "https://example.eu/thing/1.0" || v.Name != "Thing" || len(v.Claims) != 3 || len(v.Display) != 1 || v.Display[0].Name != "Thing" {
		t.Errorf("vctm = %+v", v)
	}

	if _, err := convertRulebookToVCTM(filepath.Join(root, "empty.md"), "empty", "https://example.eu/e/1.0", nil); err == nil {
		t.Error("rulebook without attributes converted")
	}
	if _, err := convertRulebookToVCTM(filepath.Join(root, "missing.md"), "x", "https://example.eu/x/1.0", nil); err == nil {
		t.Error("missing rulebook converted")
	}
}

func TestDiscover_RulebookOnly(t *testing.T) {
	const openSchema = `{"title":"T","type":"object","properties":{"vct":{"type":"string"},"a":{"type":"string"}}}`
	root := t.TempDir()
	// Rulebook-only with a base VCT: published from the rulebook.
	writeFile(t, root, "rulebooks/rb-thing/README.md", templateRulebook)
	// Rulebook-only without a base VCT: skipped with a warning.
	writeFile(t, root, "rulebooks/rb-novct/README.md", "# Attestation Rulebook for attestations of type NoVCT\n\n## 3 A\n\n### 3.2 Mandatory attributes\n\n| Data Identifier | Definition |\n|---|---|\n| x | X |\n")
	// A schema that fails conversion keeps its rulebook (no second warning).
	writeFile(t, root, "data-schemas/sd-jwt/broken-sd-jwt.json", openSchema)
	writeFile(t, root, "rulebooks/rb-broken/README.md", "# Attestation Rulebook for attestations of type Broken\n")
	// A schema-backed type keeps its rulebook.
	writeFile(t, root, "data-schemas/sd-jwt/done-sd-jwt.json", minimalSDJWT)
	writeFile(t, root, "rulebooks/rb-done/README.md", templateRulebook)
	// A rulebook naming a VCT that a schema already publishes is skipped.
	writeFile(t, root, "rulebooks/rb-dup/README.md", strings.Replace(templateRulebook, "https://example.eu/thing/1.0", "urn:test:1", 1))
	// Not a rulebook directory.
	writeFile(t, root, "rulebooks/templates/README.md", templateRulebook)

	var logs bytes.Buffer
	creds, err := (&RulebookCatalog{}).Discover(repoplugin.Context{
		RepoDir: root, Organization: "org", BaseURL: "https://r.example",
		Options: map[string]string{"attestation_los": "iso_18045_high", "binding_type": "key"},
		Logger:  slog.New(slog.NewTextHandler(&logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	bySlug := map[string]repoplugin.DiscoveredCredential{}
	for _, c := range creds {
		bySlug[c.Slug] = c
	}
	if len(bySlug) != 2 || bySlug["done"].Slug == "" || bySlug["thing"].Slug == "" {
		t.Fatalf("got slugs %v, want done and thing", keys(bySlug))
	}

	thing := bySlug["thing"]
	var v vctmOutput
	if err := json.Unmarshal(thing.GeneratedVCTM, &v); err != nil {
		t.Fatal(err)
	}
	if v.VCT != "https://example.eu/thing/1.0" || len(v.Claims) != 3 {
		t.Errorf("thing vctm = %+v", v)
	}
	if thing.RulebookPath == "" || thing.SchemaMetaSource == nil ||
		thing.SchemaMetaSource.RulebookURI != "https://r.example/org/thing/rulebook.html" {
		t.Errorf("thing not finished: rulebook %q meta %+v", thing.RulebookPath, thing.SchemaMetaSource)
	}

	l := logs.String()
	for _, w := range []string{
		`publishing a VCTM built from the rulebook" rulebook=` + filepath.Join(root, "rulebooks/rb-thing/README.md") + ` slug=thing`,
		`no data schema named after it and no base VCT in it" rulebook=` + filepath.Join(root, "rulebooks/rb-novct/README.md"),
		`its base VCT is already published by another type" rulebook=` + filepath.Join(root, "rulebooks/rb-dup/README.md"),
	} {
		if !strings.Contains(l, "level=WARN msg=\"") || !strings.Contains(l, w) {
			t.Errorf("missing warning %q in:\n%s", w, l)
		}
	}
	rulebookLines := linesContaining(l, "rulebook=")
	for _, dir := range []string{"rb-broken", "rb-done", "templates"} {
		if strings.Contains(rulebookLines, filepath.Join("rulebooks", dir)+"/") {
			t.Errorf("%s should not be handled as a rulebook-only type:\n%s", dir, rulebookLines)
		}
	}
	if strings.Count(l, "slug=broken") != 1 {
		t.Errorf("broken should be warned about once (schema conversion):\n%s", l)
	}
}

func keys(m map[string]repoplugin.DiscoveredCredential) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// linesContaining returns the lines of s that contain sub.
func linesContaining(s, sub string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, sub) {
			b.WriteString(line)
			b.WriteString("\n")
		}
	}
	return b.String()
}
