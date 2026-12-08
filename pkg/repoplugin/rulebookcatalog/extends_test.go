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

const scaRoot = "https://webuildconsortium.eu/sca/1.0"

// The three real SCA rulebooks name the root SCA type, two in prose and
// rb-sca-user through its "Layer 1" block only.
func TestRulebookParentVCT_SCA(t *testing.T) {
	for _, name := range []string{"rb-sca-card-dpc.md", "rb-sca-iban.md", "rb-sca-user.md"} {
		if got := rulebookParentVCT(filepath.Join("testdata", name)); got != scaRoot {
			t.Errorf("%s: parent = %q, want %q", name, got, scaRoot)
		}
	}
}

func TestRulebookParentVCT_Text(t *testing.T) {
	tests := []struct{ name, doc, want string }{
		{"none", "# T\n\nNo hierarchy here.\n", ""},
		// "above." ends the sentence: the issuer URI further down is not the parent.
		{"above without layer block", "This type has claims `\"extends\"` and `\"extends#integrity\"` pointing to the base VCT above. More text.\n\n```\nhttps://issuer.example/x/1.0\n```\n", ""},
		{"prose", "This base type has claims `\"extends\"` and `\"extends#integrity\"` that point to the base VCT type\n`https://example.org/root/1.0`.\n", "https://example.org/root/1.0"},
		{"layer block", "**Layer 1, Root (abstract):**\n\n```\nhttps://example.org/root/1.0\n```\n\n**Layer 2, Base:**\n\n```\nhttps://example.org/base/1.0\n```\n", "https://example.org/root/1.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "README.md")
			if err := os.WriteFile(p, []byte(tt.doc), 0o644); err != nil {
				t.Fatal(err)
			}
			if got := rulebookParentVCT(p); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func discoverByVCT(t *testing.T, root string, logs *bytes.Buffer) map[string]repoplugin.DiscoveredCredential {
	t.Helper()
	creds, err := (&RulebookCatalog{}).Discover(repoplugin.Context{
		RepoDir: root, Organization: "org", BaseURL: "https://r.example",
		Logger: slog.New(slog.NewTextHandler(logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	(&RulebookCatalog{}).LinkStaged(creds, slog.New(slog.NewTextHandler(logs, nil)))
	out := make(map[string]repoplugin.DiscoveredCredential)
	for _, c := range creds {
		out[vctOf(c.GeneratedVCTM)] = c
	}
	return out
}

func extendsOf(t *testing.T, c repoplugin.DiscoveredCredential) (string, string) {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(c.GeneratedVCTM, &v); err != nil {
		t.Fatal(err)
	}
	e, _ := v["extends"].(string)
	i, _ := v["extends#integrity"].(string)
	return e, i
}

func copyRulebook(t *testing.T, root, name string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "rb-"+name+".md"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, filepath.Join("rulebooks", "rb-"+name, "README.md"), string(data))
}

// With the root SCA type in the catalogue, the rulebook-only SCA types
// extend it, with the integrity of the root's VCTM as generated.
func TestDiscover_LinksSCARoot(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "data-schemas/sd-jwt/sca-sd-jwt.json",
		`{"title":"SCA","type":"object","properties":{"vct":{"const":"`+scaRoot+`"}}}`)
	copyRulebook(t, root, "sca-iban")
	copyRulebook(t, root, "sca-user")

	var logs bytes.Buffer
	byVCT := discoverByVCT(t, root, &logs)
	rootCred, ok := byVCT[scaRoot]
	if !ok {
		t.Fatalf("root type not discovered: %v\n%s", byVCT, logs.String())
	}
	if e, i := extendsOf(t, rootCred); e != "" || i != "" {
		t.Errorf("root has extends %q %q", e, i)
	}
	for _, vct := range []string{"https://webuildconsortium.eu/sca/sca-iban/1.0", "https://webuildconsortium.eu/sca/sca-user/1.0"} {
		c, ok := byVCT[vct]
		if !ok {
			t.Fatalf("%s not discovered\n%s", vct, logs.String())
		}
		e, i := extendsOf(t, c)
		if e != scaRoot || i != sriSHA256(rootCred.GeneratedVCTM) {
			t.Errorf("%s: extends = %q, integrity = %q, want %q, %q", vct, e, i, scaRoot, sriSHA256(rootCred.GeneratedVCTM))
		}
	}
}

// Without the root type the members are left out and a warning names it.
func TestDiscover_ParentNotPublished(t *testing.T) {
	root := t.TempDir()
	// The plugin skips a catalogue with no schema at all.
	writeFile(t, root, "data-schemas/sd-jwt/other-sd-jwt.json", `{"title":"Other","type":"object","properties":{"vct":{"const":"https://example.org/other/1.0"},"x":{"type":"string"}}}`)
	copyRulebook(t, root, "sca-iban")
	var logs bytes.Buffer
	byVCT := discoverByVCT(t, root, &logs)
	c, ok := byVCT["https://webuildconsortium.eu/sca/sca-iban/1.0"]
	if !ok {
		t.Fatalf("sca-iban not discovered\n%s", logs.String())
	}
	if e, i := extendsOf(t, c); e != "" || i != "" {
		t.Errorf("extends = %q %q, want none", e, i)
	}
	if !strings.Contains(logs.String(), "does not publish it; leaving out extends") || !strings.Contains(logs.String(), scaRoot) {
		t.Errorf("no warning naming the parent:\n%s", logs.String())
	}
}

// A three-level chain is linked parent first: the leaf's integrity covers
// the middle type's VCTM including the middle type's own extends members,
// whatever order discovery returned them in.
func TestDiscover_ChainLinksParentFirst(t *testing.T) {
	root := t.TempDir()
	const top, mid, leaf = "https://example.org/a-top/1.0", "https://example.org/mid/1.0", "https://example.org/leaf/1.0"
	schema := func(title, vct string) string {
		return `{"title":"` + title + `","type":"object","properties":{"vct":{"const":"` + vct + `"},"x":{"type":"string"}}}`
	}
	// File names sort leaf (a-) before mid (b-) before top (c-).
	writeFile(t, root, "data-schemas/sd-jwt/a-leaf-sd-jwt.json", schema("Leaf", leaf))
	writeFile(t, root, "data-schemas/sd-jwt/b-mid-sd-jwt.json", schema("Mid", mid))
	writeFile(t, root, "data-schemas/sd-jwt/c-top-sd-jwt.json", schema("Top", top))
	writeFile(t, root, "rulebooks/rb-a-leaf/README.md", "The base VCT is: `"+leaf+"`\n\nThis base type has claims `\"extends\"` that point to the type `"+mid+"`.\n")
	writeFile(t, root, "rulebooks/rb-b-mid/README.md", "The base VCT is: `"+mid+"`\n\nThis base type has claims `\"extends\"` that point to the type `"+top+"`.\n")

	var logs bytes.Buffer
	byVCT := discoverByVCT(t, root, &logs)
	if e, i := extendsOf(t, byVCT[mid]); e != top || i != sriSHA256(byVCT[top].GeneratedVCTM) {
		t.Errorf("mid: extends = %q, %q", e, i)
	}
	if e, i := extendsOf(t, byVCT[leaf]); e != mid || i != sriSHA256(byVCT[mid].GeneratedVCTM) {
		t.Errorf("leaf: extends = %q, %q; want the hash of mid's final VCTM", e, i)
	}
}

// A type whose vct is not its rulebook's base VCT gets no extends.
func TestDiscover_ExtendsOnlyOnTheRulebooksBaseType(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "data-schemas/sd-jwt/top-sd-jwt.json", `{"title":"Top","type":"object","properties":{"vct":{"const":"https://example.org/top/1.0"}}}`)
	writeFile(t, root, "data-schemas/sd-jwt/other-sd-jwt.json", `{"title":"Other","type":"object","properties":{"vct":{"const":"https://example.org/other/1.0"},"x":{"type":"string"}}}`)
	writeFile(t, root, "rulebooks/rb-other/README.md", "The base VCT is: `https://example.org/not-other/1.0`\n\nThis base type has claims `\"extends\"` that point to the type `https://example.org/top/1.0`.\n")
	var logs bytes.Buffer
	byVCT := discoverByVCT(t, root, &logs)
	if e, _ := extendsOf(t, byVCT["https://example.org/other/1.0"]); e != "" {
		t.Errorf("extends = %q, want none", e)
	}
}

// A cycle does not loop and leaves the hashes it does write valid.
func TestDiscover_ExtendsCycle(t *testing.T) {
	root := t.TempDir()
	const a, b = "https://example.org/a/1.0", "https://example.org/b/1.0"
	for _, x := range [][3]string{{"a", a, b}, {"b", b, a}} {
		writeFile(t, root, "data-schemas/sd-jwt/"+x[0]+"-sd-jwt.json", `{"title":"`+x[0]+`","type":"object","properties":{"vct":{"const":"`+x[1]+`"},"x":{"type":"string"}}}`)
		writeFile(t, root, "rulebooks/rb-"+x[0]+"/README.md", "The base VCT is: `"+x[1]+"`\n\nThis base type has claims `\"extends\"` that point to the type `"+x[2]+"`.\n")
	}
	var logs bytes.Buffer
	byVCT := discoverByVCT(t, root, &logs)
	if !strings.Contains(logs.String(), "cycle") {
		t.Errorf("no cycle warning:\n%s", logs.String())
	}
	for _, vct := range []string{a, b} {
		e, i := extendsOf(t, byVCT[vct])
		if e == "" {
			continue
		}
		if i != sriSHA256(byVCT[e].GeneratedVCTM) {
			t.Errorf("%s: integrity does not match %s's VCTM", vct, e)
		}
	}
}
