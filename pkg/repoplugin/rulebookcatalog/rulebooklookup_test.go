package rulebookcatalog

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/sirosfoundation/registry-cli/pkg/repoplugin"
)

// TestFindRulebook covers the resolver directly. Its cases do not depend on
// the host filesystem's case sensitivity, which is the whole point: the
// os.Stat lookup this replaced gave different answers on macOS and on the
// Linux runner that publishes the registry.
func TestFindRulebook(t *testing.T) {
	tests := []struct {
		name  string
		files []string
		slugs []string
		want  string
	}{
		{"exact convention", []string{"rulebooks/rb-pid/README.md"},
			[]string{"pid"}, "rulebooks/rb-pid/README.md"},
		{"lower-case file, the eInvoice case", []string{"rulebooks/rb-eInvoice/readme.md"},
			[]string{"eInvoice"}, "rulebooks/rb-eInvoice/readme.md"},
		{"directory and file both differ in case", []string{"rulebooks/rb-EINVOICE/ReadMe.MD"},
			[]string{"einvoice"}, "rulebooks/rb-EINVOICE/ReadMe.MD"},
		{"raw slug matches when the normalised one does not",
			[]string{"rulebooks/rb-ds001-ebwoid/readme.md"},
			[]string{"ebwoid", "ds001-ebwoid"}, "rulebooks/rb-ds001-ebwoid/readme.md"},
		{"directory name genuinely differs, not forgiven",
			[]string{"rulebooks/rb-esg/README.md"}, []string{"esg-certificate"}, ""},
		{"a directory but no readme", []string{"rulebooks/rb-pid/schema.json"},
			[]string{"pid"}, ""},
		{"readme is a directory, not a file",
			[]string{"rulebooks/rb-pid/README.md/keep"}, []string{"pid"}, ""},
		{"no rulebooks directory at all", nil, []string{"pid"}, ""},
		{"empty slug is skipped", []string{"rulebooks/rb-/README.md"}, []string{""}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for _, rel := range tt.files {
				writeFile(t, root, rel, "# rulebook")
			}
			got := findRulebook(filepath.Join(root, "rulebooks"), tt.slugs...)
			want := ""
			if tt.want != "" {
				want = filepath.Join(root, tt.want)
			}
			if got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// TestDiscover_RulebookCaseDoesNotDecidePublication is the regression guard
// for webuild-attestation-rulebooks-catalog#322: a rulebook named readme.md
// published locally on macOS and was dropped on the Linux runner, so the
// assertion below checks the discovered path against the directory's real
// entries rather than trusting os.Stat.
func TestDiscover_RulebookCaseDoesNotDecidePublication(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "data-schemas/sd-jwt/eInvoice-sd-jwt.json", minimalSDJWT)
	writeFile(t, root, "rulebooks/rb-eInvoice/readme.md", "# eInvoice")

	creds, err := (&RulebookCatalog{}).Discover(repoplugin.Context{
		RepoDir: root, Organization: "org", BaseURL: "https://r.example",
		Options: map[string]string{"attestation_los": "iso_18045_high", "binding_type": "key"},
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 {
		t.Fatalf("discovered %d credentials, want 1", len(creds))
	}
	cred := creds[0]
	if cred.RulebookPath == "" {
		t.Fatal("no rulebook discovered, so the entry would be published without a rulebookURI or dropped")
	}

	// os.Stat on a case-insensitive filesystem accepts a spelling the
	// directory does not hold, and the Linux runner does not, so compare
	// against what the directory actually lists.
	dir := filepath.Dir(cred.RulebookPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Name() == filepath.Base(cred.RulebookPath) {
			found = true
		}
	}
	if !found {
		t.Errorf("rulebook path %q is a spelling %s does not contain; it resolves only on a case-insensitive filesystem", cred.RulebookPath, dir)
	}
	if cred.SchemaMetaSource == nil || cred.SchemaMetaSource.RulebookURI == "" {
		t.Error("no rulebookURI recorded, which TS11 section 4.2 requires per attestation type")
	}
}
