package cmd

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// A child's extends#integrity covers the parent's VCTM as published, after
// the build has dropped the parent's rejected asset references.
func TestBuild_ExtendsIntegrityCoversPublishedParent(t *testing.T) {
	const parentVCT, childVCT = "https://example.org/root/1.0", "https://example.org/child/1.0"
	repo := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(repo, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	write("data-schemas/sd-jwt/root-sd-jwt.json", `{"title":"Root","type":"object","properties":{"vct":{"const":"`+parentVCT+`"}}}`)
	write("data-schemas/sd-jwt/child-sd-jwt.json", `{"title":"Child","type":"object","properties":{"vct":{"const":"`+childVCT+`"},"x":{"type":"string"}}}`)
	write("rulebooks/rb-child/README.md", "The base VCT is: `"+childVCT+"`\n\nThis base type has claims `\"extends\"` that point to the type `"+parentVCT+"`.\n")
	// The card is rejected (script), the logo is kept.
	write("assets/root/card.svg", scriptCard)
	write("assets/root/logo.png", "\x89PNG\r\n\x1a\n")

	srcYAML, err := yaml.Marshal(map[string]interface{}{"sources": []map[string]interface{}{{
		"url": "file://" + repo, "organization": "testorg", "layout": "rulebook-catalog",
		"options": map[string]string{"attestation_los": "iso_18045_high", "binding_type": "key"},
	}}})
	require.NoError(t, err)
	srcFile := filepath.Join(t.TempDir(), "sources.yaml")
	require.NoError(t, os.WriteFile(srcFile, srcYAML, 0o644))
	out := t.TempDir()
	oldOut, oldBase, oldSrc, oldTpl, oldStatic := flagOutput, flagBaseURL, flagSources, flagTemplates, flagStatic
	t.Cleanup(func() {
		flagOutput, flagBaseURL, flagSources, flagTemplates, flagStatic = oldOut, oldBase, oldSrc, oldTpl, oldStatic
	})
	flagOutput, flagBaseURL, flagSources, flagTemplates, flagStatic = out, "https://registry.example.org", srcFile, "", ""
	require.NoError(t, runBuild(nil, nil))

	parent, err := os.ReadFile(filepath.Join(out, "testorg", "root.vctm.json"))
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(parent), "svg_template"), "the rejected card is dropped from the parent")
	assert.True(t, strings.Contains(string(parent), "root-logo.png"), "the logo stays")

	raw, err := os.ReadFile(filepath.Join(out, "testorg", "child.vctm.json"))
	require.NoError(t, err)
	var child map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &child))
	sum := sha256.Sum256(parent)
	assert.Equal(t, parentVCT, child["extends"])
	assert.Equal(t, "sha256-"+base64.StdEncoding.EncodeToString(sum[:]), child["extends#integrity"])
}
