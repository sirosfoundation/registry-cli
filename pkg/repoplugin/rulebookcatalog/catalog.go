// Package rulebookcatalog implements the repo plugin for EUDI-style attestation
// rulebook catalog repositories (e.g., webuild-attestation-rulebooks-catalog).
//
// These repositories organize credential data as:
//
//	data-schemas/sd-jwt/<name>-sd-jwt.json   (JSON Schema 2020-12 validation)
//	data-schemas/mdoc/<name>-mdoc.json       (mDOC validation schema; types
//	                                          without an SD-JWT schema are
//	                                          published as mdoc-only)
//	rulebooks/rb-<slug>/README.md            (governance document; a rulebook
//	                                          with no data schema is published
//	                                          from its own text when it names
//	                                          a base VCT)
//
// This plugin converts JSON Schema validation definitions into VCTM format
// and maps the directory structure to the registry pipeline's expectations.
package rulebookcatalog

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/sirosfoundation/registry-cli/pkg/mdocinfo"
	"github.com/sirosfoundation/registry-cli/pkg/repoplugin"
	"github.com/sirosfoundation/registry-cli/pkg/schemameta"
)

func init() {
	repoplugin.Register(&RulebookCatalog{})
}

// RulebookCatalog handles EUDI ARF-style rulebook catalog repositories.
type RulebookCatalog struct{}

// LinkStaged adds "extends" and "extends#integrity" to the base types once
// the build has finalized every VCTM (see repoplugin.StagedLinker).
func (r *RulebookCatalog) LinkStaged(creds []repoplugin.DiscoveredCredential, logger *slog.Logger) {
	linkParentTypes(creds, logger)
}

func (r *RulebookCatalog) Name() string { return "rulebook-catalog" }

func (r *RulebookCatalog) Description() string {
	return "EUDI-style catalog: data-schemas/{sd-jwt,mdoc}/ + rulebooks/rb-<slug>/"
}

func (r *RulebookCatalog) Discover(ctx repoplugin.Context) ([]repoplugin.DiscoveredCredential, error) {
	logger := ctx.Logger

	repoDir := ctx.RepoDir
	if ctx.SubPath != "" {
		repoDir = filepath.Join(repoDir, ctx.SubPath)
	}

	sdJWTDir := filepath.Join(repoDir, "data-schemas", "sd-jwt")
	mdocDir := filepath.Join(repoDir, "data-schemas", "mdoc")
	rulebooksDir := filepath.Join(repoDir, "rulebooks")

	sdEntries, err := readSchemaDir(sdJWTDir)
	if err != nil {
		return nil, fmt.Errorf("reading sd-jwt schema dir: %w", err)
	}
	mdocEntries, err := readSchemaDir(mdocDir)
	if err != nil {
		return nil, fmt.Errorf("reading mdoc schema dir: %w", err)
	}
	if len(sdEntries) == 0 && len(mdocEntries) == 0 {
		logger.Info("no data-schemas/sd-jwt or data-schemas/mdoc schemas found, skipping")
		return nil, nil
	}

	var results []repoplugin.DiscoveredCredential
	sdSlugs := make(map[string]bool)
	rulebooks := indexRulebooks(rulebooksDir)
	// Rulebooks some data schema already uses; rulebook-only discovery
	// leaves them alone even when the schema failed to convert.
	claimed := make(map[string]bool)

	// mdoc files by normalized slug, so an SD-JWT type finds its mdoc schema
	// when only one of the two file names carries a dsNNN- prefix.
	mdocBySlug := make(map[string]string)
	for _, name := range mdocEntries {
		if strings.HasSuffix(name, "-mdoc.json") {
			slug := normalizeSlug(strings.TrimSuffix(name, "-mdoc.json"))
			if _, ok := mdocBySlug[slug]; !ok {
				mdocBySlug[slug] = name
			}
		}
	}

	// Slugs that have a schema file of their own: their rb-<slug> rulebook
	// is never given to another schema.
	schemaSlugs := make(map[string]bool, len(sdEntries)+len(mdocBySlug))
	for _, name := range sdEntries {
		if strings.HasSuffix(name, "-sd-jwt.json") {
			schemaSlugs[normalizeSlug(strings.TrimSuffix(name, "-sd-jwt.json"))] = true
		}
	}
	for slug := range mdocBySlug {
		schemaSlugs[slug] = true
	}

	// SD-JWT VC schemas: each one is a credential type.
	for _, entry := range sdEntries {
		if !strings.HasSuffix(entry, "-sd-jwt.json") {
			continue
		}

		filename := entry
		rawSlug := strings.TrimSuffix(filename, "-sd-jwt.json")
		slug := normalizeSlug(rawSlug)
		sdSlugs[slug] = true

		schemaPath := filepath.Join(sdJWTDir, filename)

		// Discover visual assets (SVG templates, logos)
		assets, assetFiles := discoverAssets(repoDir, sdJWTDir, slug, rawSlug, ctx.BaseURL, ctx.Organization)

		// The rulebook is the one named after the schema, else the one that
		// links the schema file, else the one naming the schema's vct.
		// A schema that leaves vct open is matched, and converted, with the
		// vct of the type metadata document kept next to it.
		metadataVCT := typeMetadataVCT(sdJWTDir, rawSlug)
		matchVCT := schemaFileVCT(schemaPath)
		if matchVCT == "" {
			matchVCT = metadataVCT
		}
		rulebookPath := rulebooks.find(slug, rawSlug, filename, matchVCT, schemaSlugs)
		if rulebookPath != "" {
			claimed[rulebookPath] = true
		}

		// Parse JSON Schema and convert to VCTM (including asset references).
		// A schema that leaves vct open falls back to the vct of the type
		// metadata document kept next to it, else to the base VCT its
		// rulebook names.
		fallbackVCT, fallbackFrom := metadataVCT, rawSlug+"-sd-jwt-type-metadata.json"
		if fallbackVCT == "" {
			fallbackVCT, fallbackFrom = rulebooks.baseVCT[rulebookPath], rulebookPath
		}
		vctmJSON, usedFallback, err := convertJSONSchemaToVCTM(schemaPath, slug, ctx.BaseURL, ctx.Organization, assets, fallbackVCT)
		if err != nil {
			logger.Warn("skipping credential: JSON Schema conversion failed",
				"file", filename, "slug", slug, "error", err)
			continue
		}
		if usedFallback && fallbackFrom == rulebookPath {
			logger.Warn("schema has no vct value; using the base VCT named in the rulebook",
				"file", filename, "slug", slug, "vct", fallbackVCT, "rulebook", rulebookPath)
		} else if usedFallback {
			logger.Warn("schema has no vct value; using the vct of the type metadata document next to it",
				"file", filename, "slug", slug, "vct", fallbackVCT, "type_metadata", fallbackFrom)
		}

		cred := repoplugin.DiscoveredCredential{
			Org:           ctx.Organization,
			Slug:          slug,
			GeneratedVCTM: vctmJSON,
			FormatFiles:   make(map[string]string),
			Assets:        assetFiles,
			SourceURL:     ctx.Options["source_url"],
			SourceRepo:    ctx.Options["source_repo"],
		}

		// The original JSON Schema file is NOT a VCTM, but we keep a reference
		// for the sd-jwt format. The pipeline can use GeneratedVCTM for display.
		cred.FormatFiles["dc+sd-jwt"] = schemaPath

		// Look for matching mDOC schema
		mdocCandidates := []string{
			filepath.Join(mdocDir, rawSlug+"-mdoc.json"),
			filepath.Join(mdocDir, slug+"-mdoc.json"),
		}
		for _, mdocPath := range mdocCandidates {
			if _, statErr := os.Stat(mdocPath); statErr == nil {
				cred.FormatFiles["mso_mdoc"] = mdocPath
				break
			}
		}
		if _, found := cred.FormatFiles["mso_mdoc"]; !found {
			if name, ok := mdocBySlug[slug]; ok {
				cred.FormatFiles["mso_mdoc"] = filepath.Join(mdocDir, name)
			}
		}

		r.finishCredential(&cred, ctx, rulebookPath)
		results = append(results, cred)
		logger.Info("discovered credential from catalog",
			"org", ctx.Organization, "slug", slug,
			"has_mdoc", cred.FormatFiles["mso_mdoc"] != "",
			"has_rulebook", cred.RulebookPath != "")
	}

	// mdoc-only types: a data-schemas/mdoc/<name>-mdoc.json whose slug has no
	// SD-JWT VC schema. They publish the mdoc schema, the rulebook and the
	// assets; there is no VCTM.
	mdocSeen := make(map[string]string)
	for _, filename := range mdocEntries {
		if !strings.HasSuffix(filename, "-mdoc.json") {
			continue
		}
		rawSlug := strings.TrimSuffix(filename, "-mdoc.json")
		slug := normalizeSlug(rawSlug)
		if sdSlugs[slug] {
			continue
		}
		if prev, dup := mdocSeen[slug]; dup {
			logger.Warn("skipping mdoc schema: slug already provided by another file",
				"file", filename, "slug", slug, "kept", prev)
			continue
		}
		mdocPath := filepath.Join(mdocDir, filename)
		data, readErr := os.ReadFile(mdocPath)
		if readErr == nil {
			_, readErr = mdocinfo.Parse(data)
		}
		if readErr != nil {
			logger.Warn("skipping credential: mdoc schema is unreadable",
				"file", filename, "slug", slug, "error", readErr)
			continue
		}
		mdocSeen[slug] = filename

		_, assetFiles := discoverAssets(repoDir, sdJWTDir, slug, rawSlug, ctx.BaseURL, ctx.Organization)
		cred := repoplugin.DiscoveredCredential{
			Org:         ctx.Organization,
			Slug:        slug,
			FormatFiles: map[string]string{"mso_mdoc": mdocPath},
			Assets:      assetFiles,
			SourceURL:   ctx.Options["source_url"],
			SourceRepo:  ctx.Options["source_repo"],
		}
		r.finishCredential(&cred, ctx, rulebooks.byName(slug, rawSlug))
		results = append(results, cred)
		logger.Info("discovered mdoc-only credential from catalog",
			"org", ctx.Organization, "slug", slug,
			"has_rulebook", cred.RulebookPath != "")
	}

	results = append(results, r.discoverRulebookOnly(ctx, repoDir, sdJWTDir, rulebooks, schemaSlugs, claimed, results)...)

	logger.Info("rulebook-catalog discovery complete",
		"credentials", len(results))
	return results, nil
}

// discoverRulebookOnly publishes rulebooks/rb-<slug>/ directories that no
// data schema claimed, when the rulebook names a base VCT: the VCTM is built
// from the rulebook text. Each such type, and each rulebook left out, is
// logged as a warning.
func (r *RulebookCatalog) discoverRulebookOnly(ctx repoplugin.Context, repoDir, sdJWTDir string, rulebooks *rulebookIndex, schemaSlugs, claimed map[string]bool, found []repoplugin.DiscoveredCredential) []repoplugin.DiscoveredCredential {
	logger := ctx.Logger

	usedRulebooks := make(map[string]bool)
	usedSlugs := make(map[string]bool)
	usedVCTs := make(map[string]string)
	for _, c := range found {
		usedSlugs[c.Slug] = true
		if c.RulebookPath != "" {
			usedRulebooks[c.RulebookPath] = true
		}
		var v struct {
			VCT string `json:"vct"`
		}
		if len(c.GeneratedVCTM) > 0 && json.Unmarshal(c.GeneratedVCTM, &v) == nil && v.VCT != "" {
			usedVCTs[v.VCT] = c.Slug
		}
	}

	var results []repoplugin.DiscoveredCredential
	for _, dir := range rulebooks.dirs {
		rawSlug := strings.TrimPrefix(dir, "rb-")
		slug := normalizeSlug(rawSlug)
		rbPath := rulebooks.readme[dir]
		if claimed[rbPath] || usedRulebooks[rbPath] || usedSlugs[slug] || schemaSlugs[slug] {
			continue
		}

		vct := rulebooks.baseVCT[rbPath]
		if vct == "" {
			logger.Warn("skipping rulebook: no data schema named after it and no base VCT in it",
				"rulebook", rbPath, "slug", slug)
			continue
		}
		if other, dup := usedVCTs[vct]; dup {
			logger.Warn("skipping rulebook: its base VCT is already published by another type",
				"rulebook", rbPath, "slug", slug, "vct", vct, "published_by", other)
			continue
		}

		assets, assetFiles := discoverAssets(repoDir, sdJWTDir, slug, rawSlug, ctx.BaseURL, ctx.Organization)
		vctmJSON, convErr := convertRulebookToVCTM(rbPath, slug, vct, assets)
		if convErr != nil {
			logger.Warn("skipping rulebook: no data schema named after it and the rulebook could not be converted",
				"rulebook", rbPath, "slug", slug, "vct", vct, "error", convErr)
			continue
		}

		cred := repoplugin.DiscoveredCredential{
			Org:           ctx.Organization,
			Slug:          slug,
			GeneratedVCTM: vctmJSON,
			FormatFiles:   make(map[string]string),
			Assets:        assetFiles,
			SourceURL:     ctx.Options["source_url"],
			SourceRepo:    ctx.Options["source_repo"],
		}
		r.finishCredential(&cred, ctx, rbPath)
		usedSlugs[slug] = true
		usedVCTs[vct] = slug
		results = append(results, cred)
		logger.Warn("rulebook has no data schema named after it; publishing a VCTM built from the rulebook",
			"rulebook", rbPath, "slug", slug, "vct", vct)
	}
	return results
}

// readSchemaDir returns the sorted file names in dir. A missing directory
// yields no entries.
func readSchemaDir(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// finishCredential attaches the rulebook and the source-level metadata
// (options) shared by every credential type.
func (r *RulebookCatalog) finishCredential(cred *repoplugin.DiscoveredCredential, ctx repoplugin.Context, rulebookPath string) {
	cred.RulebookPath = rulebookPath
	cred.SchemaMetaSource = buildSchemaMetaFromOptions(ctx.Options, cred.Slug, ctx.BaseURL, ctx.Organization, cred.RulebookPath != "")
}

// discoverAssets searches for SVG templates, logos, and other visual assets
// associated with a credential. It returns two maps:
//   - assets: asset key → registry URL (for VCTM embedding)
//   - assetFiles: asset key → absolute file path (for staging)
//
// Convention search paths (in priority order):
//
//	assets/<slug>/card.svg, assets/<slug>/card-dark.svg, assets/<slug>/logo.{svg,png}
//	data-schemas/sd-jwt/<slug>-card.svg, <rawSlug>-card.svg
//	display/<slug>.svg, display/<slug>-card.svg
func discoverAssets(repoDir, sdJWTDir, slug, rawSlug, baseURL, org string) (assets map[string]string, assetFiles map[string]string) {
	assets = make(map[string]string)
	assetFiles = make(map[string]string)

	type candidate struct {
		key  string
		path string
	}

	candidates := []candidate{
		// assets/<slug>/ directory (preferred)
		{"svg_template", filepath.Join(repoDir, "assets", slug, "card.svg")},
		{"svg_template", filepath.Join(repoDir, "assets", slug, slug+"-card.svg")},
		{"svg_template_dark", filepath.Join(repoDir, "assets", slug, "card-dark.svg")},
		{"logo", filepath.Join(repoDir, "assets", slug, "logo.svg")},
		{"logo", filepath.Join(repoDir, "assets", slug, "logo.png")},

		// Co-located with schema in data-schemas/sd-jwt/
		{"svg_template", filepath.Join(sdJWTDir, slug+"-card.svg")},
		{"svg_template", filepath.Join(sdJWTDir, rawSlug+"-card.svg")},
		{"logo", filepath.Join(sdJWTDir, slug+"-logo.svg")},
		{"logo", filepath.Join(sdJWTDir, rawSlug+"-logo.svg")},
		{"logo", filepath.Join(sdJWTDir, slug+"-logo.png")},
		{"logo", filepath.Join(sdJWTDir, rawSlug+"-logo.png")},

		// display/ directory
		{"svg_template", filepath.Join(repoDir, "display", slug+"-card.svg")},
		{"svg_template", filepath.Join(repoDir, "display", slug+".svg")},
		{"logo", filepath.Join(repoDir, "display", slug+"-logo.svg")},
		{"logo", filepath.Join(repoDir, "display", slug+"-logo.png")},
	}

	for _, c := range candidates {
		if _, alreadyFound := assetFiles[c.key]; alreadyFound {
			continue
		}
		if _, err := os.Stat(c.path); err == nil {
			ext := filepath.Ext(c.path)
			assetFilename := slug + "-" + c.key + ext
			assetURL := fmt.Sprintf("%s/%s/%s", strings.TrimRight(baseURL, "/"), org, assetFilename)
			assets[c.key] = assetURL
			assetFiles[c.key] = c.path
		}
	}

	return assets, assetFiles
}

// dsPrefix matches legacy "dsNNN-" prefixes in filenames.
var dsPrefix = regexp.MustCompile(`^ds\d+-`)

// normalizeSlug converts raw filenames to canonical credential slugs.
// Examples: "ds002-pid" → "pid", "company-info" → "company-info"
func normalizeSlug(raw string) string {
	// Strip dsNNN- prefix if present
	slug := dsPrefix.ReplaceAllString(raw, "")
	return slug
}

// buildSchemaMetaFromOptions constructs a SchemaMetaSource from source-level defaults.
func buildSchemaMetaFromOptions(options map[string]string, slug, baseURL, org string, hasRulebook bool) *schemameta.SchemaMetaSource {
	los := options["attestation_los"]
	binding := options["binding_type"]

	// If neither is provided, return nil (credential won't be TS11-compliant)
	if los == "" && binding == "" {
		return nil
	}

	src := &schemameta.SchemaMetaSource{
		AttestationLoS: los,
		BindingType:    binding,
	}

	if v, ok := options["version"]; ok {
		src.Version = v
	}

	if hasRulebook {
		src.RulebookURI = fmt.Sprintf("%s/%s/%s/rulebook.html", baseURL, org, slug)
	}

	return src
}
