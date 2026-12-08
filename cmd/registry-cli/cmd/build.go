package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sirosfoundation/registry-cli/pkg/assets"
	"github.com/sirosfoundation/registry-cli/pkg/attributes"
	"github.com/sirosfoundation/registry-cli/pkg/discovery"
	"github.com/sirosfoundation/registry-cli/pkg/mdcred"
	"github.com/sirosfoundation/registry-cli/pkg/mdocinfo"
	"github.com/sirosfoundation/registry-cli/pkg/render"
	"github.com/sirosfoundation/registry-cli/pkg/repoplugin"
	"github.com/sirosfoundation/registry-cli/pkg/schemameta"

	// Register repo layout plugins
	_ "github.com/sirosfoundation/registry-cli/pkg/repoplugin/defaultlayout"
	_ "github.com/sirosfoundation/registry-cli/pkg/repoplugin/rulebookcatalog"
)

var buildCmd = &cobra.Command{
	Use:   "build",
	Short: "Build the registry site and API payloads",
	Long: `Discover credential repositories from sources.yaml, fetch credential data,
infer SchemaMeta envelopes, and generate the static site with unsigned API payloads.`,
	RunE: runBuild,
}

var (
	flagOutput    string
	flagBaseURL   string
	flagSources   string
	flagTemplates string
	flagStatic    string
)

func init() {
	buildCmd.Flags().StringVar(&flagOutput, "output", "dist", "Output directory")
	buildCmd.Flags().StringVar(&flagBaseURL, "base-url", "https://registry.siros.org", "Base URL for the registry site")
	buildCmd.Flags().StringVar(&flagSources, "sources", "sources.yaml", "Path to sources.yaml manifest")
	buildCmd.Flags().StringVar(&flagTemplates, "templates", "", "Path to site-specific template overrides")
	buildCmd.Flags().StringVar(&flagStatic, "static", "", "Path to static assets directory")
	rootCmd.AddCommand(buildCmd)
}

func runBuild(cmd *cobra.Command, args []string) error {
	logger := slog.Default()
	flagBaseURL = strings.TrimRight(flagBaseURL, "/")

	// 1. Load sources manifest
	manifest, err := discovery.LoadManifest(flagSources)
	if err != nil {
		return fmt.Errorf("loading sources: %w", err)
	}
	logger.Info("loaded sources manifest", "sources", len(manifest.Sources), "default_branch", manifest.Defaults.Branch)

	// 2. Resolve sources into concrete repos
	resolvers := buildResolvers()
	repos, err := discovery.ResolveAll(manifest, resolvers)
	if err != nil {
		return fmt.Errorf("resolving sources: %w", err)
	}
	logger.Info("resolved repos", "count", len(repos))
	for _, r := range repos {
		logger.Info("  repo", "url", r.URL, "branch", r.Branch, "origin", r.Origin)
	}

	// 3. Clone/fetch repos and discover credentials
	workDir, err := os.MkdirTemp("", "registry-cli-*")
	if err != nil {
		return fmt.Errorf("creating work directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	gitToken := os.Getenv("GITHUB_TOKEN")

	var schemas []*schemameta.SchemaMeta
	lastUpdated := make(map[string]string)
	for _, repo := range repos {
		repoSchemas, repoLastUpdated, processErr := processRepo(repo, workDir, flagBaseURL, gitToken, logger)
		if processErr != nil {
			logger.Warn("skipping repo", "url", repo.URL, "error", processErr)
			continue
		}
		schemas = append(schemas, repoSchemas...)
		for id, t := range repoLastUpdated {
			lastUpdated[id] = t
		}
	}
	logger.Info("discovered schemas", "count", len(schemas))

	// 4. Validate schemas against TS11 JSON schema and track compliance
	ts11Compliant := make(map[string]bool)
	var ts11Schemas []*schemameta.SchemaMeta
	validator, err := schemameta.NewValidator()
	if err != nil {
		logger.Warn("could not load TS11 schema validator", "error", err)
	} else {
		for _, sm := range schemas {
			if valErr := validator.Validate(sm); valErr != nil {
				logger.Info("credential is not TS11-compliant", "id", sm.ID, "reason", valErr)
			} else {
				ts11Compliant[sm.ID] = true
				ts11Schemas = append(ts11Schemas, sm)
			}
		}
	}
	logger.Info("TS11 compliance", "total", len(schemas), "compliant", len(ts11Schemas))

	// 5. Write API outputs (only TS11-compliant schemas)
	if writeErr := writeOutputs(flagOutput, flagBaseURL, ts11Schemas); writeErr != nil {
		return fmt.Errorf("writing outputs: %w", writeErr)
	}

	// 5b. Write legacy API output (all schemas, including non-TS11)
	if writeErr := writeLegacyOutput(flagOutput, schemas); writeErr != nil {
		return fmt.Errorf("writing legacy output: %w", writeErr)
	}

	// 6. Render HTML site (all credentials, with TS11 compliance flag)
	credentials, err := buildCredentialData(repos, workDir, flagOutput, schemas, flagBaseURL, ts11Compliant, lastUpdated)
	if err != nil {
		return fmt.Errorf("building credential data: %w", err)
	}

	// 6b. Write .well-known/vctm-registry.json (backward-compatible legacy format)
	if writeErr := writeVCTMRegistryJSON(flagOutput, flagBaseURL, credentials); writeErr != nil {
		return fmt.Errorf("writing vctm-registry.json: %w", writeErr)
	}

	// 6c. Write organization-scoped API views (SIROS extension, see writeOrgScopedOutputs)
	if writeErr := writeOrgScopedOutputs(flagOutput, flagBaseURL, credentials); writeErr != nil {
		return fmt.Errorf("writing org-scoped outputs: %w", writeErr)
	}

	renderer, err := render.NewRenderer(flagTemplates)
	if err != nil {
		return fmt.Errorf("creating renderer: %w", err)
	}

	// Group credentials by org
	orgMap := make(map[string][]render.CredentialData)
	for _, cred := range credentials {
		orgMap[cred.Org] = append(orgMap[cred.Org], cred)
	}
	var orgs []render.OrgData
	for orgName, orgCreds := range orgMap {
		hasTS11 := false
		for _, c := range orgCreds {
			if c.TS11Compliant {
				hasTS11 = true
				break
			}
		}
		// Construct GitHub avatar URL from org name
		avatarURL := "https://github.com/" + orgName + ".png?size=80"
		orgs = append(orgs, render.OrgData{Name: orgName, Credentials: orgCreds, HasTS11: hasTS11, AvatarURL: avatarURL})
	}

	ts11Count := 0
	for _, c := range credentials {
		if c.TS11Compliant {
			ts11Count++
		}
	}

	// 5c. Generate TS11 §2 Catalogue of Attributes from VCTM claims
	attrInputs := credentialInputsFromData(credentials)
	catalogue := attributes.InferFromCredentials(attrInputs, flagBaseURL)
	if writeErr := writeAttributeOutputs(flagOutput, catalogue); writeErr != nil {
		return fmt.Errorf("writing attribute outputs: %w", writeErr)
	}
	logger.Info("generated attribute catalogue", "attributes", len(catalogue))

	siteData := render.SiteData{
		BaseURL:     flagBaseURL,
		Credentials: credentials,
		BuildTime:   time.Now().UTC().Format(time.RFC3339),
		Orgs:        orgs,
		TS11Count:   ts11Count,
		Attributes:  render.CollectAttributes(credentials),
	}

	if err := renderer.RenderIndex(flagOutput, siteData); err != nil {
		return fmt.Errorf("rendering index: %w", err)
	}
	for _, cred := range credentials {
		if err := renderer.RenderCredential(flagOutput, cred); err != nil {
			return fmt.Errorf("rendering credential %s/%s: %w", cred.Org, cred.Slug, err)
		}
		if err := renderer.RenderRulebook(flagOutput, cred); err != nil {
			return fmt.Errorf("rendering rulebook %s/%s: %w", cred.Org, cred.Slug, err)
		}
	}
	for _, orgData := range orgs {
		if err := renderer.RenderOrg(flagOutput, orgData); err != nil {
			return fmt.Errorf("rendering org %s: %w", orgData.Name, err)
		}
	}
	if err := renderer.RenderTS11Docs(flagOutput, siteData); err != nil {
		return fmt.Errorf("rendering TS11 docs: %w", err)
	}
	if err := renderer.RenderAPIDocs(flagOutput, siteData); err != nil {
		return fmt.Errorf("rendering API docs: %w", err)
	}
	if err := renderer.RenderAttributes(flagOutput, siteData); err != nil {
		return fmt.Errorf("rendering attributes catalogue: %w", err)
	}
	if err := renderer.RenderExtraDocPages(flagOutput, siteData); err != nil {
		return fmt.Errorf("rendering extra doc pages: %w", err)
	}

	// 7. Copy OpenAPI spec
	if err := writeOpenAPISpec(flagOutput); err != nil {
		return fmt.Errorf("writing OpenAPI spec: %w", err)
	}

	// 7b. Write DCAT-AP catalog for machine discovery
	if err := writeDCATCatalog(flagOutput, flagBaseURL, schemas, siteData.BuildTime); err != nil {
		return fmt.Errorf("writing DCAT catalog: %w", err)
	}

	// 8. Copy static assets
	if flagStatic != "" {
		staticDst := filepath.Join(flagOutput, "static")
		if err := render.CopyStaticAssets(flagStatic, staticDst); err != nil {
			return fmt.Errorf("copying static assets: %w", err)
		}
	}

	logger.Info("build complete", "output", flagOutput, "schemas", len(schemas),
		"credentials", len(credentials), "attributes", len(siteData.Attributes))
	return nil
}

func buildResolvers() []discovery.Resolver {
	var resolvers []discovery.Resolver

	// GitHub resolver (uses GITHUB_TOKEN from environment)
	if token := os.Getenv("GITHUB_TOKEN"); token != "" {
		resolvers = append(resolvers, discovery.NewGitHubResolverWithToken(token))
	} else {
		resolvers = append(resolvers, discovery.NewGitHubResolverUnauthenticated())
	}

	return resolvers
}

// processRepo discovers credentials in repo and returns their SchemaMeta
// envelopes plus a lastUpdated map (schema ID → RFC 3339 committer date of
// the most recent commit touching that credential's own source files).
func processRepo(repo discovery.ResolvedRepo, workDir, baseURL, gitToken string, logger *slog.Logger) ([]*schemameta.SchemaMeta, map[string]string, error) {
	// Validate repo.Path if set: must be relative, no traversal
	if repo.Path != "" {
		clean := filepath.Clean(repo.Path)
		if filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" || containsDotDot(clean) {
			return nil, nil, fmt.Errorf("source path must be a relative path within the repo: %q", repo.Path)
		}
	}

	// Determine org name: explicit label > URL inference
	org := repo.Organization
	if org == "" {
		org = extractOrg(repo.URL)
	}
	if org == "" {
		return nil, nil, fmt.Errorf("cannot determine org from URL %q", repo.URL)
	}

	var repoDir string
	if repo.Origin == "local" {
		// Local directory: use file:// URL path directly, no git clone
		localPath := strings.TrimPrefix(repo.URL, "file://")
		absPath, err := filepath.Abs(localPath)
		if err != nil {
			return nil, nil, fmt.Errorf("resolving local path %q: %w", localPath, err)
		}
		repoDir = absPath
		logger.Info("using local directory", "path", repoDir)
	} else {
		// Clone repo
		repoDir = filepath.Join(workDir, org, extractRepoName(repo.URL))
		if err := cloneRepo(repo.URL, repo.Branch, repoDir, gitToken); err != nil {
			return nil, nil, fmt.Errorf("cloning %s: %w", repo.URL, err)
		}
	}

	// Determine which plugin to use
	layoutName := repo.Layout
	if layoutName == "" {
		layoutName = "default"
	}

	// If using a non-default plugin, delegate entirely to the plugin
	if layoutName != "default" {
		return processRepoWithPlugin(layoutName, repo, repoDir, org, baseURL, logger)
	}

	// Default layout: existing inline logic (kept for backward compatibility
	// and to avoid a risky refactor of the enrichment path in one step).

	// Pass 0: convert markdown credential files to VCTM format files
	converted, err := mdcred.ConvertDirPath(repoDir, repo.Path, baseURL)
	if err != nil {
		logger.Warn("markdown credential conversion", "error", err)
	}
	mdSourceBySlug := make(map[string]string, len(converted))
	for _, c := range converted {
		logger.Info("converted markdown credential", "slug", c.Slug, "formats", len(c.Files))
		mdSourceBySlug[c.Slug] = c.SourcePath
	}

	// Find schema-meta files (walk into subdirectories)
	var schemas []*schemameta.SchemaMeta
	lastUpdated := make(map[string]string)
	knownSlugs := make(map[string]bool)

	// Determine walk root: restrict to repo.Path if set
	schemaWalkRoot := repoDir
	if repo.Path != "" {
		schemaWalkRoot = filepath.Join(repoDir, repo.Path)
	}

	// First pass: find schema-meta files (TS11 credentials)
	if walkErr := filepath.WalkDir(schemaWalkRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			// Skip hidden dirs and common build-output dirs
			if strings.HasPrefix(name, ".") || name == "dist" || name == "build" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		var slug string
		switch {
		case strings.HasSuffix(name, ".schema-meta.yaml"):
			slug = strings.TrimSuffix(name, ".schema-meta.yaml")
		case strings.HasSuffix(name, ".schema-meta.json"):
			slug = strings.TrimSuffix(name, ".schema-meta.json")
		default:
			return nil
		}

		// Skip if we already processed this slug (e.g. found in a parent dir)
		if knownSlugs[slug] {
			return nil
		}

		credDir := filepath.Dir(path)

		src, parseErr := schemameta.ParseSource(path)
		if parseErr != nil {
			logger.Warn("skipping schema-meta", "file", path, "error", parseErr)
			return nil
		}

		formats, formatFiles, fmtErr := schemameta.DetectFormats(credDir, slug)
		if fmtErr != nil {
			logger.Warn("detecting formats", "slug", slug, "error", fmtErr)
			return nil
		}

		// Check for co-located rulebook.md
		rulebookPath := filepath.Join(credDir, "rulebook.md")
		if src.RulebookURI == "" {
			if _, statErr := os.Stat(rulebookPath); statErr == nil {
				src.RulebookURI = fmt.Sprintf("%s/%s/%s/rulebook.html", baseURL, org, slug)
			}
		}

		sm := schemameta.Infer(src, org, slug, baseURL, formats, formatFiles)
		schemas = append(schemas, sm)
		knownSlugs[slug] = true

		sourcePaths := []string{path}
		for _, p := range formatFiles {
			sourcePaths = append(sourcePaths, p)
		}
		if mdPath, ok := mdSourceBySlug[slug]; ok {
			sourcePaths = append(sourcePaths, mdPath)
		}
		if _, statErr := os.Stat(rulebookPath); statErr == nil {
			sourcePaths = append(sourcePaths, rulebookPath)
		}
		lastUpdated[sm.ID] = lastCommitTime(repoDir, relPathsUnder(repoDir, sourcePaths...))

		logger.Info("processed credential",
			"org", org, "slug", slug, "id", sm.ID,
			"formats", sm.SupportedFormats)
		return nil
	}); walkErr != nil {
		return nil, nil, fmt.Errorf("walking repo dir: %w", walkErr)
	}

	// Second pass: discover legacy credentials with no schema-meta, via any
	// output file extension in schemameta.FormatMapping (currently
	// .vctm.json, .mdoc.json, .vc.json) or the legacy bare ".vctm" extension
	// — not just VCTM. This does not cover every registered format (e.g.
	// jsonschema's ".schema.json" isn't a discovery trigger). Walk
	// subdirectories as well.
	legacyWalkRoot := repoDir
	if repo.Path != "" {
		legacyWalkRoot = filepath.Join(repoDir, repo.Path)
	}
	legacyCreds, err := schemameta.DetectLegacyCredentials(legacyWalkRoot, knownSlugs)
	if err != nil {
		logger.Warn("detecting legacy credentials", "error", err)
	}
	for _, lc := range legacyCreds {
		formats, formatFiles, err := schemameta.DetectFormats(lc.Dir, lc.Slug)
		if err != nil {
			logger.Warn("detecting formats for legacy credential", "slug", lc.Slug, "error", err)
			continue
		}
		if len(formats) == 0 {
			continue
		}

		sm := schemameta.InferLegacy(org, lc.Slug, baseURL, formats, formatFiles)
		schemas = append(schemas, sm)

		sourcePaths := make([]string, 0, len(formatFiles)+1)
		for _, p := range formatFiles {
			sourcePaths = append(sourcePaths, p)
		}
		if mdPath, ok := mdSourceBySlug[lc.Slug]; ok {
			sourcePaths = append(sourcePaths, mdPath)
		}
		if _, statErr := os.Stat(filepath.Join(lc.Dir, "rulebook.md")); statErr == nil {
			sourcePaths = append(sourcePaths, filepath.Join(lc.Dir, "rulebook.md"))
		} else if _, statErr := os.Stat(filepath.Join(repoDir, "rulebook.md")); statErr == nil {
			sourcePaths = append(sourcePaths, filepath.Join(repoDir, "rulebook.md"))
		}
		lastUpdated[sm.ID] = lastCommitTime(repoDir, relPathsUnder(repoDir, sourcePaths...))

		logger.Info("processed legacy credential",
			"org", org, "slug", lc.Slug, "id", sm.ID,
			"formats", sm.SupportedFormats)
	}

	return schemas, lastUpdated, nil
}

// processRepoWithPlugin uses a named repo plugin to discover credentials,
// then converts the plugin's DiscoveredCredential output into SchemaMeta
// objects for the existing pipeline.
func processRepoWithPlugin(layoutName string, repo discovery.ResolvedRepo, repoDir, org, baseURL string, logger *slog.Logger) ([]*schemameta.SchemaMeta, map[string]string, error) {
	plugin, ok := repoplugin.Get(layoutName)
	if !ok {
		return nil, nil, fmt.Errorf("unknown repo layout plugin: %q (available: %v)", layoutName, repoplugin.DefaultRegistry.List())
	}

	logger.Info("using repo plugin", "layout", layoutName, "plugin", plugin.Description())

	// Build options map, injecting source provenance
	options := make(map[string]string)
	for k, v := range repo.Options {
		options[k] = v
	}
	options["source_url"] = repo.URL
	options["source_repo"] = extractRepoName(repo.URL)

	baseURL = strings.TrimRight(baseURL, "/")
	ctx := repoplugin.Context{
		RepoDir:      repoDir,
		SubPath:      repo.Path,
		Organization: org,
		BaseURL:      baseURL,
		Options:      options,
		Logger:       logger,
	}

	discovered, err := plugin.Discover(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("plugin %q discover: %w", layoutName, err)
	}

	// Stage each credential's assets first. Assets that fail validation are
	// not staged and their references are dropped from the generated VCTM,
	// so every VCTM is final before a plugin links types by hash.
	staged := make([]bool, len(discovered))
	for i := range discovered {
		cred := &discovered[i]
		credDir := filepath.Join(repoDir, cred.Slug)
		if mkErr := os.MkdirAll(credDir, 0o755); mkErr != nil {
			logger.Warn("creating credential dir", "slug", cred.Slug, "error", mkErr)
			continue
		}
		staged[i] = true
		rejected := stageAssets(*cred, credDir, org, baseURL, logger)
		if len(rejected) > 0 && len(cred.GeneratedVCTM) > 0 {
			if pruned, dropErr := assets.DropURIs(cred.GeneratedVCTM, rejected); dropErr != nil {
				logger.Warn("dropping rejected asset references", "slug", cred.Slug, "error", dropErr)
			} else {
				cred.GeneratedVCTM = pruned
			}
		}
	}
	if linker, ok := plugin.(repoplugin.StagedLinker); ok {
		linker.LinkStaged(discovered, logger)
	}

	// Convert DiscoveredCredentials to SchemaMeta objects
	var schemas []*schemameta.SchemaMeta
	lastUpdated := make(map[string]string)
	for i, cred := range discovered {
		if !staged[i] {
			continue
		}
		// Capture the plugin's original (pre-staging) source paths before
		// they get copied into the slug-based credDir below — these are the
		// real, git-tracked files, unlike the staged copies.
		sourcePaths := make([]string, 0, len(cred.FormatFiles)+1)
		if cred.RulebookPath != "" {
			sourcePaths = append(sourcePaths, cred.RulebookPath)
		}
		for _, p := range cred.FormatFiles {
			sourcePaths = append(sourcePaths, p)
		}
		// Stage all credential files into a slug-based directory so the
		// enrichment pass (buildCredentialData → findCredDir → orgSlugFromID)
		// can locate them using the normalized slug.
		credDir := filepath.Join(repoDir, cred.Slug)
		vctmBytes := cred.GeneratedVCTM

		// A file:// source reuses its staging directory between builds: remove
		// format files left by an earlier build whose schema is gone.
		if len(vctmBytes) == 0 && cred.FormatFiles["dc+sd-jwt"] == "" {
			_ = os.Remove(filepath.Join(credDir, cred.Slug+".vctm.json"))
		}
		if cred.FormatFiles["mso_mdoc"] == "" {
			_ = os.Remove(filepath.Join(credDir, cred.Slug+".mdoc.json"))
		}

		// Stage generated VCTM
		if len(vctmBytes) > 0 {
			vctmPath := filepath.Join(credDir, cred.Slug+".vctm.json")
			_ = os.WriteFile(vctmPath, vctmBytes, 0o644)
		}

		// Stage rulebook
		if cred.RulebookPath != "" {
			rbDest := filepath.Join(credDir, "rulebook.md")
			if _, statErr := os.Stat(rbDest); os.IsNotExist(statErr) {
				if data, readErr := os.ReadFile(cred.RulebookPath); readErr == nil {
					_ = os.WriteFile(rbDest, data, 0o644)
				}
			}
		}

		// Stage format files with slug-based names so SchemaURIs resolve
		// correctly (e.g., "pid.vctm.json" not "ds002-pid-sd-jwt.json").
		stagedFiles := make(map[string]string)
		for format, srcPath := range cred.FormatFiles {
			ext, ok := formatIdentifierToExt(format)
			if !ok {
				continue
			}
			dstPath := filepath.Join(credDir, cred.Slug+ext)
			if _, statErr := os.Stat(dstPath); os.IsNotExist(statErr) {
				if data, readErr := os.ReadFile(srcPath); readErr == nil {
					_ = os.WriteFile(dstPath, data, 0o644)
				}
			}
			stagedFiles[format] = dstPath
		}

		// If we generated a VCTM but no dc+sd-jwt format file was staged,
		// use the generated VCTM as the dc+sd-jwt format file.
		if len(vctmBytes) > 0 {
			if _, hasFmt := stagedFiles["dc+sd-jwt"]; !hasFmt {
				stagedFiles["dc+sd-jwt"] = filepath.Join(credDir, cred.Slug+".vctm.json")
			}
		}

		// Build SchemaMeta from staged (slug-named) files
		var sm *schemameta.SchemaMeta
		formats := make([]string, 0, len(stagedFiles))
		for f := range stagedFiles {
			formats = append(formats, f)
		}

		if cred.SchemaMetaSource != nil {
			sm = schemameta.Infer(cred.SchemaMetaSource, cred.Org, cred.Slug, baseURL, formats, stagedFiles)
		} else {
			sm = schemameta.InferLegacy(cred.Org, cred.Slug, baseURL, formats, stagedFiles)
		}

		schemas = append(schemas, sm)
		lastUpdated[sm.ID] = lastCommitTime(repoDir, relPathsUnder(repoDir, sourcePaths...))
		logger.Info("plugin processed credential",
			"org", cred.Org, "slug", cred.Slug, "id", sm.ID,
			"formats", sm.SupportedFormats,
			"ts11", cred.SchemaMetaSource != nil)
	}

	return schemas, lastUpdated, nil
}

// stageAssets copies the assets discovered by a layout plugin into credDir as
// <slug>-<key><ext>, validating each file first. It returns the absolute URIs
// of assets that were rejected so that their references can be removed from
// the VCTM. Staged copies are always refreshed so that a rebuild never
// publishes stale content.
func stageAssets(cred repoplugin.DiscoveredCredential, credDir, org, baseURL string, logger *slog.Logger) map[string]bool {
	rejected := make(map[string]bool)
	for assetKey, srcPath := range cred.Assets {
		ext := filepath.Ext(srcPath)
		filename := assets.Filename(cred.Slug, assetKey, ext)
		dstPath := filepath.Join(credDir, filename)
		uri := assets.URL(baseURL, org, filename)

		data, readErr := os.ReadFile(srcPath)
		if readErr == nil {
			readErr = assets.Check(filename, data)
		}
		if readErr != nil {
			logger.Warn("rejecting asset", "org", org, "slug", cred.Slug, "asset", assetKey, "file", srcPath, "reason", readErr)
			_ = os.Remove(dstPath)
			rejected[uri] = true
			continue
		}
		if writeErr := os.WriteFile(dstPath, data, 0o644); writeErr != nil {
			logger.Warn("staging asset", "slug", cred.Slug, "asset", assetKey, "error", writeErr)
			rejected[uri] = true
		}
	}
	return rejected
}

// formatIdentifierToExt maps TS11 format identifiers back to file extensions.
func formatIdentifierToExt(format string) (string, bool) {
	for ext, fmtID := range schemameta.FormatMapping {
		if fmtID == format {
			return ext, true
		}
	}
	return "", false
}

func writeOutputs(outputDir, baseURL string, schemas []*schemameta.SchemaMeta) error {
	// Create directory structure
	apiDir := filepath.Join(outputDir, "api", "v1")
	schemasDir := filepath.Join(apiDir, "schemas")
	if err := os.MkdirAll(schemasDir, 0o755); err != nil {
		return err
	}

	// Write individual schema JSON files
	for _, sm := range schemas {
		data, err := json.MarshalIndent(sm, "", "  ")
		if err != nil {
			return fmt.Errorf("marshaling schema %s: %w", sm.ID, err)
		}
		path := filepath.Join(schemasDir, sm.ID+".json")
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return fmt.Errorf("writing %s: %w", path, err)
		}
	}

	// Write aggregate schemas list (unsigned — signing happens in `registry-cli sign`)
	listPayload := map[string]any{
		"total":  len(schemas),
		"limit":  len(schemas),
		"offset": 0,
		"data":   schemas,
	}
	data, err := json.MarshalIndent(listPayload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling schema list: %w", err)
	}
	if err := os.WriteFile(filepath.Join(apiDir, "schemas.json"), data, 0o644); err != nil {
		return err
	}

	return nil
}

// orgSummary describes one organization in the /api/v1/orgs.json index.
// This is a SIROS-specific extension: TS11 has no concept of an
// "organization" — it is registry.siros.org's own provenance grouping,
// expressed as a separate resource collection rather than a field on
// SchemaMeta (which is a closed schema — see writeOrgScopedOutputs).
type orgSummary struct {
	Name        string `json:"name"`
	SchemaCount int    `json:"schemaCount"`
	SchemasURL  string `json:"schemasURL"`
}

// writeOrgScopedOutputs writes /api/v1/orgs.json (an index of known
// organizations) and, for each organization, /api/v1/orgs/{org}/schemas.json
// — the same PaginatedSchemaList shape as the global /api/v1/schemas.json,
// filtered to that organization's TS11-compliant schemas.
//
// This is a SIROS extension to the TS11 API surface: filtering happens by
// which resource collection a client requests, not by a new field on
// SchemaMeta, so every individual schema object remains byte-for-byte
// identical to (and as TS11-conformant as) the one served from the global
// list. It works on both static hosting (files written here are served
// as-is by GitHub Pages) and `registry-cli serve` (same files, via the
// static file fallback).
func writeOrgScopedOutputs(outputDir, baseURL string, credentials []render.CredentialData) error {
	orgSchemas := make(map[string][]*schemameta.SchemaMeta)
	orgSeen := make(map[string]bool)
	var orgOrder []string
	for _, cred := range credentials {
		if !orgSeen[cred.Org] {
			orgSeen[cred.Org] = true
			orgOrder = append(orgOrder, cred.Org)
		}
		if cred.TS11Compliant && cred.Schema != nil {
			orgSchemas[cred.Org] = append(orgSchemas[cred.Org], cred.Schema)
		}
	}

	orgsDir := filepath.Join(outputDir, "api", "v1", "orgs")
	var index []orgSummary
	for _, org := range orgOrder {
		schemas := orgSchemas[org]
		schemasURL := fmt.Sprintf("%s/api/v1/orgs/%s/schemas.json", baseURL, org)
		index = append(index, orgSummary{Name: org, SchemaCount: len(schemas), SchemasURL: schemasURL})

		orgDir := filepath.Join(orgsDir, org)
		if err := os.MkdirAll(orgDir, 0o755); err != nil {
			return fmt.Errorf("creating org dir %s: %w", org, err)
		}
		listPayload := map[string]any{
			"total":  len(schemas),
			"limit":  len(schemas),
			"offset": 0,
			"data":   schemas,
		}
		data, err := json.MarshalIndent(listPayload, "", "  ")
		if err != nil {
			return fmt.Errorf("marshaling schema list for org %s: %w", org, err)
		}
		if err := os.WriteFile(filepath.Join(orgDir, "schemas.json"), data, 0o644); err != nil {
			return fmt.Errorf("writing org schemas for %s: %w", org, err)
		}
	}

	apiDir := filepath.Join(outputDir, "api", "v1")
	if err := os.MkdirAll(apiDir, 0o755); err != nil {
		return err
	}
	indexPayload := map[string]any{
		"total": len(index),
		"data":  index,
	}
	indexData, err := json.MarshalIndent(indexPayload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling orgs index: %w", err)
	}
	return os.WriteFile(filepath.Join(apiDir, "orgs.json"), indexData, 0o644)
}

// writeLegacyOutput writes a legacy vctm-registry.json that includes ALL credentials
// (both TS11-compliant and non-TS11), preserving backward compatibility.
func writeLegacyOutput(outputDir string, schemas []*schemameta.SchemaMeta) error {
	type legacyCredential struct {
		ID               string   `json:"id"`
		Version          string   `json:"version"`
		SupportedFormats []string `json:"supportedFormats"`
		AttestationLoS   string   `json:"attestationLoS,omitempty"`
		BindingType      string   `json:"bindingType,omitempty"`
	}

	var creds []legacyCredential
	for _, sm := range schemas {
		creds = append(creds, legacyCredential{
			ID:               sm.ID,
			Version:          sm.Version,
			SupportedFormats: sm.SupportedFormats,
			AttestationLoS:   sm.AttestationLoS,
			BindingType:      sm.BindingType,
		})
	}

	payload := map[string]any{
		"total":       len(creds),
		"credentials": creds,
	}

	apiDir := filepath.Join(outputDir, "api", "v1")
	if err := os.MkdirAll(apiDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling legacy registry: %w", err)
	}
	return os.WriteFile(filepath.Join(apiDir, "registry.json"), data, 0o644)
}

// writeVCTMRegistryJSON writes .well-known/vctm-registry.json in the exact format
// expected by go-wallet-backend's registry fetcher. This includes ALL credentials
// (both TS11 and non-TS11) for backward compatibility.
func writeVCTMRegistryJSON(outputDir, baseURL string, credentials []render.CredentialData) error {
	type credFormat struct {
		URL  string `json:"url"`
		Type string `json:"type"`
	}
	type credMetadata struct {
		HTML string `json:"html,omitempty"`
		JSON string `json:"json,omitempty"`
	}
	type credSource struct {
		Repository string `json:"repository,omitempty"`
		Branch     string `json:"branch,omitempty"`
	}
	type registryCredential struct {
		VCT          string                `json:"vct"`
		Name         string                `json:"name"`
		Description  string                `json:"description,omitempty"`
		Organization string                `json:"organization,omitempty"`
		Formats      map[string]credFormat `json:"formats"`
		Metadata     credMetadata          `json:"metadata,omitempty"`
		Source       *credSource           `json:"source,omitempty"`
	}
	type registryIndex struct {
		Schema      string               `json:"$schema"`
		Name        string               `json:"name"`
		Description string               `json:"description"`
		URL         string               `json:"url"`
		Version     string               `json:"version"`
		Credentials []registryCredential `json:"credentials"`
		BuildTime   string               `json:"buildTime"`
	}

	var creds []registryCredential
	for _, c := range credentials {
		// Derive VCT: prefer VCTM.VCT field, fall back to schema ID
		vct := ""
		if c.VCTM != nil && c.VCTM.VCT != "" {
			vct = c.VCTM.VCT
		} else if c.Schema != nil {
			vct = c.Schema.ID
		}
		if vct == "" {
			continue
		}

		// Derive name: prefer VCTM name, then slug
		name := c.DisplayName()

		// Derive description from VCTM (or the mdoc schema without a VCTM)
		description := c.DisplayDescription()

		// Build formats map from available format files
		formats := make(map[string]credFormat)
		for _, f := range c.AvailableFormats {
			var key string
			switch f.Name {
			case "SD-JWT":
				key = "vctm"
			case "mDOC":
				key = "mdoc"
			case "W3C VC":
				key = "vc"
			default:
				continue
			}
			formats[key] = credFormat{
				URL:  baseURL + f.File,
				Type: "application/json",
			}
		}

		// If no formats found but we have schema URIs, build from those
		if len(formats) == 0 && c.Schema != nil {
			for _, su := range c.Schema.SchemaURIs {
				var key string
				switch su.FormatIdentifier {
				case "dc+sd-jwt":
					key = "vctm"
				case "mso_mdoc":
					key = "mdoc"
				case "jwt_vc_json":
					key = "vc"
				default:
					continue
				}
				formats[key] = credFormat{
					URL:  su.URI,
					Type: "application/json",
				}
			}
		}

		basePath := "/" + c.Org + "/" + c.Slug
		metadataJSON := baseURL + basePath + ".vctm.json"
		if c.VCTM == nil && c.HasMdoc {
			metadataJSON = baseURL + basePath + ".mdoc.json"
		}

		cred := registryCredential{
			VCT:          vct,
			Name:         name,
			Description:  description,
			Organization: c.Org,
			Formats:      formats,
			Metadata: credMetadata{
				HTML: baseURL + basePath + ".html",
				JSON: metadataJSON,
			},
		}

		if c.SourceURL != "" {
			cred.Source = &credSource{
				Repository: c.SourceURL,
				Branch:     "main",
			}
		}

		creds = append(creds, cred)
	}

	index := registryIndex{
		Schema:      "https://registry.siros.org/schemas/vctm-registry.json",
		Name:        "SIROS Credential Registry",
		Description: "A public registry of credential metadata for SD-JWT VC, mDOC, and W3C VC ecosystems",
		URL:         baseURL,
		Version:     "2.0",
		Credentials: creds,
		BuildTime:   time.Now().UTC().Format(time.RFC3339),
	}

	wellKnownDir := filepath.Join(outputDir, ".well-known")
	if err := os.MkdirAll(wellKnownDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(index, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling vctm-registry.json: %w", err)
	}
	return os.WriteFile(filepath.Join(wellKnownDir, "vctm-registry.json"), data, 0o644)
}

func extractOrg(cloneURL string) string {
	// Strip URL schemes: file:///path → /path, https://... → ...
	cloneURL = strings.TrimPrefix(cloneURL, "file://")
	cloneURL = strings.TrimSuffix(cloneURL, ".git")
	cloneURL = strings.TrimRight(cloneURL, "/")
	parts := strings.Split(cloneURL, "/")
	if len(parts) >= 2 {
		return parts[len(parts)-2]
	}
	return ""
}

func extractRepoName(cloneURL string) string {
	cloneURL = strings.TrimPrefix(cloneURL, "file://")
	cloneURL = strings.TrimSuffix(cloneURL, ".git")
	cloneURL = strings.TrimRight(cloneURL, "/")
	parts := strings.Split(cloneURL, "/")
	if len(parts) >= 1 {
		return parts[len(parts)-1]
	}
	return ""
}

// cloneRepo clones the full history of the repo (no --depth) so that
// per-credential "last updated" timestamps can be derived from `git log`
// on the individual credential files.
func cloneRepo(repoURL, branch, dest, token string) error {
	authURL := injectToken(repoURL, token)
	if branch != "" {
		return execGit("clone", "--branch", branch, "--", authURL, dest)
	}
	return execGit("clone", "--", authURL, dest)
}

// buildCredentialData constructs render.CredentialData for each schema,
// including VCTM content, format files, and rulebook rendering.
func buildCredentialData(repos []discovery.ResolvedRepo, workDir, outputDir string, schemas []*schemameta.SchemaMeta, baseURL string, ts11Compliant map[string]bool, lastUpdated map[string]string) ([]render.CredentialData, error) {
	var credentials []render.CredentialData
	seenSlugs := make(map[string]bool)

	for _, sm := range schemas {
		org, slug := orgSlugFromID(sm, baseURL)

		key := org + "/" + slug
		if seenSlugs[key] {
			slog.Default().Warn("duplicate credential slug, later entry wins", "org", org, "slug", slug, "id", sm.ID)
		}
		seenSlugs[key] = true

		cred := render.CredentialData{
			Org:           org,
			Slug:          slug,
			Schema:        sm,
			TS11Compliant: ts11Compliant[sm.ID],
			LastUpdated:   lastUpdated[sm.ID],
		}

		// Find the repo containing this credential
		for _, repo := range repos {
			repoOrg := repo.Organization
			if repoOrg == "" {
				repoOrg = extractOrg(repo.URL)
			}
			if repoOrg != org {
				continue
			}
			var repoDir string
			if repo.Origin == "local" {
				localPath := strings.TrimPrefix(repo.URL, "file://")
				absPath, _ := filepath.Abs(localPath)
				repoDir = absPath
			} else {
				repoDir = filepath.Join(workDir, repoOrg, extractRepoName(repo.URL))
			}

			// Find the directory containing this credential's files (may be a subdirectory)
			credDir := findCredDir(repoDir, slug)
			if credDir == "" {
				continue
			}

			// Source info
			cred.SourceURL = repo.URL
			cred.SourceOrg = repoOrg
			cred.SourceRepo = extractRepoName(repo.URL)

			// Read rulebook (check credential dir, then repo root)
			rulebookPath := filepath.Join(credDir, "rulebook.md")
			if _, statErr := os.Stat(rulebookPath); statErr != nil {
				rulebookPath = filepath.Join(repoDir, "rulebook.md")
			}
			if data, err := os.ReadFile(rulebookPath); err == nil {
				html, renderErr := render.RenderMarkdown(data)
				if renderErr == nil {
					cred.HasRulebook = true
					cred.RulebookHTML = html
				}
			}

			// Read and parse VCTM JSON (try .vctm.json first, then bare .vctm, then bare .json)
			logger := slog.Default()
			vctmPath := filepath.Join(credDir, slug+".vctm.json")
			if data, err := os.ReadFile(vctmPath); err == nil {
				cred.RawVCTMJSON = prettyFormatJSON(data)
				var vctm render.VCTMData
				if jsonErr := json.Unmarshal(data, &vctm); jsonErr != nil {
					logger.Warn("invalid VCTM JSON", "file", vctmPath, "error", jsonErr)
				} else {
					render.SanitizeVCTM(&vctm)
					cred.VCTM = &vctm
				}
			} else {
				// Try bare .vctm extension (legacy repos like SUNET/vc)
				bareVCTMPath := filepath.Join(credDir, slug+".vctm")
				if data, err := os.ReadFile(bareVCTMPath); err == nil {
					cred.RawVCTMJSON = prettyFormatJSON(data)
					var vctm render.VCTMData
					if jsonErr := json.Unmarshal(data, &vctm); jsonErr != nil {
						logger.Warn("invalid VCTM JSON", "file", bareVCTMPath, "error", jsonErr)
					} else {
						render.SanitizeVCTM(&vctm)
						cred.VCTM = &vctm
					}
				} else {
					// Try bare .json (repos like demo-credentials)
					bareJSONPath := filepath.Join(credDir, slug+".json")
					if data, err := os.ReadFile(bareJSONPath); err == nil {
						cred.RawVCTMJSON = prettyFormatJSON(data)
						var vctm render.VCTMData
						if jsonErr := json.Unmarshal(data, &vctm); jsonErr != nil {
							logger.Warn("invalid VCTM JSON", "file", bareJSONPath, "error", jsonErr)
						} else {
							render.SanitizeVCTM(&vctm)
							cred.VCTM = &vctm
						}
					}
				}
			}

			// Read mDOC JSON
			mdocPath := filepath.Join(credDir, slug+".mdoc.json")
			if data, err := os.ReadFile(mdocPath); err == nil {
				cred.RawMdocJSON = prettyFormatJSON(data)
				cred.HasMdoc = true
				if cred.VCTM == nil {
					if info, infoErr := mdocinfo.Parse(data); infoErr == nil {
						cred.MdocTitle = info.Title
						cred.MdocDescription = info.Description
						cred.MdocDocType = info.DocType
					} else {
						logger.Warn("invalid mdoc JSON", "file", mdocPath, "error", infoErr)
					}
				}
			}

			// Read W3C VC JSON
			vcPath := filepath.Join(credDir, slug+".vc.json")
			if data, err := os.ReadFile(vcPath); err == nil {
				cred.RawVCJSON = prettyFormatJSON(data)
				cred.HasVC = true
			}

			// Build available formats and copy format files to output
			cred.AvailableFormats = buildFormatInfo(org, slug, credDir)
			copyFormatFiles(credDir, outputDir, org, slug)
			assets.Publish(credDir, outputDir, org, slug, logger)

			break
		}

		if cred.SourceURL == "" {
			slog.Default().Warn("credential not matched to any repo", "org", org, "slug", slug, "id", sm.ID)
		}
		credentials = append(credentials, cred)
	}

	return credentials, nil
}

// findCredDir searches repoDir (and subdirectories) for credential files
// matching slug. Returns the directory containing the files, or "" if not found.
// Prefers directories with schema-meta files over bare format files.
func findCredDir(repoDir, slug string) string {
	// Priority order: prefer schema-meta, then specific format files, then bare .json
	metaExts := []string{".schema-meta.yaml", ".schema-meta.json"}
	formatExts := []string{".vctm.json", ".mdoc.json", ".vc.json", ".vctm"}

	// Check root first (all extensions)
	for _, ext := range append(metaExts, formatExts...) {
		if _, err := os.Stat(filepath.Join(repoDir, slug+ext)); err == nil {
			return repoDir
		}
	}

	// Walk subdirectories: first pass for schema-meta + format files
	var found string
	_ = filepath.WalkDir(repoDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || found != "" {
			return filepath.SkipAll
		}
		if d.IsDir() {
			name := d.Name()
			if strings.HasPrefix(name, ".") || name == "dist" || name == "build" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		for _, ext := range append(metaExts, formatExts...) {
			if d.Name() == slug+ext {
				found = filepath.Dir(path)
				return filepath.SkipAll
			}
		}
		return nil
	})
	return found
}

// orgSlugFromID extracts org and slug by reversing the UUID generation.
// Since we can't reverse a hash, we look at the schemaURIs for the org path.
func orgSlugFromID(sm *schemameta.SchemaMeta, baseURL string) (org, slug string) {
	if len(sm.SchemaURIs) > 0 {
		uri := sm.SchemaURIs[0].URI
		rest := strings.TrimPrefix(uri, baseURL+"/")
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) >= 1 {
			org = parts[0]
		}
		if len(parts) >= 2 {
			// filename like test_cred.vctm.json → extract slug
			filename := parts[1]
			for ext := range schemameta.FormatMapping {
				if strings.HasSuffix(filename, ext) {
					slug = strings.TrimSuffix(filename, ext)
					return
				}
			}
			// Also handle bare .vctm extension
			if strings.HasSuffix(filename, ".vctm") {
				slug = strings.TrimSuffix(filename, ".vctm")
				return
			}
			// Also handle bare .json extension (repos like demo-credentials)
			if strings.HasSuffix(filename, ".json") {
				slug = strings.TrimSuffix(filename, ".json")
				return
			}
		}
	}
	return
}

func writeOpenAPISpec(outputDir string) error {
	apiDir := filepath.Join(outputDir, "api", "v1")
	if err := os.MkdirAll(apiDir, 0o755); err != nil {
		return err
	}
	return render.WriteOpenAPISpec(filepath.Join(apiDir, "openapi.yaml"))
}

func writeDCATCatalog(outputDir, baseURL string, schemas []*schemameta.SchemaMeta, buildTime string) error {
	type distribution struct {
		Type      string `json:"@type"`
		AccessURL string `json:"dcat:accessURL"`
		MediaType string `json:"dcat:mediaType"`
		Title     string `json:"dcterms:title"`
	}
	type dataset struct {
		Type         string         `json:"@type"`
		Identifier   string         `json:"dcterms:identifier"`
		Title        string         `json:"dcterms:title"`
		Description  string         `json:"dcterms:description,omitempty"`
		Distribution []distribution `json:"dcat:distribution,omitempty"`
	}
	type catalog struct {
		Context     any       `json:"@context"`
		Type        string    `json:"@type"`
		Title       string    `json:"dcterms:title"`
		Description string    `json:"dcterms:description"`
		Publisher   any       `json:"dcterms:publisher"`
		Modified    string    `json:"dcterms:modified"`
		Homepage    string    `json:"foaf:homepage"`
		Datasets    []dataset `json:"dcat:dataset"`
	}

	var datasets []dataset
	for _, sm := range schemas {
		ds := dataset{
			Type:        "dcat:Dataset",
			Identifier:  sm.ID,
			Title:       sm.ID,
			Description: "Attestation schema (formats: " + strings.Join(sm.SupportedFormats, ", ") + ")",
			Distribution: []distribution{
				{
					Type:      "dcat:Distribution",
					AccessURL: baseURL + "/api/v1/schemas/" + sm.ID + ".json",
					MediaType: "application/json",
					Title:     "Schema metadata (JSON)",
				},
			},
		}
		datasets = append(datasets, ds)
	}

	cat := catalog{
		Context: []any{
			"https://www.w3.org/ns/dcat",
			map[string]string{
				"dcterms": "http://purl.org/dc/terms/",
				"dcat":    "http://www.w3.org/ns/dcat#",
				"foaf":    "http://xmlns.com/foaf/0.1/",
			},
		},
		Type:        "dcat:Catalog",
		Title:       "SIROS Credential Type Registry",
		Description: "Catalogue of Attestations implementing ETSI TS11",
		Publisher: map[string]string{
			"@type":     "foaf:Organization",
			"foaf:name": "SIROS Foundation",
		},
		Modified: buildTime,
		Homepage: baseURL,
		Datasets: datasets,
	}

	data, err := json.MarshalIndent(cat, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling DCAT catalog: %w", err)
	}

	return os.WriteFile(filepath.Join(outputDir, "catalog.jsonld"), data, 0o644)
}

func prettyFormatJSON(data []byte) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, data, "", "  "); err != nil {
		return string(data)
	}
	return buf.String()
}

func buildFormatInfo(org, slug, repoDir string) []render.FormatInfo {
	type fmtDef struct {
		ext, name, label string
	}
	defs := []fmtDef{
		{".vctm.json", "SD-JWT", "SD-JWT VC Type Metadata"},
		{".mdoc.json", "mDOC", "mso_mdoc Credential Configuration"},
		{".vc.json", "W3C VC", "W3C VCDM 2.0 JSON Schema"},
	}
	var formats []render.FormatInfo
	for _, d := range defs {
		if _, err := os.Stat(filepath.Join(repoDir, slug+d.ext)); err == nil {
			formats = append(formats, render.FormatInfo{
				Name:  d.name,
				Label: d.label,
				File:  "/" + org + "/" + slug + d.ext,
			})
		}
	}
	// Also check for bare .vctm (legacy) if no .vctm.json was found
	hasSDJWT := false
	for _, f := range formats {
		if f.Name == "SD-JWT" {
			hasSDJWT = true
			break
		}
	}
	if !hasSDJWT {
		if _, err := os.Stat(filepath.Join(repoDir, slug+".vctm")); err == nil {
			formats = append([]render.FormatInfo{{
				Name:  "SD-JWT",
				Label: "SD-JWT VC Type Metadata",
				File:  "/" + org + "/" + slug + ".vctm",
			}}, formats...)
		} else if _, err := os.Stat(filepath.Join(repoDir, slug+".json")); err == nil {
			// Bare .json file (repos like demo-credentials)
			formats = append([]render.FormatInfo{{
				Name:  "SD-JWT",
				Label: "SD-JWT VC Type Metadata",
				File:  "/" + org + "/" + slug + ".json",
			}}, formats...)
		}
	}
	return formats
}

func copyFormatFiles(repoDir, outputDir, org, slug string) {
	logger := slog.Default()
	// Copy files from FormatMapping
	for ext := range schemameta.FormatMapping {
		srcPath := filepath.Join(repoDir, slug+ext)
		data, err := os.ReadFile(srcPath)
		if err != nil {
			continue
		}
		dstDir := filepath.Join(outputDir, org)
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			logger.Warn("creating format dir", "dir", dstDir, "error", err)
			continue
		}
		if err := os.WriteFile(filepath.Join(dstDir, slug+ext), data, 0o644); err != nil {
			logger.Warn("writing format file", "file", slug+ext, "error", err)
		}
	}
	// Also copy bare .vctm files
	bareVCTM := filepath.Join(repoDir, slug+".vctm")
	if data, err := os.ReadFile(bareVCTM); err == nil {
		dstDir := filepath.Join(outputDir, org)
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			logger.Warn("creating format dir", "dir", dstDir, "error", err)
		} else if err := os.WriteFile(filepath.Join(dstDir, slug+".vctm"), data, 0o644); err != nil {
			logger.Warn("writing format file", "file", slug+".vctm", "error", err)
		}
	}
	// Also copy bare .json files (repos like demo-credentials)
	bareJSON := filepath.Join(repoDir, slug+".json")
	if data, err := os.ReadFile(bareJSON); err == nil {
		dstDir := filepath.Join(outputDir, org)
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			logger.Warn("creating format dir", "dir", dstDir, "error", err)
		} else if err := os.WriteFile(filepath.Join(dstDir, slug+".json"), data, 0o644); err != nil {
			logger.Warn("writing format file", "file", slug+".json", "error", err)
		}
	}
}

// credentialInputsFromData converts render.CredentialData to attributes.CredentialInput
// for the TS11 §2 Catalogue of Attributes inference.
func credentialInputsFromData(credentials []render.CredentialData) []attributes.CredentialInput {
	var inputs []attributes.CredentialInput
	for _, cred := range credentials {
		if cred.VCTM == nil || len(cred.VCTM.Claims) == 0 {
			continue
		}
		ci := attributes.CredentialInput{
			SchemaID: "",
			Org:      cred.Org,
			Slug:     cred.Slug,
			Name:     cred.Slug,
			VCT:      cred.VCTM.VCT,
		}
		if cred.Schema != nil {
			ci.SchemaID = cred.Schema.ID
		}
		if cred.VCTM.Name != "" {
			ci.Name = cred.VCTM.Name
		}
		for _, claim := range cred.VCTM.Claims {
			input := attributes.ClaimInput{
				Path: claim.Path,
			}
			if len(claim.Display) > 0 {
				input.DisplayName = claim.Display[0].Name
				input.DisplayLang = claim.Display[0].Locale
			}
			ci.Claims = append(ci.Claims, input)
		}
		inputs = append(inputs, ci)
	}
	return inputs
}

// writeAttributeOutputs writes the TS11 §2 attribute catalogue API files.
func writeAttributeOutputs(outputDir string, catalogue []attributes.Attribute) error {
	attrDir := filepath.Join(outputDir, "api", "v1", "attributes")
	attrSchemaDir := filepath.Join(attrDir, "schemas")
	if err := os.MkdirAll(attrSchemaDir, 0o755); err != nil {
		return err
	}

	// Write individual attribute JSON files
	for _, attr := range catalogue {
		data, err := json.MarshalIndent(attr, "", "  ")
		if err != nil {
			return fmt.Errorf("marshaling attribute %s: %w", attr.Identifier, err)
		}
		// Use a filename-safe version of the identifier
		filename := attrFilename(attr.Identifier) + ".json"
		if err := os.WriteFile(filepath.Join(attrDir, filename), data, 0o644); err != nil {
			return fmt.Errorf("writing attribute %s: %w", filename, err)
		}
	}

	// Write aggregate attributes list
	listPayload := map[string]any{
		"total":  len(catalogue),
		"limit":  len(catalogue),
		"offset": 0,
		"data":   catalogue,
	}
	data, err := json.MarshalIndent(listPayload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling attributes list: %w", err)
	}
	apiDir := filepath.Join(outputDir, "api", "v1")
	if err := os.WriteFile(filepath.Join(apiDir, "attributes.json"), data, 0o644); err != nil {
		return err
	}

	// Write JSON Schemas for each attribute
	schemas := attributes.GenerateSchemas(catalogue)
	for filename, schemaJSON := range schemas {
		if err := os.WriteFile(filepath.Join(attrSchemaDir, filename), schemaJSON, 0o644); err != nil {
			return fmt.Errorf("writing attribute schema %s: %w", filename, err)
		}
	}

	return nil
}

// attrFilename converts an attribute identifier like "urn:siros:attr:given-name:abc123"
// into a safe filename. Uses the full suffix after "urn:siros:attr:" with colons
// replaced by dashes, preserving the hash component to avoid collisions.
func attrFilename(id string) string {
	s := strings.TrimPrefix(id, "urn:siros:attr:")
	// Replace colons with underscores (not dashes) to avoid collision between
	// "a:b-c" and "a-b:c" which would both become "a-b-c" with dash replacement.
	return strings.ReplaceAll(s, ":", "_")
}

// containsDotDot reports whether the cleaned path contains ".." as a segment.
func containsDotDot(p string) bool {
	for _, seg := range strings.Split(p, string(filepath.Separator)) {
		if seg == ".." {
			return true
		}
	}
	return false
}
