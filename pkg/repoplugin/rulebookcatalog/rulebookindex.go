package rulebookcatalog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// rulebookIndex knows every rulebooks/rb-<slug>/ directory of a catalogue,
// the data schemas each rulebook links and the VCT each one names, so a data
// schema finds its rulebook when their names differ.
type rulebookIndex struct {
	dirs    []string            // rb-<slug> directory names, sorted
	readme  map[string]string   // rb-<slug> → path of its readme
	byLink  map[string][]string // sd-jwt schema file name → readmes linking it
	byVCT   map[string][]string // VCT → readmes naming it
	slugOf  map[string]string   // readme → normalized slug of its directory
	baseVCT map[string]string   // readme → the VCT it names, or ""
}

// rbSchemaLink matches a link from a rulebook to an SD-JWT VC data schema.
var rbSchemaLink = regexp.MustCompile(`data-schemas/sd-jwt/([A-Za-z0-9._-]+\.json)`)

// indexRulebooks reads rulebooksDir. A missing directory gives an empty index.
func indexRulebooks(rulebooksDir string) *rulebookIndex {
	ix := &rulebookIndex{
		readme:  make(map[string]string),
		byLink:  make(map[string][]string),
		byVCT:   make(map[string][]string),
		slugOf:  make(map[string]string),
		baseVCT: make(map[string]string),
	}
	entries, err := os.ReadDir(rulebooksDir)
	if err != nil {
		return ix
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "rb-") {
			continue
		}
		path := findReadme(filepath.Join(rulebooksDir, e.Name()))
		if path == "" {
			continue
		}
		ix.dirs = append(ix.dirs, e.Name())
		ix.readme[e.Name()] = path
		ix.slugOf[path] = normalizeSlug(strings.TrimPrefix(e.Name(), "rb-"))

		data, readErr := os.ReadFile(path)
		if readErr != nil {
			continue
		}
		seen := make(map[string]bool)
		for _, m := range rbSchemaLink.FindAllSubmatch(data, -1) {
			name := string(m[1])
			if !seen[name] {
				seen[name] = true
				ix.byLink[name] = append(ix.byLink[name], path)
			}
		}
		if vct := rulebookBaseVCT(path); vct != "" {
			ix.baseVCT[path] = vct
			ix.byVCT[vct] = append(ix.byVCT[vct], path)
		}
	}
	sort.Strings(ix.dirs)
	return ix
}

// findReadme returns dir/README.md, or the one file in dir whose name is
// readme.md in another letter case, or "".
func findReadme(dir string) string {
	exact := filepath.Join(dir, "README.md")
	if _, err := os.Stat(exact); err == nil {
		return exact
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var found string
	for _, e := range entries {
		if !e.IsDir() && strings.EqualFold(e.Name(), "README.md") {
			if found != "" {
				return ""
			}
			found = filepath.Join(dir, e.Name())
		}
	}
	return found
}

// byName returns the readme of rb-<slug> or rb-<rawSlug>, or "".
func (ix *rulebookIndex) byName(slug, rawSlug string) string {
	if p := ix.readme["rb-"+slug]; p != "" {
		return p
	}
	return ix.readme["rb-"+rawSlug]
}

// find returns the rulebook of a data schema: the one named after it; else
// the only rulebook that links schemaFile; else the only rulebook naming vct.
// A rulebook named after another data schema (taken) is never chosen by link
// or VCT, and when several rulebooks link the schema none is chosen.
func (ix *rulebookIndex) find(slug, rawSlug, schemaFile, vct string, taken map[string]bool) string {
	if p := ix.byName(slug, rawSlug); p != "" {
		return p
	}
	// free returns the one candidate not named after another schema; ok is
	// false when there are several.
	free := func(paths []string) (path string, ok bool) {
		for _, p := range paths {
			if s := ix.slugOf[p]; s != slug && taken[s] {
				continue
			}
			if path != "" {
				return "", false
			}
			path = p
		}
		return path, true
	}
	if schemaFile != "" {
		p, ok := free(ix.byLink[schemaFile])
		if !ok || p != "" {
			return p
		}
	}
	if vct != "" {
		p, _ := free(ix.byVCT[vct])
		return p
	}
	return ""
}

// typeMetadataVCT returns the vct of data-schemas/sd-jwt/<rawSlug>-sd-jwt-type-metadata.json,
// a type metadata document some catalogue entries keep next to their schema,
// or "" when there is none.
func typeMetadataVCT(sdJWTDir, rawSlug string) string {
	data, err := os.ReadFile(filepath.Join(sdJWTDir, rawSlug+"-sd-jwt-type-metadata.json"))
	if err != nil {
		return ""
	}
	var doc struct {
		VCT string `json:"vct"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return ""
	}
	return strings.TrimSpace(doc.VCT)
}

// schemaFileVCT returns the vct a data schema fixes, or "".
func schemaFileVCT(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var schema jsonSchema
	if json.Unmarshal(data, &schema) != nil {
		return ""
	}
	resolved, err := resolveRootObject(&schema)
	if err != nil {
		return ""
	}
	return extractVCT(resolved)
}
