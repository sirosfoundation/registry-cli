package rulebookcatalog

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Rulebook-only types: a rulebooks/rb-<slug>/README.md with no data schema.
// When the rulebook names a base VCT, a VCTM is synthesised from the
// rulebook's own text, following the WE BUILD attestation rulebook template:
//
//	# Attestation Rulebook for attestations of type <Name>   (title → name)
//	## 3 ...                                                  (attribute tables)
//	### 3.2 Mandatory / 3.3 Optional / 3.4 Conditional        (mandatory flag)
//	| Data Identifier | ... | Definition | ... |               (claim, description)
//	### 5.1 SD-JWT VC-based encoding                          (Disclosable column → sd)

var (
	rbTitlePrefix  = regexp.MustCompile(`(?i)^attestation\s+rulebook\s+for\s+attestations?\s+of\s+type\s+`)
	rbChapter      = regexp.MustCompile(`^##\s+(\d+)\b`)
	rbSection      = regexp.MustCompile(`^###\s+(\d+(?:\.\d+)*)\s*(.*)$`)
	rbMarkdownMark = strings.NewReplacer("**", "", "`", "", "\\_", "_")
)

// rulebookVCTMInput is what a rulebook yields for a VCTM.
type rulebookVCTMInput struct {
	name        string
	description string
	claims      []vctmClaim
}

// convertRulebookToVCTM synthesises VCTM JSON for a rulebook-only type. vct is
// the base VCT the rulebook names. It fails when the rulebook lists no
// attributes, so that an empty type is never published.
func convertRulebookToVCTM(rulebookPath, slug, vct string, assets map[string]string) ([]byte, error) {
	data, err := os.ReadFile(rulebookPath)
	if err != nil {
		return nil, fmt.Errorf("reading rulebook: %w", err)
	}
	in := parseRulebook(string(data))
	if len(in.claims) == 0 {
		return nil, fmt.Errorf("no attributes found in chapter 3 of rulebook %s", rulebookPath)
	}
	name := in.name
	if name == "" {
		name = slugToLabel(slug)
	}
	out := vctmOutput{
		VCT:         vct,
		Name:        name,
		Description: in.description,
		Display: []vctmDisplay{{
			Locale:      "en-US",
			Name:        name,
			Description: in.description,
			Rendering:   buildRendering(assets),
		}},
		Claims: in.claims,
	}
	result, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling VCTM: %w", err)
	}
	return result, nil
}

// parseRulebook extracts the type name, a description and the claims.
func parseRulebook(doc string) rulebookVCTMInput {
	var in rulebookVCTMInput
	lines := strings.Split(strings.ReplaceAll(doc, "\r\n", "\n"), "\n")

	disclosure := map[string]string{}
	seen := map[string]int{}
	chapter, section := "", ""
	var header []string
	var introLines []string
	introDone := false

	for _, raw := range lines {
		line := strings.TrimSpace(raw)

		if in.name == "" && strings.HasPrefix(line, "# ") {
			in.name = strings.TrimSpace(rbTitlePrefix.ReplaceAllString(strings.TrimSpace(line[2:]), ""))
			continue
		}
		if m := rbChapter.FindStringSubmatch(line); m != nil && !strings.HasPrefix(line, "###") {
			chapter, section, header = m[1], "", nil
			continue
		}
		if m := rbSection.FindStringSubmatch(line); m != nil {
			section, header = m[1], nil
			if len(introLines) > 0 {
				introDone = true
			}
			continue
		}
		if strings.HasPrefix(line, "#") {
			header = nil
			continue
		}

		// First paragraph of 3.1 is the description.
		if chapter == "3" && section == "3.1" && !introDone {
			if line == "" {
				if len(introLines) > 0 {
					introDone = true
				}
			} else if !strings.HasPrefix(line, "|") && !strings.HasPrefix(line, "*[") {
				introLines = append(introLines, line)
			}
		}

		if !strings.HasPrefix(line, "|") {
			header = nil
			continue
		}
		cells := splitRow(line)
		if header == nil {
			header = cells
			continue
		}
		if isSeparatorRow(cells) {
			continue
		}

		idCol := column(header, "data identifier")
		if idCol < 0 || idCol >= len(cells) {
			continue
		}
		id := cleanCell(cells[idCol])
		if id == "" || strings.ContainsAny(id, " ") {
			continue
		}

		switch {
		case chapter == "3" && strings.HasPrefix(section, "3.") && section != "3.1":
			if infrastructureClaims[id] {
				continue
			}
			mandatory := strings.HasPrefix(section, "3.2")
			if c := column(header, "optionality"); c >= 0 && c < len(cells) {
				opt := strings.ToLower(cleanCell(cells[c]))
				switch {
				case strings.HasPrefix(opt, "m"):
					mandatory = true
				case strings.HasPrefix(opt, "o"), strings.HasPrefix(opt, "c"):
					mandatory = false
				}
			}
			desc := ""
			if c := column(header, "definition"); c >= 0 && c < len(cells) {
				desc = cleanCell(cells[c])
			}
			if i, dup := seen[id]; dup {
				in.claims[i].Mandatory = in.claims[i].Mandatory || mandatory
				continue
			}
			path := make([]interface{}, 0, 2)
			for _, p := range strings.Split(id, ".") {
				path = append(path, p)
			}
			seen[id] = len(in.claims)
			in.claims = append(in.claims, vctmClaim{
				Path:        path,
				Display:     []claimDisplay{{Locale: "en-US", Label: slugToLabel(id[strings.LastIndex(id, ".")+1:])}},
				Description: desc,
				Mandatory:   mandatory,
			})
		case chapter == "5" && section == "5.1":
			if c := column(header, "disclosable"); c >= 0 && c < len(cells) {
				if sd := disclosureSD(cleanCell(cells[c])); sd != "" {
					disclosure[id] = sd
				}
			}
		}
	}

	for i := range in.claims {
		id := ""
		for j, p := range in.claims[i].Path {
			if j > 0 {
				id += "."
			}
			id += fmt.Sprint(p)
		}
		in.claims[i].SD = disclosure[id]
	}
	in.description = strings.Join(introLines, " ")
	return in
}

// disclosureSD maps a rulebook "Disclosable" value to a VCTM sd value.
func disclosureSD(v string) string {
	switch strings.ToUpper(strings.Join(strings.Fields(v), " ")) {
	case "MUST":
		return "always"
	case "MUST NOT", "NEVER":
		return "never"
	case "MAY", "SHOULD", "SHOULD NOT":
		return "allowed"
	}
	return ""
}

func splitRow(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "|")
	line = strings.TrimSuffix(line, "|")
	parts := strings.Split(line, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func isSeparatorRow(cells []string) bool {
	for _, c := range cells {
		if strings.Trim(c, "-: ") != "" {
			return false
		}
	}
	return true
}

func cleanCell(s string) string {
	return strings.TrimSpace(rbMarkdownMark.Replace(s))
}

// column returns the index of the header cell equal to name (case and
// markdown emphasis ignored), or -1.
func column(header []string, name string) int {
	for i, h := range header {
		if strings.EqualFold(cleanCell(h), name) {
			return i
		}
	}
	return -1
}
