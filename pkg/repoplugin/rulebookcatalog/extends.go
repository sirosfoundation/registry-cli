package rulebookcatalog

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"os"
	"regexp"

	"github.com/sirosfoundation/registry-cli/pkg/repoplugin"
)

// rulebookParentPatterns find the type a rulebook's base type extends, in
// order of preference:
//
//   - "This base type has claims `"extends"` and `"extends#integrity"` that
//     point to the base SCA VCT type `<uri>`" (rb-sca-card-dpc, rb-sca-iban);
//   - the "**Layer 1, ...**" code block of a VCT type hierarchy, whose base
//     type is the Layer 2 type (rb-sca-user).
//
// The first pattern stops at a full stop, so "pointing to the base SCA VCT
// above." does not pick up a URI further down the text.
var rulebookParentPatterns = []*regexp.Regexp{
	regexp.MustCompile("(?is)this\\s+(?:base\\s+)?type\\s+has\\s+claims\\s+`?\"extends\"`?[^.]{0,120}?\\bpoint(?:s|ing)?\\s+to\\s+[^`.]{0,80}`([^`\\s]+)`"),
	regexp.MustCompile("(?s)\\*\\*Layer 1\\b[^*\\n]*\\*\\*\\s*```[a-z]*\\s*(\\S+)\\s*```"),
}

// rulebookParentVCT returns the type that a rulebook says its base type
// extends, or "" when it names none.
func rulebookParentVCT(rulebookPath string) string {
	if rulebookPath == "" {
		return ""
	}
	data, err := os.ReadFile(rulebookPath)
	if err != nil {
		return ""
	}
	for _, re := range rulebookParentPatterns {
		if m := re.FindSubmatch(data); m != nil {
			return string(m[1])
		}
	}
	return ""
}

// sriSHA256 is the W3C Subresource Integrity value of data, the form SD-JWT
// VC uses for "extends#integrity".
func sriSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

// linkParentTypes adds "extends" and "extends#integrity" to each base type
// whose rulebook names the type it extends. Only a type that is the base type
// of its own rulebook gets them, and only when this catalogue publishes the
// parent: the hash is taken over the parent's VCTM as generated here, after
// the parent's own "extends" members, so chains are linked parent first. A
// parent the catalogue does not publish is logged and both members are left
// out.
//
// The hash covers the VCTM bytes the plugin hands to the build. A build that
// later rewrites the parent's VCTM (dropping rejected asset references) would
// invalidate it.
func linkParentTypes(creds []repoplugin.DiscoveredCredential, logger *slog.Logger) {
	byVCT := make(map[string]int)
	vcts := make([]string, len(creds))
	for i := range creds {
		vcts[i] = vctOf(creds[i].GeneratedVCTM)
		if vcts[i] != "" {
			if _, dup := byVCT[vcts[i]]; !dup {
				byVCT[vcts[i]] = i
			}
		}
	}

	parents := make([]string, len(creds))
	for i := range creds {
		if vcts[i] == "" || creds[i].RulebookPath == "" || rulebookBaseVCT(creds[i].RulebookPath) != vcts[i] {
			continue
		}
		parent := rulebookParentVCT(creds[i].RulebookPath)
		if parent == "" || parent == vcts[i] {
			continue
		}
		if _, ok := byVCT[parent]; !ok {
			logger.Warn("rulebook names the type its base type extends, but this catalogue does not publish it; leaving out extends",
				"slug", creds[i].Slug, "vct", vcts[i], "extends", parent, "rulebook", creds[i].RulebookPath)
			continue
		}
		parents[i] = parent
	}

	const (
		pending = iota
		inProgress
		done
	)
	state := make([]int, len(creds))
	var link func(i int)
	link = func(i int) {
		if state[i] != pending {
			if state[i] == inProgress {
				logger.Warn("type hierarchy has a cycle; leaving out extends",
					"slug", creds[i].Slug, "vct", vcts[i])
				parents[i] = ""
			}
			return
		}
		state[i] = inProgress
		if parents[i] != "" {
			p := byVCT[parents[i]]
			link(p)
			if parents[i] != "" {
				if err := setExtends(&creds[i], parents[i], sriSHA256(creds[p].GeneratedVCTM)); err != nil {
					logger.Warn("could not add extends to the VCTM",
						"slug", creds[i].Slug, "vct", vcts[i], "error", err)
				}
			}
		}
		state[i] = done
	}
	for i := range creds {
		link(i)
	}
}

// vctOf returns the vct of a generated VCTM, or "".
func vctOf(vctm []byte) string {
	var v struct {
		VCT string `json:"vct"`
	}
	if len(vctm) == 0 || json.Unmarshal(vctm, &v) != nil {
		return ""
	}
	return v.VCT
}

// setExtends rewrites cred's generated VCTM with the two members.
func setExtends(cred *repoplugin.DiscoveredCredential, parent, integrity string) error {
	var out vctmOutput
	if err := json.Unmarshal(cred.GeneratedVCTM, &out); err != nil {
		return err
	}
	out.Extends = parent
	out.ExtendsIntegrity = integrity
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	cred.GeneratedVCTM = data
	return nil
}
