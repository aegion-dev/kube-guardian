package network

import (
	"strings"

	"sigs.k8s.io/yaml"
)

// PolicyComments is the set of YAML comments that go with a
// policy. Header lines precede the document; Ingress/Egress map a rule index
// (position in spec.ingress / spec.egress) to the comment lines rendered
// directly above that rule. Lines are stored without the leading "# ".
type PolicyComments struct {
	Header  []string         `json:"header"`
	Ingress map[int][]string `json:"ingress"`
	Egress  map[int][]string `json:"egress"`
}

// IsEmpty reports whether there is nothing to render.
func (c *PolicyComments) IsEmpty() bool {
	return c == nil || (len(c.Header) == 0 && len(c.Ingress) == 0 && len(c.Egress) == 0)
}

func (c *PolicyComments) addHeader(lines ...string) {
	if c == nil {
		return
	}
	c.Header = append(c.Header, lines...)
}

func (c *PolicyComments) addIngress(idx int, line string) {
	if c == nil || line == "" {
		return
	}
	if c.Ingress == nil {
		c.Ingress = map[int][]string{}
	}
	c.Ingress[idx] = append(c.Ingress[idx], line)
}

func (c *PolicyComments) addEgress(idx int, line string) {
	if c == nil || line == "" {
		return
	}
	if c.Egress == nil {
		c.Egress = map[int][]string{}
	}
	c.Egress[idx] = append(c.Egress[idx], line)
}

func (c *PolicyComments) ruleLines(section string, idx int) []string {
	if c == nil {
		return nil
	}
	switch section {
	case "ingress":
		return c.Ingress[idx]
	case "egress":
		return c.Egress[idx]
	}
	return nil
}

// MarshalPolicyYAML marshals a generated policy exactly as yaml.Marshal does
// and then splices the comments in. A nil or empty PolicyComments yields the
// yaml.Marshal bytes untouched.
func MarshalPolicyYAML(policy interface{}, comments *PolicyComments) ([]byte, error) {
	out, err := yaml.Marshal(policy)
	if err != nil {
		return nil, err
	}
	return insertComments(out, comments), nil
}

// insertComments places Header lines before the document and each rule
// comment directly above its rule, at the rule's indentation.
//
// It works on the text sigs.k8s.io/yaml emits — two-space indentation, block
// sequences at the same column as their parent key — so a rule under
// `spec:`/`  egress:` starts with "  - ". Rules are counted in order within
// the section; the section ends at the next line at indent <= 2 that is not a
// rule start. Only the top-level `spec` key is inspected, so an `ingress` key
// anywhere else (a label, say) is never mistaken for the rule list.
func insertComments(doc []byte, c *PolicyComments) []byte {
	if c.IsEmpty() {
		return doc
	}
	text := strings.TrimRight(string(doc), "\n")
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines)+len(c.Header)+len(c.Ingress)+len(c.Egress))

	for _, h := range c.Header {
		out = append(out, "# "+h)
	}

	top, section := "", ""
	idx := -1
	for _, line := range lines {
		switch {
		case line != "" && line[0] != ' ':
			top = strings.TrimSuffix(line, ":")
			section = ""
		case top == "spec" && (line == "  ingress:" || line == "  egress:"):
			section = strings.TrimSpace(strings.TrimSuffix(line, ":"))
			idx = -1
		case section != "":
			if strings.HasPrefix(line, "  - ") {
				idx++
				for _, cm := range c.ruleLines(section, idx) {
					out = append(out, "  # "+cm)
				}
			} else if !strings.HasPrefix(line, "    ") {
				section = ""
			}
		}
		out = append(out, line)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}
