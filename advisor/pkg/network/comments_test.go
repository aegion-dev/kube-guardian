package network

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

func TestInsertComments_EmptyIsIdentity(t *testing.T) {
	doc := []byte("apiVersion: v1\nkind: X\nspec:\n  egress:\n  - a: 1\n")
	assert.Equal(t, doc, insertComments(doc, nil))
	assert.Equal(t, doc, insertComments(doc, &PolicyComments{}))
}

func TestInsertComments_PlacesHeaderAndRuleLines(t *testing.T) {
	// Real generator output shape: sigs.k8s.io/yaml, sequences at the parent
	// key's column. Includes a label literally named "ingress" under
	// metadata to prove only spec.ingress/egress are treated as rule lists.
	doc := strings.Join([]string{
		"apiVersion: networking.k8s.io/v1",
		"kind: NetworkPolicy",
		"metadata:",
		"  labels:",
		"    ingress: nope",
		"  name: p",
		"spec:",
		"  egress:",
		"  - ports:",
		"    - port: 9100",
		"    to:",
		"    - ipBlock:",
		"        cidr: 192.168.50.101/32",
		"  - ports:",
		"    - port: 5432",
		"  ingress:",
		"  - from:",
		"    - ipBlock:",
		"        cidr: 10.0.0.7/32",
		"  podSelector:",
		"    matchLabels:",
		"      app: web",
		"",
	}, "\n")
	c := &PolicyComments{}
	c.addHeader("WARNING: one", "two")
	c.addEgress(0, "egress zero")
	c.addEgress(1, "egress one a")
	c.addEgress(1, "egress one b")
	c.addIngress(0, "ingress zero")
	c.addIngress(7, "no such rule") // must be ignored, never rendered

	got := string(insertComments([]byte(doc), c))
	want := strings.Join([]string{
		"# WARNING: one",
		"# two",
		"apiVersion: networking.k8s.io/v1",
		"kind: NetworkPolicy",
		"metadata:",
		"  labels:",
		"    ingress: nope",
		"  name: p",
		"spec:",
		"  egress:",
		"  # egress zero",
		"  - ports:",
		"    - port: 9100",
		"    to:",
		"    - ipBlock:",
		"        cidr: 192.168.50.101/32",
		"  # egress one a",
		"  # egress one b",
		"  - ports:",
		"    - port: 5432",
		"  ingress:",
		"  # ingress zero",
		"  - from:",
		"    - ipBlock:",
		"        cidr: 10.0.0.7/32",
		"  podSelector:",
		"    matchLabels:",
		"      app: web",
		"",
	}, "\n")
	assert.Equal(t, want, got)
	assert.NotContains(t, got, "no such rule")

	// The comments must not disturb the document: parsing the commented
	// output yields the same object as the plain one.
	var plain, commented map[string]interface{}
	require.NoError(t, yaml.Unmarshal([]byte(doc), &plain))
	require.NoError(t, yaml.Unmarshal([]byte(got), &commented))
	assert.Equal(t, plain, commented)
}
