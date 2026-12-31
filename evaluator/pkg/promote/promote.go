// Package promote turns audit policies into the NetworkPolicies that enforce
// them. It writes YAML for a person to review and apply; nothing is applied.
package promote

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	v1alpha1 "github.com/kguardian-dev/kguardian/evaluator/pkg/v1alpha1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/yaml"
)

// Source is what the store knows.
type Source interface {
	Policies() []*v1alpha1.AuditNetworkPolicy
	ClusterPolicies() []*v1alpha1.AuditClusterNetworkPolicy
	// NamespaceLabels has every namespace, by name.
	NamespaceLabels() map[string]map[string]string
	PolicyCoverageKnown() bool
	NetworkPoliciesInNamespace(ns string) []*networkingv1.NetworkPolicy
}

// Policy is an audit policy and what enforces it.
type Policy struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	// Problem says why there are no documents.
	Problem string `json:"problem,omitempty"`
	// Documents has one NetworkPolicy for each namespace the policy is about.
	Documents []Document `json:"documents"`
}

type Document struct {
	Namespace string `json:"namespace"`
	// Replaces is true when the namespace has a NetworkPolicy of this name,
	// which applying the document overwrites. Null: not known.
	Replaces *bool  `json:"replaces"`
	YAML     string `json:"yaml"`
}

// All returns every audit policy, by kind, namespace and name.
func All(s Source) []Policy {
	out := []Policy{}
	for _, p := range s.Policies() {
		n := Policy{Kind: "AuditNetworkPolicy", Namespace: p.Namespace, Name: p.Name}
		n.fill(s, []string{p.Namespace}, p.Labels, p.Spec)
		out = append(out, n)
	}
	namespaces := s.NamespaceLabels()
	for _, p := range s.ClusterPolicies() {
		c := Policy{Kind: "AuditClusterNetworkPolicy", Name: p.Name, Documents: []Document{}}
		// No selector: every namespace, as the matcher has it.
		sel := labels.Everything()
		if p.Spec.NamespaceSelector != nil {
			var err error
			if sel, err = metav1.LabelSelectorAsSelector(p.Spec.NamespaceSelector); err != nil {
				c.Problem = "its namespaceSelector is not valid"
				out = append(out, c)
				continue
			}
		}
		var in []string
		for name, l := range namespaces {
			if sel.Matches(labels.Set(l)) {
				in = append(in, name)
			}
		}
		if len(in) == 0 {
			c.Problem = "no namespace matches its namespaceSelector"
		}
		sort.Strings(in)
		c.fill(s, in, p.Labels, networkingv1.NetworkPolicySpec{
			PodSelector: p.Spec.PodSelector,
			Ingress:     p.Spec.Ingress,
			Egress:      p.Spec.Egress,
			PolicyTypes: p.Spec.PolicyTypes,
		})
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind > b.Kind // the namespaced ones first
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	return out
}

func (p *Policy) fill(s Source, namespaces []string, own map[string]string, spec networkingv1.NetworkPolicySpec) {
	p.Documents = make([]Document, 0, len(namespaces))
	for _, ns := range namespaces {
		meta := map[string]any{"name": p.Name, "namespace": ns}
		if l := keep(own); len(l) > 0 {
			meta["labels"] = l
		}
		raw, err := yaml.Marshal(map[string]any{
			"apiVersion": "networking.k8s.io/v1",
			"kind":       "NetworkPolicy",
			"metadata":   meta,
			"spec":       spec,
		})
		if err != nil {
			p.Problem, p.Documents = "it could not be written as YAML", []Document{}
			return
		}
		d := Document{Namespace: ns, YAML: string(raw)}
		if s.PolicyCoverageKnown() {
			there := false
			for _, n := range s.NetworkPoliciesInNamespace(ns) {
				there = there || n.Name == p.Name
			}
			d.Replaces = &there
		}
		p.Documents = append(p.Documents, d)
	}
}

// keep leaves out the labels a deployment tool finds its own objects by: with
// them on an object it did not make, Argo CD or Flux may delete it. Annotations
// are not copied at all; they can hold a whole earlier version of the object.
func keep(l map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range l {
		prefix, _, _ := strings.Cut(k, "/")
		if strings.HasSuffix(prefix, "toolkit.fluxcd.io") || prefix == "argocd.argoproj.io" || prefix == "helm.sh" ||
			k == "app.kubernetes.io/managed-by" || k == "app.kubernetes.io/instance" {
			continue
		}
		out[k] = v
	}
	return out
}

// Handler serves GET /audit-policies. token, when set, is the Broker's read
// token, and the request must carry it: the policies say what is open.
func Handler(s Source, token string) http.Handler {
	token = strings.TrimSpace(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != "" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(token)) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized: send the broker READ-scope token", http.StatusUnauthorized)
				return
			}
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"policies": All(s)})
	})
}
