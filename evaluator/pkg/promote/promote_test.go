package promote

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	v1alpha1 "github.com/kguardian-dev/kguardian/evaluator/pkg/v1alpha1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

type fake struct {
	policies []*v1alpha1.AuditNetworkPolicy
	cluster  []*v1alpha1.AuditClusterNetworkPolicy
	known    bool
}

func (f fake) Policies() []*v1alpha1.AuditNetworkPolicy               { return f.policies }
func (f fake) ClusterPolicies() []*v1alpha1.AuditClusterNetworkPolicy { return f.cluster }
func (f fake) PolicyCoverageKnown() bool                              { return f.known }
func (f fake) NamespaceLabels() map[string]map[string]string {
	return map[string]map[string]string{"shop": {"team": "a"}, "pay": {"team": "a"}, "other": {}}
}
func (f fake) NetworkPoliciesInNamespace(ns string) []*networkingv1.NetworkPolicy {
	if ns != "shop" {
		return nil
	}
	return []*networkingv1.NetworkPolicy{{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: ns}}}
}

const web = `
metadata:
  name: web
  namespace: shop
  uid: abc
  resourceVersion: "7"
  labels:
    team: a
    argocd.argoproj.io/instance: shop
    kustomize.toolkit.fluxcd.io/name: apps
    app.kubernetes.io/managed-by: Helm
  annotations:
    kubectl.kubernetes.io/last-applied-configuration: secret
spec:
  podSelector:
    matchExpressions:
    - {key: app, operator: In, values: [web, api]}
  policyTypes: [Ingress, Egress]
  ingress:
  - from:
    - namespaceSelector: {}
      podSelector: {matchLabels: {app: front}}
    - ipBlock: {cidr: 10.0.0.0/8, except: [10.1.0.0/16]}
    ports:
    - {protocol: TCP, port: 8000, endPort: 8010}
    - {protocol: TCP, port: http}
  egress:
  - {}
status:
  observedGeneration: 3
`

func TestTheWholeSpecAndNothingOfTheObject(t *testing.T) {
	p := &v1alpha1.AuditNetworkPolicy{}
	if err := yaml.Unmarshal([]byte(web), p); err != nil {
		t.Fatal(err)
	}
	got := All(fake{policies: []*v1alpha1.AuditNetworkPolicy{p}, known: true})
	if len(got) != 1 || len(got[0].Documents) != 1 || got[0].Problem != "" {
		t.Fatalf("%+v", got)
	}
	d := got[0].Documents[0]
	if d.Replaces == nil || !*d.Replaces {
		t.Error("shop has a NetworkPolicy of this name")
	}
	want := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  labels:
    team: a
  name: web
  namespace: shop
spec:
  egress:
  - {}
  ingress:
  - from:
    - namespaceSelector: {}
      podSelector:
        matchLabels:
          app: front
    - ipBlock:
        cidr: 10.0.0.0/8
        except:
        - 10.1.0.0/16
    ports:
    - endPort: 8010
      port: 8000
      protocol: TCP
    - port: http
      protocol: TCP
  podSelector:
    matchExpressions:
    - key: app
      operator: In
      values:
      - web
      - api
  policyTypes:
  - Ingress
  - Egress
`
	if d.YAML != want {
		t.Errorf("got:\n%s", d.YAML)
	}
}

func cluster(name string, sel *metav1.LabelSelector) *v1alpha1.AuditClusterNetworkPolicy {
	p := &v1alpha1.AuditClusterNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: name}}
	p.Spec.NamespaceSelector = sel
	p.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	return p
}

func TestAClusterPolicyIsOneForEachOfItsNamespaces(t *testing.T) {
	got := All(fake{cluster: []*v1alpha1.AuditClusterNetworkPolicy{
		cluster("a-team", &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}}),
		cluster("b-all", nil),
		cluster("c-none", &metav1.LabelSelector{MatchLabels: map[string]string{"team": "z"}}),
		cluster("d-bad", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "x", Operator: "Nope"}}}),
	}})
	in := func(p Policy) string {
		var ns []string
		for _, d := range p.Documents {
			ns = append(ns, d.Namespace)
			if d.Replaces != nil {
				t.Error("not known yet whether something is replaced")
			}
			if strings.Contains(d.YAML, "namespaceSelector") || !strings.Contains(d.YAML, "namespace: "+d.Namespace+"\n") {
				t.Errorf("%s", d.YAML)
			}
		}
		return strings.Join(ns, ",")
	}
	for i, want := range []string{"pay,shop", "other,pay,shop", "", ""} {
		if in(got[i]) != want || (want == "") != (got[i].Problem != "") {
			t.Errorf("%s: %s %q", got[i].Name, in(got[i]), got[i].Problem)
		}
	}
}

func TestTheReadTokenIsNeeded(t *testing.T) {
	for _, c := range []struct {
		token, sent string
		want        int
	}{{"", "", 200}, {"t", "", 401}, {"t", "Bearer x", 401}, {"t", "Bearer t", 200}} {
		r := httptest.NewRequest(http.MethodGet, "/audit-policies", nil)
		r.Header.Set("Authorization", c.sent)
		w := httptest.NewRecorder()
		Handler(fake{}, c.token).ServeHTTP(w, r)
		if w.Code != c.want || (w.Code == 200 && strings.TrimSpace(w.Body.String()) != `{"policies":[]}`) {
			t.Errorf("%+v: %d %s", c, w.Code, w.Body)
		}
	}
}
