package network

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
)

type namesFixture struct {
	Network json.RawMessage `json:"network"`
	Chosen  []string        `json:"chosen"`
	Used    []string        `json:"used"`
	Offered []string        `json:"offered"`
	// Generated is what the broker makes of the fixture's traffic. Its own
	// tests hold it to that.
	Generated struct {
		Policy   json.RawMessage `json:"policy"`
		Comments json.RawMessage `json:"comments"`
	} `json:"generated"`
}

func readNamesFixture(t *testing.T) (namesFixture, KnownNames) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "fixtures", "generators", "networkpolicy", "cilium_names.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f namesFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f, KnownNamesOf(&api.Profile{Dimensions: map[string]json.RawMessage{"network": f.Network}})
}

func namesPolicy(t *testing.T, f namesFixture) (*CiliumNetworkPolicy, *PolicyComments) {
	t.Helper()
	var p CiliumNetworkPolicy
	var c PolicyComments
	if err := errors.Join(json.Unmarshal(f.Generated.Policy, &p), json.Unmarshal(f.Generated.Comments, &c)); err != nil {
		t.Fatal(err)
	}
	return &p, &c
}

func TestFixtureGolden_CiliumNames(t *testing.T) {
	f, known := readNamesFixture(t)
	if !known.Complete {
		t.Fatal("the fixture has complete names")
	}
	p, c := namesPolicy(t, f)
	offers, dns := OfferNames(p, c, known)
	var offered []string
	for _, o := range offers {
		offered = append(offered, o.Name)
	}
	if !dns || !slices.Equal(offered, f.Offered) {
		t.Fatalf("offered %v (dns %v), want %v", offered, dns, f.Offered)
	}
	if used := UseNames(p, c, known, f.Chosen); !slices.Equal(used, f.Used) {
		t.Fatalf("used %v, want %v", used, f.Used)
	}
	out, err := MarshalPolicyYAML(p, c)
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "fixtures", "generators", "networkpolicy", "cilium_names.golden.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != string(golden) {
		t.Fatalf("got:\n%s\nwant:\n%s", out, golden)
	}
}

// A label anyone can set, another namespace, or a server outside the cluster is
// not the cluster's DNS server: its answers must not decide where a name leads.
func TestUseNames_OnlyTheClustersOwnDNS(t *testing.T) {
	f, known := readNamesFixture(t)
	dns := func(labels map[string]string) func(*CiliumNetworkPolicy) {
		return func(p *CiliumNetworkPolicy) {
			for _, r := range p.Spec.Egress {
				for i := range r.ToEndpoints {
					r.ToEndpoints[i].MatchLabels = labels
				}
			}
		}
	}
	for name, change := range map[string]func(*CiliumNetworkPolicy){
		"another namespace": dns(map[string]string{"k8s:k8s-app": "kube-dns", "k8s:io.kubernetes.pod.namespace": "shop"}),
		"other labels":      dns(map[string]string{"k8s:app": "dns", "k8s:io.kubernetes.pod.namespace": "kube-system"}),
		"no DNS at all": func(p *CiliumNetworkPolicy) {
			p.Spec.Egress = slices.DeleteFunc(p.Spec.Egress, func(r CiliumEgressRule) bool { return r.ToEndpoints != nil })
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, c := namesPolicy(t, f)
			change(p)
			before, _ := MarshalPolicyYAML(p, c)
			if offers, dns := OfferNames(p, c, known); dns || len(offers) == 0 {
				t.Fatalf("offers %v, dns %v", offers, dns)
			}
			if used := UseNames(p, c, known, f.Chosen); used != nil {
				t.Fatalf("used %v", used)
			}
			if after, _ := MarshalPolicyYAML(p, c); string(after) != string(before) {
				t.Fatalf("the policy changed:\n%s", after)
			}
		})
	}
}

// Picking one of two names denies a program that only looks up the other.
func TestUseNames_SaysWhatIsLeftOut(t *testing.T) {
	f, known := readNamesFixture(t)
	p, c := namesPolicy(t, f)
	UseNames(p, c, known, []string{"cdn.example.com"})
	out, err := MarshalPolicyYAML(p, c)
	if err != nil {
		t.Fatal(err)
	}
	if want := "# WARNING: other names led to these addresses too, and a pod that looks up only those is denied: api.example.com.\n"; !strings.Contains(string(out), want) {
		t.Fatalf("not said:\n%s", out)
	}
}

// Without the total there may be names nobody told us about.
func TestKnownNamesOf_NoTotal(t *testing.T) {
	known := KnownNamesOf(&api.Profile{Dimensions: map[string]json.RawMessage{
		"network": json.RawMessage(`{"peers":[{"peer":{"ip":"203.0.113.9"},"names":["db.example.com"]}]}`),
	}})
	if got := known.ByCIDR["203.0.113.9/32"]; got.All || len(got.Names) != 1 {
		t.Fatalf("got %+v", got)
	}
}

// brokerKnows replaces the broker's answer about a workload's profile.
func brokerKnows(t *testing.T, f func(ns, kind, name string) (*api.Profile, error)) {
	t.Helper()
	before := api.GetProfileFunc
	api.GetProfileFunc = func(ns, kind, name string) (*api.Profile, []byte, error) {
		p, err := f(ns, kind, name)
		return p, nil, err
	}
	t.Cleanup(func() { api.GetProfileFunc = before })
}

// The pods of one workload have the same names: one question answers for all.
func TestNamesOf_AsksOncePerWorkload(t *testing.T) {
	f, _ := readNamesFixture(t)
	asked, svc := 0, &PolicyService{}
	brokerKnows(t, func(string, string, string) (*api.Profile, error) {
		if asked++; asked == 1 {
			return nil, errors.New("busy")
		}
		return &api.Profile{Dimensions: map[string]json.RawMessage{"network": f.Network}}, nil
	})
	pod := func(name, workload string) *api.PodPolicy {
		return &api.PodPolicy{PodName: name, Namespace: "prod", WorkloadKind: "Deployment", WorkloadName: workload}
	}
	if _, err := svc.namesOf(pod("a", "web")); err == nil {
		t.Fatal("the error is lost")
	}
	for _, p := range []*api.PodPolicy{pod("a", "web"), pod("b", "web"), pod("c", "web"), pod("d", "api")} {
		if known, err := svc.namesOf(p); err != nil || known == nil {
			t.Fatal(known, err)
		}
	}
	if asked != 3 {
		t.Fatalf("asked %d times", asked)
	}
}

func TestNormaliseName(t *testing.T) {
	for in, want := range map[string]string{
		"API.example.com.": "api.example.com", " a_b.example ": "a_b.example",
		"*.example.com": "", "": "", ".": "", "a..b": "", "a b": "", "x\ny": "", "\u017f.example.com": "", strings.Repeat("a", 64): "",
	} {
		if got := NormaliseName(in); got != want {
			t.Errorf("NormaliseName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPolicyService_Names(t *testing.T) {
	f, _ := readNamesFixture(t)
	const own = "the broker's own text"
	brokerGives(t, func(ns, name, _ string) (*api.PodPolicy, error) {
		return &api.PodPolicy{Namespace: ns, PodName: name, Flows: 1, Policy: f.Generated.Policy, Comments: f.Generated.Comments, YAML: own}, nil
	})
	run := func(network json.RawMessage, kind PolicyType, names ...string) string {
		brokerKnows(t, func(_, kind, name string) (*api.Profile, error) {
			if kind != "Pod" || name != "web" {
				t.Errorf("asked about %s %s", kind, name)
			}
			if network == nil {
				return nil, nil
			}
			return &api.Profile{Dimensions: map[string]json.RawMessage{"network": network}}, nil
		})
		svc := NewPolicyService(&mockConfigProvider{})
		svc.UseNames(names)
		out, err := svc.GeneratePolicy("prod", "web", kind)
		if err != nil {
			t.Fatal(err)
		}
		return string(out.YAML)
	}
	if got := run(f.Network, CiliumPolicy, "db.example.com"); !strings.Contains(got, "matchName: db.example.com") || strings.Contains(got, "203.0.113.9/32") {
		t.Errorf("the name is missing:\n%s", got)
	}
	for what, got := range map[string]string{
		"names nobody asked for": run(f.Network, CiliumPolicy),
		"nothing known":          run(nil, CiliumPolicy, "db.example.com"),
		"another name":           run(f.Network, CiliumPolicy, "other.example.com"),
		"another kind":           run(f.Network, StandardPolicy, "db.example.com"),
	} {
		if got != own {
			t.Errorf("%s: the policy changed:\n%s", what, got)
		}
	}
}
