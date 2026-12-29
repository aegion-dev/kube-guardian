package network

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
)

type namesFixture struct {
	Service api.SvcDetail    `json:"service"`
	Traffic []api.PodTraffic `json:"traffic"`
	Network json.RawMessage  `json:"network"`
	Chosen  []string         `json:"chosen"`
	Used    []string         `json:"used"`
	Offered []string         `json:"offered"`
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

// namesBroker is stub data that knows names.
type namesBroker struct {
	stubBrokerData
	known *KnownNames
}

func (b namesBroker) NamesOf(*api.PodDetail) (*KnownNames, error) { return b.known, nil }

func namesPolicy(t *testing.T, f namesFixture, traffic []api.PodTraffic) (*CiliumNetworkPolicy, *PolicyComments) {
	t.Helper()
	gen := NewCiliumPolicyGenerator()
	gen.setBrokerData(stubBrokerData{svcs: map[string]*api.SvcDetail{f.Service.SvcIp: &f.Service}})
	policy, comments, err := gen.GenerateWithComments("web", traffic, fixturePodDetail("web", "prod", "10.0.0.1", map[string]string{"app": "web"}))
	if err != nil {
		t.Fatal(err)
	}
	return policy.(*CiliumNetworkPolicy), comments
}

func TestFixtureGolden_CiliumNames(t *testing.T) {
	f, known := readNamesFixture(t)
	if !known.Complete {
		t.Fatal("the fixture has complete names")
	}
	p, c := namesPolicy(t, f, f.Traffic)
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
	checkPolicyGolden(t, "cilium_names.golden.yaml", out)
}

// A label anyone can set, another namespace, or a server outside the cluster is
// not the cluster's DNS server: its answers must not decide where a name leads.
func TestUseNames_OnlyTheClustersOwnDNS(t *testing.T) {
	f, known := readNamesFixture(t)
	for name, change := range map[string]func(*namesFixture){
		"another namespace": func(f *namesFixture) { f.Service.SvcNamespace = "shop" },
		"other labels":      func(f *namesFixture) { f.Service.Service.Spec.Selector = map[string]string{"app": "dns"} },
		"no DNS at all":     func(f *namesFixture) { f.Traffic = f.Traffic[2:] },
	} {
		t.Run(name, func(t *testing.T) {
			f := f
			change(&f)
			p, c := namesPolicy(t, f, f.Traffic)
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

func TestNormaliseName(t *testing.T) {
	for in, want := range map[string]string{
		"API.example.com.": "api.example.com", " a_b.example ": "a_b.example",
		"*.example.com": "", "": "", ".": "", "a..b": "", "a b": "", "x\ny": "", strings.Repeat("a", 64): "",
	} {
		if got := NormaliseName(in); got != want {
			t.Errorf("NormaliseName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPolicyService_Names(t *testing.T) {
	f, known := readNamesFixture(t)
	web := fixturePodDetail("web", "prod", "10.0.0.1", map[string]string{"app": "web"})
	run := func(k *KnownNames, kind PolicyType, names ...string) string {
		svc := NewPolicyService(&mockConfigProvider{}, kind)
		svc.RegisterGenerator(NewCiliumPolicyGenerator())
		svc.RegisterGenerator(NewStandardPolicyGenerator())
		svc.UseBrokerData(namesBroker{stubBrokerData{
			traffic: f.Traffic,
			pods:    map[string]*api.PodDetail{"10.0.0.1": web},
			svcs:    map[string]*api.SvcDetail{f.Service.SvcIp: &f.Service},
		}, k})
		svc.UseNames(names)
		out, err := svc.GeneratePolicy("web", kind)
		if err != nil {
			t.Fatal(err)
		}
		return string(out.YAML)
	}
	if got := run(&known, CiliumPolicy); strings.Contains(got, "toFQDNs") {
		t.Errorf("names nobody asked for:\n%s", got)
	}
	if got := run(&known, CiliumPolicy, "db.example.com"); !strings.Contains(got, "matchName: db.example.com") || strings.Contains(got, "203.0.113.9/32") {
		t.Errorf("the name is missing:\n%s", got)
	}
	// Nothing known, or another kind: as without names.
	if got := run(nil, CiliumPolicy, "db.example.com"); !strings.Contains(got, "203.0.113.9/32") {
		t.Errorf("the address is missing:\n%s", got)
	}
	if got := run(&known, StandardPolicy, "db.example.com"); !strings.Contains(got, "203.0.113.9/32") {
		t.Errorf("the address is missing:\n%s", got)
	}
}
