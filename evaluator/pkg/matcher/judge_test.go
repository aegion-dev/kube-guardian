package matcher

import (
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func denyIngress() networkingv1.NetworkPolicySpec {
	return networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{"Ingress"}}
}

func TestOwnNodeAndSelfAreAlwaysAllowed(t *testing.T) {
	l := newLookup()
	l.addPodAt("shop", "api", "10.0.0.5", nil)
	l.pods["shop/api"].Status.HostIP = "192.168.1.10"
	l.pods["shop/api"].Status.HostIPs = []corev1.HostIP{{IP: "192.168.1.10"}, {IP: "fd00::10"}}
	in := policy("shop", "deny", denyIngress())
	out := policy("shop", "deny", networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{"Egress"}})
	for _, c := range []struct {
		name string
		p    int
		peer string
		want Verdict
	}{
		{"kubelet probe", 0, "192.168.1.10", VerdictAllow},
		{"the same over IPv6", 0, "fd00:0::10", VerdictAllow},
		{"another node", 0, "192.168.1.11", VerdictWouldDeny},
		{"no address", 0, "", VerdictWouldDeny},
		{"itself", 0, "10.0.0.5", VerdictAllow},
		{"to itself", 1, "10.0.0.5", VerdictAllow},
		{"to its node", 1, "192.168.1.10", VerdictWouldDeny},
	} {
		f := Flow{DstPodNamespace: "shop", DstPodName: "api", DstIP: "10.0.0.5", SrcIP: c.peer, DstPort: 80, Protocol: ProtocolTCP, ObservedDirection: DirectionIngress}
		p := in
		if c.p == 1 {
			f = Flow{SrcPodNamespace: "shop", SrcPodName: "api", SrcIP: "10.0.0.5", DstIP: c.peer, DstPort: 80, Protocol: ProtocolTCP, ObservedDirection: DirectionEgress}
			p = out
		}
		if got := Match(f, p, l)[0].Verdict; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestAHostNetworkPodIsNoSubject(t *testing.T) {
	l := newLookup()
	l.addPodAt("shop", "agent", "192.168.1.10", nil)
	l.pods["shop/agent"].Spec.HostNetwork = true
	f := Flow{DstPodNamespace: "shop", DstPodName: "agent", DstIP: "192.168.1.10", SrcIP: "1.2.3.4", DstPort: 80, Protocol: ProtocolTCP}
	if got := Match(f, policy("shop", "deny", denyIngress()), l)[0].Verdict; got != VerdictNotApplicable {
		t.Errorf("got %s", got)
	}
}

func TestAServiceIsJudgedByThePodsBehindIt(t *testing.T) {
	l := newLookup()
	l.addNamespace("data", map[string]string{"team": "data"})
	l.addPodAt("shop", "api", "10.0.0.5", nil)
	db := func(name, ip string, port int32, lbls map[string]string) {
		l.addPodAt("data", name, ip, lbls)
		l.pods["data/"+name].Spec.Containers = []corev1.Container{{Ports: []corev1.ContainerPort{{Name: "pg", ContainerPort: port}}}}
	}
	db("db-0", "10.0.1.1", 5432, map[string]string{"app": "db", "role": "primary"})
	db("db-1", "10.0.1.2", 5432, map[string]string{"app": "db", "role": "replica"})
	to := func(role string, port int32) networkingv1.NetworkPolicySpec {
		lbls := map[string]string{"app": "db"}
		if role != "" {
			lbls["role"] = role
		}
		return networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{"Egress"}, Egress: []networkingv1.NetworkPolicyEgressRule{{
			To:    []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{}, PodSelector: &metav1.LabelSelector{MatchLabels: lbls}}},
			Ports: []networkingv1.NetworkPolicyPort{tcpPort(port)},
		}}}
	}
	block := func(cidr string) networkingv1.NetworkPolicySpec {
		return networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{"Egress"}, Egress: []networkingv1.NetworkPolicyEgressRule{{
			To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: cidr}}},
		}}}
	}
	anywhere := networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{"Egress"}, Egress: []networkingv1.NetworkPolicyEgressRule{{Ports: []networkingv1.NetworkPolicyPort{tcpPort(5432)}}}}
	pg := intstr.FromString("pg")
	sel := map[string]string{"app": "db"}
	for _, c := range []struct {
		name string
		spec networkingv1.NetworkPolicySpec
		svc  Service
		want Verdict
		why  string
	}{
		{"by labels and the pod's port", to("", 5432), Service{Selector: sel, TargetPort: &pg}, VerdictAllow, ""},
		{"the Service's port is not the pod's", to("", 80), Service{Selector: sel, TargetPort: &pg}, VerdictWouldDeny, "for the pods behind Service data/db"},
		{"some of them", to("primary", 5432), Service{Selector: sel, TargetPort: &pg}, VerdictWouldDeny, "for some of the pods"},
		{"a block with its ClusterIP", block("10.96.0.0/12"), Service{Selector: sel, TargetPort: &pg}, VerdictWouldDeny, "for the pods"},
		{"a block with the pods", block("10.0.1.0/24"), Service{Selector: sel, TargetPort: &pg}, VerdictAllow, ""},
		{"nothing behind it", to("", 5432), Service{Selector: map[string]string{"app": "gone"}}, VerdictWouldDeny, "no running pod"},
		{"no selector", block("10.96.0.0/12"), Service{}, VerdictWouldDeny, "no selector"},
		{"no selector, any address", anywhere, Service{TargetPort: &intstr.IntOrString{IntVal: 5432}}, VerdictAllow, ""},
	} {
		c.svc.Namespace, c.svc.Name = "data", "db"
		f := Flow{SrcPodNamespace: "shop", SrcPodName: "api", SrcIP: "10.0.0.5", DstIP: "10.96.0.7", DstPort: 80, Protocol: ProtocolTCP, ObservedDirection: DirectionEgress, DstService: &c.svc}
		got := Match(f, policy("shop", "p", c.spec), l)[0]
		if got.Verdict != c.want || !strings.Contains(got.Reason, c.why) {
			t.Errorf("%s: got %s %q, want %s %q", c.name, got.Verdict, got.Reason, c.want, c.why)
		}
	}
}

// What the Broker sends.
func TestServiceOnTheWire(t *testing.T) {
	var f Flow
	if err := json.Unmarshal([]byte(`{"dstService":{"namespace":"data","name":"db","selector":{"app":"db"},"targetPort":"pg"}}`), &f); err != nil {
		t.Fatal(err)
	}
	if f.DstService == nil || f.DstService.TargetPort.StrVal != "pg" || f.DstService.Selector["app"] != "db" {
		t.Errorf("got %+v", f.DstService)
	}
	if err := json.Unmarshal([]byte(`{"dstService":{"targetPort":6443}}`), &f); err != nil || f.DstService.TargetPort.IntVal != 6443 {
		t.Errorf("got %+v, %v", f.DstService, err)
	}
}
