package matcher

import (
	"fmt"
	"net"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// maxBackends bounds the pods of one Service a flow is judged against.
const maxBackends = 200

// Service is what a flow was sent to, when its destination is a ClusterIP. A
// policy never sees that address: it applies to the pod the connection is
// translated to, on that pod's port.
type Service struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Selector is empty for a Service without one, such as the API server's.
	Selector map[string]string `json:"selector,omitempty"`
	// TargetPort of the port the flow was sent to. Nil is the same number.
	TargetPort *intstr.IntOrString `json:"targetPort,omitempty"`
}

// alwaysAllowed is what Kubernetes lets through whatever the policies say: a
// pod reaching itself, and its own node reaching it, which is where the
// kubelet's probes come from. Egress to the own node is not in it: Cilium
// denies that under an egress policy.
func alwaysAllowed(flow Flow, dir Direction, subject *corev1.Pod) bool {
	peer := peerIP(flow, dir)
	if podHoldsIP(subject, peer) {
		return true
	}
	if dir != DirectionIngress {
		return false
	}
	addr := net.ParseIP(peer)
	if addr == nil {
		return false
	}
	hosts := []string{subject.Status.HostIP}
	for _, h := range subject.Status.HostIPs {
		hosts = append(hosts, h.IP)
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil && ip.Equal(addr) {
			return true
		}
	}
	return false
}

// judge answers for one flow and one policy, whose rules are `rules`. The
// policy is known to select `subject`.
func judge(flow Flow, dir Direction, subject *corev1.Pod, lookup Lookup, rules func(Flow) (bool, string)) (bool, string) {
	if alwaysAllowed(flow, dir, subject) {
		return true, ""
	}
	svc := flow.DstService
	if dir != DirectionEgress || svc == nil {
		return rules(flow)
	}
	// The Service's own address decides nothing.
	unnamed := flow
	unnamed.DstIP, unnamed.DstPodNamespace, unnamed.DstPodName = "", "", ""
	if port, ok := targetPort(svc.TargetPort, flow, &corev1.Pod{}); ok {
		unnamed.DstPort = port
	}
	name := svc.Namespace + "/" + svc.Name
	if len(svc.Selector) == 0 {
		if ok, _ := rules(unnamed); ok {
			return true, ""
		}
		return false, fmt.Sprintf("goes to Service %s, which has no selector, so what is behind it is not known: check that a rule allows it", name)
	}
	backends := lookup.PodsSelected(svc.Namespace, svc.Selector)
	judged, denied, reason := 0, 0, ""
	for _, pod := range backends {
		to := flow
		to.DstIP, to.DstPodNamespace, to.DstPodName = pod.Status.PodIP, pod.Namespace, pod.Name
		var ok bool
		if to.DstPort, ok = targetPort(svc.TargetPort, flow, pod); !ok || to.DstIP == "" {
			continue
		}
		if judged == maxBackends {
			break
		}
		judged++
		if allowed, why := rules(to); !allowed && !podHoldsIP(subject, to.DstIP) {
			denied++
			reason = why
		}
	}
	switch {
	case judged == 0:
		if ok, _ := rules(unnamed); ok {
			return true, ""
		}
		return false, fmt.Sprintf("goes to Service %s, which has no running pod: check that a rule allows it", name)
	case denied == 0:
		return true, ""
	case denied < judged:
		return false, fmt.Sprintf("%s, for some of the pods behind Service %s", reason, name)
	}
	return false, fmt.Sprintf("%s, for the pods behind Service %s", reason, name)
}

// targetPort is the port of `pod` a Service sends the flow to. False when the
// pod has no port of that name, and so gets none of this traffic.
func targetPort(t *intstr.IntOrString, flow Flow, pod *corev1.Pod) (int32, bool) {
	if t == nil {
		return flow.DstPort, true
	}
	if t.Type == intstr.Int {
		return t.IntVal, true
	}
	for _, c := range pod.Spec.Containers {
		for _, p := range c.Ports {
			proto := p.Protocol
			if proto == "" {
				proto = corev1.ProtocolTCP
			}
			if p.Name == t.StrVal && string(proto) == string(flow.Protocol) {
				return p.ContainerPort, true
			}
		}
	}
	return 0, false
}
