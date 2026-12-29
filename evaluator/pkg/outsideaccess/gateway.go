package outsideaccess

import (
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const gatewayGroup = "gateway.networking.k8s.io"

// The parts of the Gateway API that are read. Its Go module is not a dependency
// of the evaluator for these few fields.
type gatewayClass struct {
	metav1.ObjectMeta `json:"metadata"`
	Spec              struct {
		Controller string `json:"controllerName"`
	} `json:"spec"`
}

type listener struct {
	Name     string `json:"name"`
	Port     int32  `json:"port"`
	Protocol string `json:"protocol"`
}

type gateway struct {
	metav1.ObjectMeta `json:"metadata"`
	Spec              struct {
		Class     string     `json:"gatewayClassName"`
		Listeners []listener `json:"listeners"`
	} `json:"spec"`
	Status struct {
		Addresses []struct {
			Value string `json:"value"`
		} `json:"addresses"`
	} `json:"status"`
}

type parentRef struct {
	Group     *string `json:"group"`
	Kind      *string `json:"kind"`
	Namespace *string `json:"namespace"`
	Name      string  `json:"name"`
	Section   *string `json:"sectionName"`
	Port      *int32  `json:"port"`
}

// BackendRef is exported because it is embedded below, where the converter could
// not fill it otherwise.
type BackendRef struct {
	Group     *string `json:"group"`
	Kind      *string `json:"kind"`
	Namespace *string `json:"namespace"`
	Name      string  `json:"name"`
	Weight    *int32  `json:"weight"`
}

type route struct {
	metav1.ObjectMeta `json:"metadata"`
	Kind              string `json:"kind"`
	Spec              struct {
		Parents   []parentRef `json:"parentRefs"`
		Hostnames []string    `json:"hostnames"`
		Rules     []struct {
			Backends []struct {
				BackendRef `json:",inline"`
				Filters    []filter `json:"filters"`
			} `json:"backendRefs"`
			Filters []filter `json:"filters"`
		} `json:"rules"`
	} `json:"spec"`
	Status struct {
		Parents []struct {
			Ref        parentRef          `json:"parentRef"`
			Controller string             `json:"controllerName"`
			Conditions []metav1.Condition `json:"conditions"`
		} `json:"parents"`
	} `json:"status"`
}

type filter struct {
	Mirror *struct {
		Backend BackendRef `json:"backendRef"`
	} `json:"requestMirror"`
}

func or[T any](p *T, d T) T {
	if p == nil {
		return d
	}
	return *p
}

type parent struct {
	group, kind, namespace, name, section string
	port                                  int32
}

func (r parentRef) in(ns string) parent {
	return parent{or(r.Group, gatewayGroup), or(r.Kind, "Gateway"), or(r.Namespace, ns), r.Name, or(r.Section, ""), or(r.Port, 0)}
}

// The listener protocols each kind of route can be attached to.
var protocols = map[string][]string{
	"HTTPRoute": {"HTTP", "HTTPS"}, "GRPCRoute": {"HTTP", "HTTPS"},
	"TLSRoute": {"TLS"}, "TCPRoute": {"TCP", "TLS"}, "UDPRoute": {"UDP"},
}

// The resources of those kinds.
var routeResources = []string{"httproutes", "grpcroutes", "tlsroutes", "tcproutes", "udproutes"}

// attached reports whether the Gateway's own controller has taken the route in,
// and whether it could resolve every backend. A route keeps the status of a
// controller that no longer serves it, so only the current one's counts.
func (r *route) attached(p parent, controller string) (accepted, resolved bool) {
	for _, s := range r.Status.Parents {
		if s.Controller != controller || s.Ref.in(r.Namespace) != p {
			continue
		}
		for _, c := range s.Conditions {
			accepted = accepted || (c.Type == "Accepted" && c.Status == metav1.ConditionTrue)
			resolved = resolved || (c.Type == "ResolvedRefs" && c.Status == metav1.ConditionTrue)
		}
	}
	return accepted, resolved
}

func (r *route) backends() (services []string, others bool) {
	add := func(b BackendRef) {
		if or(b.Weight, 1) == 0 {
			return
		}
		if or(b.Group, "") != "" || or(b.Kind, "Service") != "Service" {
			others = true
			return
		}
		if k := key(or(b.Namespace, r.Namespace), b.Name); !slices.Contains(services, k) {
			services = append(services, k)
		}
	}
	mirrors := func(fs []filter) {
		for _, f := range fs {
			if f.Mirror != nil {
				add(f.Mirror.Backend)
			}
		}
	}
	for _, rule := range r.Spec.Rules {
		mirrors(rule.Filters)
		for _, b := range rule.Backends {
			add(b.BackendRef)
			mirrors(b.Filters)
		}
	}
	return services, others
}

func (c *cluster) readRoutes(classes []gatewayClass, gateways []gateway, routes []route) {
	controllers := map[string]string{}
	for _, k := range classes {
		controllers[k.Name] = k.Spec.Controller
	}
	byName := map[string]*gateway{}
	for i := range gateways {
		byName[key(gateways[i].Namespace, gateways[i].Name)] = &gateways[i]
	}
	for i := range routes {
		r := &routes[i]
		services, others := r.backends()
		for _, ref := range r.Spec.Parents {
			p := ref.in(r.Namespace)
			if p.kind == "Service" {
				continue // routes traffic inside a mesh
			}
			name := r.Kind + "/" + r.Name
			if p.kind != "Gateway" || p.group != gatewayGroup {
				for _, s := range services {
					c.doubt(s, name+" sends to it through a "+p.kind+", which kguardian does not read")
				}
				continue
			}
			g := byName[key(p.namespace, p.name)]
			if g == nil {
				continue
			}
			accepted, resolved := r.attached(p, controllers[g.Spec.Class])
			if !accepted {
				continue
			}
			if others && !slices.Contains(c.unread, "routes to backends that are not Services") {
				c.unread = append(c.unread, "routes to backends that are not Services")
			}
			through := key(g.Namespace, g.Name)
			var at []string
			for _, a := range g.Status.Addresses {
				at = append(at, a.Value)
			}
			published := len(at) > 0
			at = c.outer(at)
			var ports []string
			for _, l := range g.Spec.Listeners {
				if (p.section != "" && p.section != l.Name) || (p.port != 0 && p.port != l.Port) || !slices.Contains(protocols[r.Kind], l.Protocol) {
					continue
				}
				pr := corev1.ProtocolTCP
				if l.Protocol == "UDP" {
					pr = corev1.ProtocolUDP
				}
				ports = append(ports, port(pr, l.Port))
			}
			for _, s := range services {
				ns, _, _ := strings.Cut(s, "/")
				said := name
				if ns != r.Namespace {
					said = r.Kind + "/" + key(r.Namespace, r.Name)
				}
				switch {
				case ns != r.Namespace && !resolved:
					c.doubt(s, said+" sends to it from another namespace, and that may not be allowed")
				case len(at) > 0:
					c.open(s, Way{Kind: "Gateway", Name: said, Through: through, Ports: ports, Addresses: at, Hosts: r.Spec.Hostnames, Scope: scopeOf(at)})
				case published:
					c.doubt(s, "Gateway "+through+" only has an address inside the cluster, and something may lead to that")
				default:
					c.doubt(s, "Gateway "+through+" has no address yet")
				}
			}
		}
	}
}
