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
	Allowed  *struct {
		Namespaces *struct {
			From *string `json:"from"`
		} `json:"namespaces"`
	} `json:"allowedRoutes"`
}

// admits reports whether routes of a namespace may attach. A selector is taken
// to allow it.
func (l listener) admits(route, gateway string) bool {
	from := "Same"
	if l.Allowed != nil && l.Allowed.Namespaces != nil {
		from = or(l.Allowed.Namespaces.From, "Same")
	}
	return from == "All" || from == "Selector" || (from == "Same" && route == gateway)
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

// covers reports whether a status is about this parent. Some controllers write
// one status per listener for a route that names none, or leave out the port.
func (p parent) covers(s parent) bool {
	return p.group == s.group && p.kind == s.kind && p.namespace == s.namespace && p.name == s.name &&
		(p.section == "" || s.section == "" || p.section == s.section) && (p.port == 0 || s.port == 0 || p.port == s.port)
}

// answer is what the Gateway's own controller says of a route.
type answer struct {
	accepted, refused bool
	// resolved: it could resolve every backend.
	resolved bool
	// sections are the listeners that took it in, when it says which.
	sections []string
}

// answer reads the status of the current controller only: a route keeps the
// status of one that no longer serves it.
func (r *route) answer(p parent, controller string) (a answer) {
	for _, s := range r.Status.Parents {
		said := s.Ref.in(r.Namespace)
		if controller == "" || s.Controller != controller || !p.covers(said) {
			continue
		}
		for _, c := range s.Conditions {
			switch {
			case c.Type == "Accepted" && c.Status == metav1.ConditionTrue:
				a.accepted = true
				a.sections = append(a.sections, said.section)
			case c.Type == "Accepted" && c.Status == metav1.ConditionFalse && c.ObservedGeneration >= r.Generation:
				// A refusal of what the route was before is no answer.
				a.refused = true
			case c.Type == "ResolvedRefs" && c.Status == metav1.ConditionTrue:
				a.resolved = true
			}
		}
	}
	return a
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
			g := byName[key(p.namespace, p.name)]
			direct := p.kind == "Gateway" && p.group == gatewayGroup
			if direct && g == nil {
				continue // nothing serves it
			}
			var said answer
			if direct {
				if said = r.answer(p, controllers[g.Spec.Class]); said.refused && !said.accepted {
					continue
				}
			}
			if others && !slices.Contains(c.unread, "routes to backends that are not Services") {
				c.unread = append(c.unread, "routes to backends that are not Services")
			}
			if !direct {
				for _, s := range services {
					c.doubt(s, name+" sends to it through a "+p.kind+", which kguardian does not read")
				}
				continue
			}
			through := key(g.Namespace, g.Name)
			if !said.accepted {
				for _, s := range services {
					c.doubt(s, name+" sends to it, but the controller of Gateway "+through+" has not answered that yet")
				}
				continue
			}
			var at []string
			for _, a := range g.Status.Addresses {
				at = append(at, a.Value)
			}
			published := len(at) > 0
			at = c.outer(at)
			var ports []string
			for _, l := range g.Spec.Listeners {
				if (p.section != "" && p.section != l.Name) || (p.port != 0 && p.port != l.Port) || !slices.Contains(protocols[r.Kind], l.Protocol) ||
					!l.admits(r.Namespace, g.Namespace) || (!slices.Contains(said.sections, "") && !slices.Contains(said.sections, l.Name)) {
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
				full := name
				if ns != r.Namespace {
					full = r.Kind + "/" + key(r.Namespace, r.Name)
				}
				switch {
				case ns != r.Namespace && !said.resolved:
					c.doubt(s, full+" sends to it from another namespace, and that may not be allowed")
				case len(at) > 0:
					c.open(s, Way{Kind: "Gateway", Name: full, Through: through, Ports: ports, Addresses: at, Hosts: r.Spec.Hostnames, Scope: scopeOf(at)})
				case published:
					c.doubt(s, "Gateway "+through+" only has an address inside the cluster, and something may lead to that")
				default:
					c.doubt(s, "Gateway "+through+" has no address yet")
				}
			}
		}
	}
}
