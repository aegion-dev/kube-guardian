// Package rbacinventory reports what the ServiceAccounts in use are allowed
// to do. Each pass lists the cluster's RBAC objects, resolves the roles bound
// to every ServiceAccount a pod runs as, and posts them to the broker's
// POST /rbac/spec, where the workload profile analyses them.
//
// It reads Roles, ClusterRoles and their bindings with `list` only, and
// changes nothing in the cluster.
package rbacinventory

import (
	"sort"

	rbacv1 "k8s.io/api/rbac/v1"
)

// ServiceAccount identifies one ServiceAccount.
type ServiceAccount struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// Post is the POST /rbac/spec body.
type Post struct {
	ServiceAccount ServiceAccount `json:"serviceAccount"`
	BoundRoles     []BoundRole    `json:"boundRoles"`
	// Truncated: some grants were left out to fit the request.
	Truncated bool `json:"truncated,omitempty"`
}

// BoundRole is one role a binding grants to the ServiceAccount.
type BoundRole struct {
	Kind        string `json:"kind"` // "role" | "clusterRole"
	Role        string `json:"role"`
	Binding     string `json:"binding"`
	ClusterWide bool   `json:"clusterWide"`
	Rules       []Rule `json:"rules"`
}

// Rule is a PolicyRule with the broker's field names. rbacv1.PolicyRule
// cannot be sent as it is: it spells nonResourceURLs differently, and the
// broker would ignore the field.
type Rule struct {
	APIGroups       []string `json:"apiGroups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	Verbs           []string `json:"verbs,omitempty"`
	ResourceNames   []string `json:"resourceNames,omitempty"`
	NonResourceURLs []string `json:"nonResourceUrls,omitempty"`
}

// Snapshot is the cluster's RBAC objects at one pass.
type Snapshot struct {
	Roles               []rbacv1.Role
	ClusterRoles        []rbacv1.ClusterRole
	RoleBindings        []rbacv1.RoleBinding
	ClusterRoleBindings []rbacv1.ClusterRoleBinding
}

type roleKey struct{ namespace, name string } // namespace "" = ClusterRole

// grant is one binding with its role resolved.
type grant struct {
	namespace string // the binding's; "" = ClusterRoleBinding
	role      BoundRole
}

// Resolver answers which roles are bound to a ServiceAccount.
type Resolver struct {
	// bySubject maps a user or group name to its grants. A ServiceAccount
	// subject is stored under its user name, which is what it authenticates as.
	bySubject map[string][]grant
}

func userName(sa ServiceAccount) string {
	return "system:serviceaccount:" + sa.Namespace + ":" + sa.Name
}

const (
	userPrefix  = "u/"
	groupPrefix = "g/"
)

// NewResolver indexes a snapshot by subject.
func NewResolver(s Snapshot) *Resolver {
	rules := make(map[roleKey][]Rule, len(s.Roles)+len(s.ClusterRoles))
	for _, r := range s.Roles {
		rules[roleKey{r.Namespace, r.Name}] = convert(r.Rules)
	}
	for _, r := range s.ClusterRoles {
		rules[roleKey{"", r.Name}] = convert(r.Rules)
	}

	res := &Resolver{bySubject: map[string][]grant{}}
	add := func(namespace, name string, ref rbacv1.RoleRef, subjects []rbacv1.Subject) {
		role := BoundRole{Role: ref.Name, Binding: name, ClusterWide: namespace == ""}
		key := roleKey{"", ref.Name}
		switch ref.Kind {
		case "ClusterRole":
			role.Kind = "clusterRole"
		case "Role":
			role.Kind = "role"
			key.namespace = namespace
		default:
			return
		}
		var ok bool
		// A binding to a role that does not exist grants nothing.
		if role.Rules, ok = rules[key]; !ok {
			return
		}
		seen := map[string]bool{}
		for _, sub := range subjects {
			var k string
			switch sub.Kind {
			case rbacv1.ServiceAccountKind:
				// The authorizer reads a missing namespace as the binding's.
				ns := sub.Namespace
				if ns == "" {
					ns = namespace
				}
				if ns != "" {
					k = userPrefix + userName(ServiceAccount{ns, sub.Name})
				}
			case rbacv1.UserKind:
				k = userPrefix + sub.Name
			case rbacv1.GroupKind:
				k = groupPrefix + sub.Name
			}
			if k != "" && !seen[k] {
				seen[k] = true
				res.bySubject[k] = append(res.bySubject[k], grant{namespace, role})
			}
		}
	}
	for _, b := range s.ClusterRoleBindings {
		add("", b.Name, b.RoleRef, b.Subjects)
	}
	for _, b := range s.RoleBindings {
		add(b.Namespace, b.Name, b.RoleRef, b.Subjects)
	}
	return res
}

// For returns the roles bound to sa, directly or through a group every
// ServiceAccount belongs to. Cluster-wide grants come first, so they are the
// last to go if the broker has to truncate; the order is stable, so an
// unchanged ServiceAccount posts an identical body.
func (r *Resolver) For(sa ServiceAccount) Post {
	type id struct {
		namespace, binding string
	}
	seen := map[id]bool{}
	var grants []grant
	for _, k := range []string{
		userPrefix + userName(sa),
		groupPrefix + "system:serviceaccounts",
		groupPrefix + "system:serviceaccounts:" + sa.Namespace,
		groupPrefix + "system:authenticated",
	} {
		for _, g := range r.bySubject[k] {
			// One binding can name the ServiceAccount more than one way.
			i := id{g.namespace, g.role.Binding}
			if !seen[i] {
				seen[i] = true
				grants = append(grants, g)
			}
		}
	}
	// "" (cluster-wide) sorts first.
	sort.Slice(grants, func(i, j int) bool {
		a, b := grants[i], grants[j]
		if a.namespace != b.namespace {
			return a.namespace < b.namespace
		}
		return a.role.Binding < b.role.Binding
	})
	post := Post{ServiceAccount: sa, BoundRoles: make([]BoundRole, 0, len(grants))}
	for _, g := range grants {
		role := g.role
		// A RoleBinding elsewhere grants access to that namespace, not the
		// ServiceAccount's own: name it, so the finding says where.
		if g.namespace != "" && g.namespace != sa.Namespace {
			role.Binding = g.namespace + "/" + role.Binding
		}
		post.BoundRoles = append(post.BoundRoles, role)
	}
	return post
}

func convert(in []rbacv1.PolicyRule) []Rule {
	out := make([]Rule, 0, len(in))
	for _, r := range in {
		out = append(out, Rule{
			APIGroups:       r.APIGroups,
			Resources:       r.Resources,
			Verbs:           r.Verbs,
			ResourceNames:   r.ResourceNames,
			NonResourceURLs: r.NonResourceURLs,
		})
	}
	return out
}
