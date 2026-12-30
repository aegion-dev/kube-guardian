package network

import (
	"slices"
	"strings"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	log "github.com/rs/zerolog/log"
)

func workloadOf(pod *api.PodPolicy) (kind, name string) {
	if pod.WorkloadKind == "" || pod.WorkloadName == "" {
		return "Pod", pod.PodName
	}
	return pod.WorkloadKind, pod.WorkloadName
}

// namesOf asks about a workload once, unless that failed. nil means nothing is
// known of it.
func (s *PolicyService) namesOf(pod *api.PodPolicy) (*KnownNames, error) {
	kind, name := workloadOf(pod)
	key := pod.Namespace + "/" + kind + "/" + name
	if known, ok := s.known[key]; ok {
		return known, nil
	}
	profile, _, err := api.GetProfile(pod.Namespace, kind, name)
	if err != nil {
		return nil, err
	}
	var known *KnownNames
	if profile != nil && profile.Network() != nil {
		k := KnownNamesOf(profile)
		known = &k
	}
	if s.known == nil {
		s.known = map[string]*KnownNames{}
	}
	s.known[key] = known
	return known, nil
}

// UseNames sets the DNS names that Cilium policies are to have in place of the
// addresses they led to.
func (s *PolicyService) UseNames(names []string) { s.names = names }

// maxOffered names are listed for a policy.
const maxOffered = 20

// applyNames puts the wanted names into the policy, and says which could be used
// and why others were not. It reports whether it changed anything.
func (s *PolicyService) applyNames(p *CiliumNetworkPolicy, c *PolicyComments, pod *api.PodPolicy) bool {
	if p.Spec == nil {
		return false
	}
	ref := pod.Namespace + "/" + pod.PodName
	known, err := s.namesOf(pod)
	if err != nil || known == nil {
		if len(s.names) > 0 {
			log.Warn().Err(err).Msgf("Pod %s: cannot read which DNS names it looked up, so its policy keeps the addresses", ref)
		}
		return false
	}
	offers, dns := OfferNames(p, c, *known)
	if len(s.names) == 0 {
		if len(offers) > 0 && dns {
			log.Info().Msgf("Pod %s: names it looked up can take the place of addresses. Pass the ones you know to --dns-names: %s%s", ref, listOffers(offers), missed(known))
		}
		return false
	}
	if len(offers) > 0 && !dns {
		log.Warn().Msgf("Pod %s: its policy has no rule for the cluster's DNS server, so Cilium could not learn where a name leads. It keeps the addresses", ref)
		return false
	}
	used := UseNames(p, c, *known, s.names)
	for _, n := range s.names {
		if !slices.Contains(used, NormaliseName(n)) {
			log.Warn().Msgf("Pod %s: %q is not used: no address in its policy is known to go with it", ref, n)
		}
	}
	if len(used) == 0 {
		return false
	}
	log.Info().Msgf("Pod %s: names in place of addresses: %s", ref, strings.Join(used, ", "))
	if !known.Complete {
		log.Warn().Msgf("Pod %s: some lookups were missed, so other names may have led to these addresses too", ref)
	}
	return true
}

func missed(known *KnownNames) string {
	if known.Complete {
		return ""
	}
	return ". Some lookups were missed, so there may be others"
}

func listOffers(offers []NameOffer) string {
	var out []string
	for i, o := range offers {
		if i == maxOffered {
			out = append(out, "and more")
			break
		}
		to := firstFew(o.Addresses)
		if !o.Sole {
			to += ", as did other names"
		}
		out = append(out, o.Name+" (led to "+to+")")
	}
	return strings.Join(out, ", ")
}
