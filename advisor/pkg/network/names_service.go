package network

import (
	"slices"
	"strings"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	log "github.com/rs/zerolog/log"
)

// namesSource is implemented by broker data that knows which names a pod's
// workload looked up. nil means nothing is known of the workload.
type namesSource interface {
	NamesOf(pod *api.PodDetail) (*KnownNames, error)
}

func (apiBrokerData) NamesOf(pod *api.PodDetail) (*KnownNames, error) {
	kind, name := pod.WorkloadKind, pod.WorkloadName
	if kind == "" || name == "" {
		kind, name = "Pod", pod.Name
	}
	profile, _, err := api.GetProfile(pod.Namespace, kind, name)
	if err != nil || profile == nil {
		return nil, err
	}
	known := KnownNamesOf(profile)
	return &known, nil
}

// UseNames sets the DNS names that Cilium policies are to have in place of the
// addresses they led to.
func (s *PolicyService) UseNames(names []string) { s.names = names }

// maxOffered names are listed for a policy.
const maxOffered = 20

// applyNames puts the wanted names into the policy, and says which could be used
// and why others were not.
func (s *PolicyService) applyNames(p *CiliumNetworkPolicy, c *PolicyComments, pod *api.PodDetail) {
	src, ok := s.data.(namesSource)
	if !ok || p.Spec == nil {
		return
	}
	ref := pod.Namespace + "/" + pod.Name
	known, err := src.NamesOf(pod)
	if err != nil || known == nil {
		if len(s.names) > 0 {
			log.Warn().Err(err).Msgf("Pod %s: cannot read which DNS names it looked up, so its policy keeps the addresses", ref)
		}
		return
	}
	offers, dns := OfferNames(p, c, *known)
	if len(s.names) == 0 {
		if len(offers) > 0 && dns {
			log.Info().Msgf("Pod %s: names it looked up can take the place of addresses. Pass the ones you know to --dns-names: %s", ref, listOffers(offers))
		}
		return
	}
	if len(offers) > 0 && !dns {
		log.Warn().Msgf("Pod %s: its policy has no rule for the cluster's DNS server, so Cilium could not learn where a name leads. It keeps the addresses", ref)
		return
	}
	used := UseNames(p, c, *known, s.names)
	for _, n := range s.names {
		if !slices.Contains(used, NormaliseName(n)) {
			log.Warn().Msgf("Pod %s: %q is not used: no address in its policy is known to go with it", ref, n)
		}
	}
	if len(used) == 0 {
		return
	}
	log.Info().Msgf("Pod %s: names in place of addresses: %s", ref, strings.Join(used, ", "))
	if !known.Complete {
		log.Warn().Msgf("Pod %s: some lookups were missed, so other names may have led to these addresses too", ref)
	}
}

func listOffers(offers []NameOffer) string {
	var out []string
	for i, o := range offers {
		if i == maxOffered {
			out = append(out, "and more")
			break
		}
		if o.Sole {
			out = append(out, o.Name)
		} else {
			out = append(out, o.Name+" (other names led there too)")
		}
	}
	return strings.Join(out, ", ")
}
