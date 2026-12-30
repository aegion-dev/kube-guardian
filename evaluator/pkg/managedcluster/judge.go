// Package managedcluster asks the cloud provider how it runs this cluster's
// control plane, which nothing inside the cluster can see, and tells the broker
// what it found.
package managedcluster

import (
	"fmt"
	"net/netip"
	"strings"
)

// Result is what one check found: pass, fail or unknown.
type Result struct {
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Checks by id. The broker has the titles (broker/src/node_checks.rs). One that
// the provider's API does not answer is left out, which is never a pass.
type Checks map[string]Result

func pass(format string, a ...any) Result { return Result{"pass", fmt.Sprintf(format, a...)} }
func fail(format string, a ...any) Result { return Result{"fail", fmt.Sprintf(format, a...)} }
func unknown(format string, a ...any) Result {
	return Result{"unknown", fmt.Sprintf(format, a...)}
}

const (
	apiEndpoint       = "cloudApiEndpoint"
	sharedCredentials = "cloudSharedCredentials"
	networkPolicies   = "cloudNetworkPolicies"
	nodeIdentity      = "cloudNodeIdentity"
	privateNodes      = "cloudPrivateNodes"
	// Those of a control plane that runs on nodes, answered by the provider.
	auditLog      = "apiServerAuditLog"
	encryption    = "apiServerEncryption"
	authorization = "apiServerAuthorization"
)

// open returns the first range that covers much of the internet. 0.0.0.0/0 can
// also be written as two halves.
func open(ranges []string) (string, error) {
	for _, r := range ranges {
		r = strings.TrimSpace(r)
		// AKS takes single addresses too.
		if _, err := netip.ParseAddr(r); err == nil {
			continue
		}
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return "", fmt.Errorf("%q is not a range of addresses", r)
		}
		if p.Bits() < 8 {
			return r, nil
		}
	}
	return "", nil
}

// reachable judges a public endpoint by the ranges that may use it.
func reachable(ranges []string) Result {
	wide, err := open(ranges)
	switch {
	case err != nil:
		return unknown("the allowed ranges could not be read: %v", err)
	case wide != "":
		return fail("the endpoint is public and open to %s", wide)
	case len(ranges) == 1:
		return pass("the endpoint is public, for 1 range of addresses")
	}
	return pass("the endpoint is public, for %d ranges of addresses", len(ranges))
}

// names lists the first few.
func names(s []string) string {
	if len(s) > 5 {
		return fmt.Sprintf("%s and %d more", strings.Join(s[:5], ", "), len(s)-5)
	}
	return strings.Join(s, ", ")
}
