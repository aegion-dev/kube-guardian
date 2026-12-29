package managedcluster

import (
	"context"
	"net/http"
	"net/url"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// GKE reads one cluster with container.clusters.get.
type GKE struct {
	Project, Location, Name string
	// For tests.
	BaseURL string
	Tokens  oauth2.TokenSource
}

func (g *GKE) Provider() string { return "GKE" }
func (g *GKE) Cluster() string  { return g.Name }

// gkeCluster is what is read of the answer. It also has a client key when
// client certificates are on: that field is not here on purpose.
type gkeCluster struct {
	Name       string `json:"name"`
	Autopilot  gkeOn  `json:"autopilot"`
	LegacyAbac gkeOn  `json:"legacyAbac"`
	MasterAuth *struct {
		Username          string `json:"username"`
		ClientCertificate string `json:"clientCertificate"`
	} `json:"masterAuth"`
	ControlPlaneEndpoints struct {
		IP *struct {
			Enabled      *bool                  `json:"enabled"`
			EnablePublic *bool                  `json:"enablePublicEndpoint"`
			Authorized   *gkeAuthorizedNetworks `json:"authorizedNetworksConfig"`
		} `json:"ipEndpointsConfig"`
		DNS struct {
			AllowExternal bool `json:"allowExternalTraffic"`
			Tokens        bool `json:"enableK8sTokensViaDns"`
			Certificates  bool `json:"enableK8sCertsViaDns"`
		} `json:"dnsEndpointConfig"`
	} `json:"controlPlaneEndpointsConfig"`
	DatabaseEncryption struct {
		State   string `json:"state"`
		Current string `json:"currentState"`
	} `json:"databaseEncryption"`
	NetworkPolicy gkeOn `json:"networkPolicy"`
	NetworkConfig struct {
		Datapath     string `json:"datapathProvider"`
		PrivateNodes *bool  `json:"defaultEnablePrivateNodes"`
	} `json:"networkConfig"`
	NodePools []struct {
		Name   string `json:"name"`
		Config struct {
			Metadata struct {
				Mode string `json:"mode"`
			} `json:"workloadMetadataConfig"`
		} `json:"config"`
		Network struct {
			PrivateNodes *bool `json:"enablePrivateNodes"`
		} `json:"networkConfig"`
	} `json:"nodePools"`
}

type gkeOn struct {
	Enabled bool `json:"enabled"`
}

type gkeAuthorizedNetworks struct {
	Enabled bool `json:"enabled"`
	Blocks  []struct {
		CIDR string `json:"cidrBlock"`
	} `json:"cidrBlocks"`
	GooglePublic *bool `json:"gcpPublicCidrsAccessEnabled"`
}

func (g *GKE) Read(ctx context.Context) (Checks, error) {
	tokens := g.Tokens
	if tokens == nil {
		var err error
		if tokens, err = google.DefaultTokenSource(ctx, "https://www.googleapis.com/auth/cloud-platform"); err != nil {
			return nil, err
		}
	}
	t, err := tokens.Token()
	if err != nil {
		return nil, err
	}
	base := g.BaseURL
	if base == "" {
		base = "https://container.googleapis.com"
	}
	u := base + "/v1/projects/" + url.PathEscape(g.Project) + "/locations/" + url.PathEscape(g.Location) + "/clusters/" + url.PathEscape(g.Name)
	var c gkeCluster
	if err := getJSON(ctx, http.DefaultClient, u, t.AccessToken, &c); err != nil {
		return nil, err
	}
	return judgeGKE(&c), nil
}

func judgeGKE(c *gkeCluster) Checks {
	out := Checks{
		apiEndpoint:     gkeEndpoint(c),
		encryption:      gkeEncryption(c),
		networkPolicies: gkePolicies(c),
		auditLog:        pass("Google records every change made through the API. Whether reads are recorded is a setting of the project, which is not read."),
		authorization:   pass("RBAC decides; legacy authorization is off"),
	}
	if c.LegacyAbac.Enabled {
		out[authorization] = fail("legacy authorization is on, which gives service accounts and nodes more than RBAC says")
	}
	switch a := c.MasterAuth; {
	case a == nil:
		out[sharedCredentials] = unknown("GKE did not send how callers sign in")
	case a.Username != "":
		out[sharedCredentials] = fail("a user name and password open the API")
	case a.ClientCertificate != "":
		out[sharedCredentials] = fail("GKE issued a client certificate that anyone who may read the cluster can use")
	default:
		out[sharedCredentials] = pass("no password and no client certificate was issued")
	}
	var public, metadata []string
	for _, p := range c.NodePools {
		private := p.Network.PrivateNodes
		if private == nil {
			private = c.NetworkConfig.PrivateNodes
		}
		if private == nil || !*private {
			public = append(public, p.Name)
		}
		if p.Config.Metadata.Mode != "GKE_METADATA" {
			metadata = append(metadata, p.Name)
		}
	}
	if len(c.NodePools) > 0 {
		out[privateNodes] = pass("in every node pool")
		if len(public) > 0 {
			out[privateNodes] = fail("node pools whose nodes have public addresses: %s", names(public))
		}
		out[nodeIdentity] = pass("in every node pool, except for pods on the node's own network")
		if len(metadata) > 0 && !c.Autopilot.Enabled {
			out[nodeIdentity] = fail("node pools where any pod can sign in to Google Cloud as the node: %s", names(metadata))
		}
	}
	return out
}

func gkeEndpoint(c *gkeCluster) Result {
	ip := c.ControlPlaneEndpoints.IP
	if ip == nil {
		return unknown("GKE did not send the endpoint's settings")
	}
	r := gkeAddresses(ip.Enabled, ip.EnablePublic, ip.Authorized)
	d := c.ControlPlaneEndpoints.DNS
	switch {
	case !d.AllowExternal || r.Status == "fail":
	case d.Tokens || d.Certificates:
		return unknown("the DNS endpoint is public and also takes Kubernetes tokens or certificates, so IAM may not be asked first")
	default:
		// Google asks for an IAM permission before anything reaches the API
		// server.
		r.Detail += "; the DNS endpoint lets in only callers with an IAM permission"
	}
	return r
}

// gkeAddresses judges access by address. What GKE did not send is not taken as
// off.
func gkeAddresses(enabled, public *bool, a *gkeAuthorizedNetworks) Result {
	switch {
	case enabled != nil && !*enabled:
		return pass("no access by address")
	case public != nil && !*public:
		return pass("no public address")
	case enabled == nil || public == nil:
		return unknown("GKE did not send whether the endpoint is public")
	case a == nil || !a.Enabled:
		return fail("the endpoint is public and not limited to any addresses")
	case a.GooglePublic == nil:
		return unknown("GKE did not send whether all of Google Cloud may use the public endpoint")
	case *a.GooglePublic:
		return fail("the endpoint is public and open to every address of Google Cloud, so to anyone with a machine there")
	}
	var ranges []string
	for _, b := range a.Blocks {
		ranges = append(ranges, b.CIDR)
	}
	return reachable(ranges)
}

func gkeEncryption(c *gkeCluster) Result {
	e := c.DatabaseEncryption
	switch e.Current {
	case "CURRENT_STATE_ENCRYPTED", "CURRENT_STATE_ALL_OBJECTS_ENCRYPTION_ENABLED":
		return pass("encrypted with a Cloud KMS key")
	case "CURRENT_STATE_DECRYPTED":
	case "", "CURRENT_STATE_UNSPECIFIED":
		switch e.State {
		case "ENCRYPTED", "ALL_OBJECTS_ENCRYPTION_ENABLED":
			return unknown("a Cloud KMS key is set, but GKE does not say whether it is in use")
		case "DECRYPTED":
		default:
			return unknown("GKE did not send whether secrets are encrypted")
		}
	default:
		return unknown("GKE says %s", e.Current)
	}
	return fail("no Cloud KMS key is set: only Google's disks are encrypted")
}

func gkePolicies(c *gkeCluster) Result {
	switch d := c.NetworkConfig.Datapath; {
	case d == "ADVANCED_DATAPATH":
		return pass("by Dataplane V2")
	case c.NetworkPolicy.Enabled:
		return pass("by Calico")
	case d == "MIGRATE_TO_ADVANCED_DATAPATH" || d == "MIGRATE_TO_LEGACY_DATAPATH":
		return unknown("the cluster is moving to another data plane")
	}
	return fail("neither Dataplane V2 nor GKE's network policy setting is on, so GKE ignores NetworkPolicies")
}
