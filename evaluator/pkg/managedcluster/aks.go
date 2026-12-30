package managedcluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// AKS reads one cluster and where its logs go, for which Reader on the cluster
// is enough. It signs in with a workload identity.
type AKS struct {
	// ResourceID is /subscriptions/…/managedClusters/<name>.
	ResourceID string
	// Getenv is os.Getenv, except in tests; so is BaseURL.
	Getenv  func(string) string
	BaseURL string
}

var aksID = regexp.MustCompile(`(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/?#%]+/providers/Microsoft\.ContainerService/managedClusters/([^/?#%]+)$`)

func (a *AKS) Provider() string { return "AKS" }
func (a *AKS) Cluster() string {
	if m := aksID.FindStringSubmatch(a.ResourceID); m != nil {
		return m[1]
	}
	return ""
}

type aksCluster struct {
	Properties *struct {
		Version              string `json:"currentKubernetesVersion"`
		DisableLocalAccounts bool   `json:"disableLocalAccounts"`
		APIServer            struct {
			Ranges  []string `json:"authorizedIPRanges"`
			Private bool     `json:"enablePrivateCluster"`
		} `json:"apiServerAccessProfile"`
		Network struct {
			Plugin string `json:"networkPlugin"`
			Policy string `json:"networkPolicy"`
		} `json:"networkProfile"`
		Security struct {
			KMS struct {
				Enabled bool `json:"enabled"`
			} `json:"azureKeyVaultKms"`
			Objects struct {
				Infrastructure string `json:"infrastructureEncryption"`
			} `json:"kubernetesResourceObjectEncryptionProfile"`
		} `json:"securityProfile"`
		Pools []struct {
			Name     string `json:"name"`
			PublicIP bool   `json:"enableNodePublicIP"`
		} `json:"agentPoolProfiles"`
	} `json:"properties"`
}

type aksDiagnostics struct {
	Value []struct {
		Properties struct {
			Logs []struct {
				Category string `json:"category"`
				Group    string `json:"categoryGroup"`
				Enabled  bool   `json:"enabled"`
			} `json:"logs"`
		} `json:"properties"`
	} `json:"value"`
}

// The API of each Azure cloud, by the host that signs in to it.
var armHosts = map[string]string{
	"login.microsoftonline.com":        "https://management.azure.com",
	"login.chinacloudapi.cn":           "https://management.chinacloudapi.cn",
	"login.microsoftonline.us":         "https://management.usgovcloudapi.net",
	"login.partner.microsoftonline.cn": "https://management.chinacloudapi.cn",
}

func (a *AKS) Read(ctx context.Context) (Checks, error) {
	base, token, err := a.signIn(ctx)
	if err != nil {
		return nil, fmt.Errorf("signing in to Azure: %w", err)
	}
	var c aksCluster
	if err := getJSON(ctx, http.DefaultClient, base+a.ResourceID+"?api-version=2026-08-01", token, &c); err != nil {
		return nil, err
	}
	if c.Properties == nil {
		return nil, errors.New("AKS sent no cluster")
	}
	out := judgeAKS(&c)
	var d aksDiagnostics
	err = getJSON(ctx, http.DefaultClient, base+a.ResourceID+"/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview", token, &d)
	out[auditLog] = aksAudit(&d, err)
	return out, nil
}

func (a *AKS) signIn(ctx context.Context) (base, token string, err error) {
	env := a.Getenv
	if env == nil {
		env = os.Getenv
	}
	client, tenant, file := env("AZURE_CLIENT_ID"), env("AZURE_TENANT_ID"), env("AZURE_FEDERATED_TOKEN_FILE")
	if client == "" || tenant == "" || file == "" {
		return "", "", errors.New("the pod has no workload identity: annotate the evaluator's ServiceAccount and label its pod")
	}
	authority := env("AZURE_AUTHORITY_HOST")
	if authority == "" {
		authority = "https://login.microsoftonline.com"
	}
	u, err := url.Parse(authority)
	if err != nil {
		return "", "", err
	}
	arm := armHosts[u.Host]
	base = a.BaseURL
	if base == "" {
		base = arm
	}
	if base == "" {
		return "", "", fmt.Errorf("%s is not an Azure cloud kguardian knows", u.Host)
	}
	if arm == "" {
		arm = base
	}
	// Read each time: it is replaced about every hour.
	assertion, err := os.ReadFile(file) // #nosec G304 -- set by the workload identity webhook
	if err != nil {
		return "", "", err
	}
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {client},
		"scope":                 {arm + "/.default"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {strings.TrimSpace(string(assertion))},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(authority, "/")+"/"+url.PathEscape(tenant)+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var t struct {
		AccessToken string `json:"access_token"`
	}
	if err := do(http.DefaultClient, req, &t); err != nil {
		return "", "", err
	}
	if t.AccessToken == "" {
		return "", "", errors.New("Azure sent no token") //nolint:staticcheck // a name
	}
	return base, t.AccessToken, nil
}

func judgeAKS(c *aksCluster) Checks {
	p := c.Properties
	out := Checks{}
	switch {
	case p.APIServer.Private:
		out[apiEndpoint] = pass("the endpoint is private")
	case len(p.APIServer.Ranges) == 0:
		out[apiEndpoint] = fail("the endpoint is public and not limited to any addresses")
	default:
		out[apiEndpoint] = reachable(p.APIServer.Ranges)
	}
	out[sharedCredentials] = fail("local accounts are on: whoever may fetch the admin credential is an administrator that no log can name")
	if p.DisableLocalAccounts {
		out[sharedCredentials] = pass("local accounts are off")
	}
	switch {
	case p.Security.KMS.Enabled:
		out[encryption] = pass("encrypted with a key in your Key Vault")
	case strings.EqualFold(p.Security.Objects.Infrastructure, "Enabled"):
		out[encryption] = pass("encrypted with a key that Azure manages")
	case !before137(p.Version):
		out[encryption] = unknown("no encryption is set. AKS encrypts clusters created with Kubernetes 1.37 or later anyway, but may not do so for older ones that were upgraded")
	default:
		out[encryption] = fail("neither a Key Vault key nor encryption of Kubernetes objects is set: only Azure's disks are encrypted")
	}
	switch policy := strings.ToLower(p.Network.Policy); {
	case policy != "" && policy != "none":
		out[networkPolicies] = pass("by %s", policy)
	case strings.EqualFold(p.Network.Plugin, "none"):
		out[networkPolicies] = unknown("the cluster has a network plugin of its own, which AKS knows nothing about")
	default:
		out[networkPolicies] = fail("no network policy engine is set, so AKS ignores NetworkPolicies")
	}
	var public []string
	for _, n := range p.Pools {
		if n.PublicIP {
			public = append(public, n.Name)
		}
	}
	switch {
	case len(public) > 0:
		out[privateNodes] = fail("node pools whose nodes have public addresses: %s", names(public))
	case len(p.Pools) > 0:
		out[privateNodes] = pass("in every node pool")
	}
	return out
}

func before137(version string) bool {
	minor, err := minorOf(version)
	return err == nil && minor < 37
}

func aksAudit(d *aksDiagnostics, err error) Result {
	if err != nil {
		return unknown("the diagnostic settings could not be read: %v", err)
	}
	changes := false
	for _, v := range d.Value {
		for _, l := range v.Properties.Logs {
			if !l.Enabled {
				continue
			}
			switch category, group := strings.ToLower(l.Category), strings.ToLower(l.Group); {
			case category == "kube-audit" || group == "alllogs" || group == "audit":
				return pass("a diagnostic setting sends the audit log on")
			case category == "kube-audit-admin":
				changes = true
			}
		}
	}
	if changes {
		return pass("a diagnostic setting sends the audit log on, without requests that only read")
	}
	return fail("no diagnostic setting sends the audit log anywhere")
}

const maxAnswer = 8 << 20

func getJSON(ctx context.Context, c *http.Client, u, token string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return do(c, req, into)
}

func do(c *http.Client, req *http.Request, into any) error {
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return err
	}
	if len(body) > maxAnswer {
		return fmt.Errorf("the answer of %s is too long", req.URL.Host)
	}
	if resp.StatusCode != http.StatusOK {
		// One line: Google's and Azure's errors are JSON over many.
		said := string(bytes.Join(bytes.Fields(body[:min(len(body), 400)]), []byte(" ")))
		return fmt.Errorf("%s returned %d: %s", req.URL.Host, resp.StatusCode, said)
	}
	return json.Unmarshal(body, into)
}
