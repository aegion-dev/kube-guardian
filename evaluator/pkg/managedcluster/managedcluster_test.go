package managedcluster

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/sirupsen/logrus"
	"golang.org/x/oauth2"
)

// serve answers paths with JSON and fails the test on any other.
func serve(t *testing.T, answers map[string]string, check func(*http.Request)) string {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if check != nil {
			check(r)
		}
		a, ok := answers[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "{\n  \"error\": \"no\"\n}")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, a)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

// statuses is what each check says, without why.
func statuses(c Checks) map[string]string {
	out := map[string]string{}
	for k, v := range c {
		out[k] = v.Status
		if v.Detail == "" {
			out[k] += " without a reason"
		}
	}
	return out
}

func expect(t *testing.T, got Checks, want map[string]string) {
	t.Helper()
	if s := statuses(got); !reflect.DeepEqual(s, want) {
		t.Errorf("got %v\nwant %v\nin full %v", s, want, got)
	}
}

func readEKS(t *testing.T, cluster string) Checks {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	url := serve(t, map[string]string{"/clusters/prod": `{"cluster":` + cluster + `}`}, func(r *http.Request) {
		if a := r.Header.Get("Authorization"); !strings.Contains(a, "/eu-west-1/eks/aws4_request") {
			t.Errorf("not signed for EKS in the region: %q", a)
		}
	})
	e := &EKS{Region: "eu-west-1", Name: "prod", Options: []func(*eks.Options){func(o *eks.Options) { o.BaseEndpoint = aws.String(url) }}}
	c, err := e.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEKS(t *testing.T) {
	expect(t, readEKS(t, `{"version":"1.33","resourcesVpcConfig":{"endpointPublicAccess":true,"endpointPrivateAccess":true,"publicAccessCidrs":["203.0.113.0/24"]},
		"logging":{"clusterLogging":[{"types":["api"],"enabled":false},{"types":["api","audit"],"enabled":true}]},
		"encryptionConfig":[{"resources":["secrets"],"provider":{"keyArn":"arn:aws:kms:x"}}]}`),
		map[string]string{apiEndpoint: "pass", auditLog: "pass", encryption: "pass"})
	expect(t, readEKS(t, `{"version":"1.27","resourcesVpcConfig":{"endpointPublicAccess":true,"publicAccessCidrs":["203.0.113.0/24","0.0.0.0/0"]},
		"logging":{"clusterLogging":[{"types":["audit"],"enabled":false}]}}`),
		map[string]string{apiEndpoint: "fail", auditLog: "fail", encryption: "fail"})
	// Private, and encrypted by EKS itself since 1.28.
	c := readEKS(t, `{"version":"1.28","resourcesVpcConfig":{"endpointPublicAccess":false},"logging":{}}`)
	expect(t, c, map[string]string{apiEndpoint: "pass", auditLog: "fail", encryption: "pass"})
	if !strings.Contains(c[encryption].Detail, "AWS owns") {
		t.Error(c[encryption].Detail)
	}
	expect(t, readEKS(t, `{"resourcesVpcConfig":{"endpointPublicAccess":true}}`),
		map[string]string{apiEndpoint: "fail", auditLog: "unknown", encryption: "unknown"})
	if c := readEKS(t, `{"version":"1.33","outpostConfig":{"outpostArns":["x"],"controlPlaneInstanceType":"m5.large"}}`); c[encryption].Status != "fail" {
		t.Error(c)
	}
	expect(t, readEKS(t, `{"version":"2.0"}`),
		map[string]string{apiEndpoint: "unknown", auditLog: "unknown", encryption: "unknown"})
}

func readGKE(t *testing.T, cluster string) Checks {
	t.Helper()
	url := serve(t, map[string]string{"/v1/projects/p/locations/europe-west1/clusters/prod": cluster}, func(r *http.Request) {
		if a := r.Header.Get("Authorization"); a != "Bearer tok" {
			t.Errorf("authorization %q", a)
		}
	})
	g := &GKE{Project: "p", Location: "europe-west1", Name: "prod", BaseURL: url, Tokens: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"})}
	c, err := g.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestGKE(t *testing.T) {
	good := readGKE(t, `{"name":"prod","masterAuth":{"clusterCaCertificate":"x"},
		"controlPlaneEndpointsConfig":{"ipEndpointsConfig":{"enabled":true,"enablePublicEndpoint":true,"authorizedNetworksConfig":{"enabled":true,"cidrBlocks":[{"cidrBlock":"203.0.113.7/32"}],"gcpPublicCidrsAccessEnabled":false}},"dnsEndpointConfig":{"allowExternalTraffic":true}},
		"databaseEncryption":{"state":"ENCRYPTED","currentState":"CURRENT_STATE_ENCRYPTED"},
		"networkConfig":{"datapathProvider":"ADVANCED_DATAPATH","defaultEnablePrivateNodes":true},
		"nodePools":[{"name":"a","config":{"workloadMetadataConfig":{"mode":"GKE_METADATA"}}}]}`)
	expect(t, good, map[string]string{apiEndpoint: "pass", encryption: "pass", networkPolicies: "pass", auditLog: "pass",
		authorization: "pass", sharedCredentials: "pass", privateNodes: "pass", nodeIdentity: "pass"})
	if d := good[apiEndpoint].Detail; !strings.Contains(d, "1 range") || !strings.Contains(d, "DNS endpoint") {
		t.Error(d)
	}
	bad := readGKE(t, `{"legacyAbac":{"enabled":true},"masterAuth":{"clientCertificate":"x","clientKey":"PRIVATE"},
		"controlPlaneEndpointsConfig":{"ipEndpointsConfig":{"enabled":true,"enablePublicEndpoint":true}},
		"databaseEncryption":{"state":"DECRYPTED","currentState":"CURRENT_STATE_DECRYPTED"},
		"networkConfig":{"defaultEnablePrivateNodes":true},
		"nodePools":[{"name":"a","networkConfig":{"enablePrivateNodes":false}},{"name":"b","config":{"workloadMetadataConfig":{"mode":"GCE_METADATA"}}}]}`)
	expect(t, bad, map[string]string{apiEndpoint: "fail", encryption: "fail", networkPolicies: "fail", auditLog: "pass",
		authorization: "fail", sharedCredentials: "fail", privateNodes: "fail", nodeIdentity: "fail"})
	if d := bad[privateNodes].Detail; !strings.HasSuffix(d, ": a") {
		t.Error(d)
	}
	if d := bad[nodeIdentity].Detail; !strings.HasSuffix(d, ": a, b") {
		t.Error(d)
	}
	if all, _ := json.Marshal(bad); strings.Contains(string(all), "PRIVATE") {
		t.Error("the client key got out")
	}
	// What was not sent is not good.
	expect(t, readGKE(t, `{"networkConfig":{"datapathProvider":"MIGRATE_TO_ADVANCED_DATAPATH"}}`),
		map[string]string{apiEndpoint: "unknown", encryption: "unknown", networkPolicies: "unknown", auditLog: "pass",
			authorization: "pass", sharedCredentials: "unknown"})
	const limited = `"enabled":true,"enablePublicEndpoint":true,"authorizedNetworksConfig":{"enabled":true,"gcpPublicCidrsAccessEnabled":false,"cidrBlocks":[{"cidrBlock":"203.0.113.7/32"}]}`
	for _, in := range []struct{ ip, dns, want string }{
		{limited, ``, "pass"},
		{`"enabled":false`, ``, "pass"},
		{`"enabled":true,"enablePublicEndpoint":false`, ``, "pass"},
		// What was not sent.
		{`"enabled":true`, ``, "unknown"},
		{`"enablePublicEndpoint":true`, ``, "unknown"},
		{strings.Replace(limited, `"gcpPublicCidrsAccessEnabled":false,`, ``, 1), ``, "unknown"},
		{strings.Replace(limited, `Enabled":false`, `Enabled":true`, 1), ``, "fail"},
		{strings.Replace(limited, `203.0.113.7/32`, `128.0.0.0/1`, 1), ``, "fail"},
		{strings.Replace(limited, `203.0.113.7/32`, `nonsense`, 1), ``, "unknown"},
		{strings.Replace(limited, `Config":{"enabled":true`, `Config":{"enabled":false`, 1), ``, "fail"},
		{limited, `"allowExternalTraffic":true,"enableK8sTokensViaDns":true`, "unknown"},
		{`"enabled":false`, `"allowExternalTraffic":true,"enableK8sCertsViaDns":true`, "unknown"},
	} {
		c := readGKE(t, `{"controlPlaneEndpointsConfig":{"ipEndpointsConfig":{`+in.ip+`},"dnsEndpointConfig":{`+in.dns+`}}}`)
		if c[apiEndpoint].Status != in.want {
			t.Errorf("%v: %v", in, c[apiEndpoint])
		}
	}
	c := readGKE(t, `{"databaseEncryption":{"state":"ENCRYPTED","currentState":"CURRENT_STATE_ENCRYPTION_ERROR"},"autopilot":{"enabled":true},"nodePools":[{"name":"a"}]}`)
	if c[encryption].Status != "unknown" || c[nodeIdentity].Status != "pass" {
		t.Error(c)
	}
}

const aksPath = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/prod"

func readAKS(t *testing.T, cluster, diagnostics string) Checks {
	t.Helper()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("from-kubernetes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	answers := map[string]string{"/tenant/oauth2/v2.0/token": `{"access_token":"tok"}`, aksPath: cluster}
	if diagnostics != "" {
		answers[aksPath+"/providers/Microsoft.Insights/diagnosticSettings"] = diagnostics
	}
	url := serve(t, answers, func(r *http.Request) {
		if r.Method == http.MethodPost {
			if r.FormValue("client_assertion") != "from-kubernetes" || r.FormValue("client_id") != "client" {
				t.Errorf("sign-in sent %v", r.Form)
			}
		} else if a := r.Header.Get("Authorization"); a != "Bearer tok" || r.URL.Query().Get("api-version") == "" {
			t.Errorf("%s authorization %q", r.URL, a)
		}
	})
	env := map[string]string{"AZURE_CLIENT_ID": "client", "AZURE_TENANT_ID": "tenant", "AZURE_FEDERATED_TOKEN_FILE": file, "AZURE_AUTHORITY_HOST": url + "/"}
	a := &AKS{ResourceID: aksPath, BaseURL: url, Getenv: func(k string) string { return env[k] }}
	c, err := a.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAKS(t *testing.T) {
	logs := func(l string) string { return `{"value":[{"properties":{"logs":[` + l + `]}}]}` }
	expect(t, readAKS(t, `{"properties":{"disableLocalAccounts":true,"apiServerAccessProfile":{"enablePrivateCluster":true},
		"networkProfile":{"networkPlugin":"azure","networkPolicy":"cilium"},"securityProfile":{"azureKeyVaultKms":{"enabled":true}},
		"agentPoolProfiles":[{"name":"a","enableNodePublicIP":false}]}}`, logs(`{"category":"kube-audit","enabled":true}`)),
		map[string]string{apiEndpoint: "pass", sharedCredentials: "pass", encryption: "pass", networkPolicies: "pass", privateNodes: "pass", auditLog: "pass"})
	expect(t, readAKS(t, `{"properties":{"currentKubernetesVersion":"1.36.4","networkProfile":{"networkPlugin":"azure","networkPolicy":"none"},"agentPoolProfiles":[{"name":"a","enableNodePublicIP":true}]}}`,
		logs(`{"category":"kube-audit","enabled":false},{"category":"kube-apiserver","enabled":true}`)),
		map[string]string{apiEndpoint: "fail", sharedCredentials: "fail", encryption: "fail", networkPolicies: "fail", privateNodes: "fail", auditLog: "fail"})
	// Not allowed to read the diagnostic settings; a network plugin of its own.
	c := readAKS(t, `{"properties":{"apiServerAccessProfile":{"authorizedIPRanges":["203.0.113.7","203.0.113.0/24"]},"networkProfile":{"networkPlugin":"none"},
		"securityProfile":{"kubernetesResourceObjectEncryptionProfile":{"infrastructureEncryption":"Enabled"}}}}`, "")
	expect(t, c, map[string]string{apiEndpoint: "pass", sharedCredentials: "fail", encryption: "pass", networkPolicies: "unknown", auditLog: "unknown"})
	if d := c[auditLog].Detail; !strings.Contains(d, `returned 403: { "error": "no" }`) {
		t.Error(d)
	}
	for in, want := range map[string]string{
		`{"categoryGroup":"allLogs","enabled":true}`:     "pass",
		`{"categoryGroup":"audit","enabled":true}`:       "pass",
		`{"category":"kube-audit-admin","enabled":true}`: "pass",
		`{"categoryGroup":"allLogs","enabled":false}`:    "fail",
	} {
		if got := readAKS(t, `{"properties":{}}`, logs(in))[auditLog]; got.Status != want {
			t.Errorf("%s: %v", in, got)
		}
	}
	if c := readAKS(t, `{"properties":{"currentKubernetesVersion":"1.37.0"}}`, logs("")); c[encryption].Status != "unknown" {
		t.Error(c)
	}
	if _, err := (&AKS{ResourceID: aksPath, Getenv: func(string) string { return "" }}).Read(context.Background()); err == nil || !strings.Contains(err.Error(), "workload identity") {
		t.Error(err)
	}
}

func TestNewSource(t *testing.T) {
	source := func(kv ...string) (Source, error) {
		return NewSource(func(k string) string {
			for i := 0; i < len(kv); i += 2 {
				if kv[i] == strings.TrimPrefix(k, "MANAGED_CLUSTER_") {
					return kv[i+1]
				}
			}
			return ""
		})
	}
	for _, ok := range [][]string{
		{"PROVIDER", "eks", "REGION", "eu-west-1", "NAME", "prod"},
		{"PROVIDER", "gke", "PROJECT", "p", "REGION", "europe-west1", "NAME", "prod"},
		{"PROVIDER", "aks", "RESOURCE_ID", aksPath},
	} {
		if s, err := source(ok...); err != nil || s.Cluster() != "prod" {
			t.Errorf("%v: %v %v", ok, s, err)
		}
	}
	for _, bad := range [][]string{
		{"PROVIDER", "eks", "NAME", "prod"},
		{"PROVIDER", "gke", "REGION", "x", "NAME", "prod"},
		{"PROVIDER", "aks", "RESOURCE_ID", aksPath + "?x"},
		{"PROVIDER", "EKS", "REGION", "eu-west-1", "NAME", "prod"},
	} {
		if _, err := source(bad...); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}

type fixed struct {
	checks Checks
	err    error
}

func (f fixed) Provider() string                     { return "EKS" }
func (f fixed) Cluster() string                      { return "prod" }
func (f fixed) Read(context.Context) (Checks, error) { return f.checks, f.err }

// The broker's test reads this same file.
func TestPost(t *testing.T) {
	want, err := os.ReadFile("../../../test/fixtures/contracts/managed-cluster-post.json")
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	url := serve(t, map[string]string{"/cloud/cluster": "null"}, func(r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer rbac" {
			t.Error("no token")
		}
		got, _ = io.ReadAll(r.Body)
	})
	r := &Runner{BrokerURL: url + "/", Token: "rbac", Interval: time.Minute, Log: logrus.New(), HTTP: http.DefaultClient}
	r.Source = fixed{checks: Checks{apiEndpoint: fail("the endpoint is public and open to 0.0.0.0/0"), auditLog: pass("the audit log is sent to CloudWatch"), encryption: unknown("no KMS key is set")}}
	if err := r.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	var a, b any
	if json.Unmarshal(want, &a) != nil || json.Unmarshal(got, &b) != nil || !reflect.DeepEqual(a, b) {
		t.Errorf("sent %s\nwant %s", got, want)
	}
	// Nothing is sent when the provider does not answer.
	got, r.Source = nil, fixed{err: io.EOF}
	if err := r.Pass(context.Background()); err == nil || got != nil {
		t.Errorf("%v, sent %s", err, got)
	}
}
