package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
)

const nodeChecksBody = `{"nodes":[{"name":"n1","components":["kubelet"],"updatedAt":"2026-12-28T00:00:00Z","stale":false}],"checks":[
{"id":"kubeletFiles","component":"kubelet","title":"Only root","status":"failing","pass":70,"fail":1,"unknown":0,"nodes":[{"node":"=n1","status":"fail","detail":"users other than root"}]},
{"id":"etcdPeerAuth","component":"etcd","title":"Members","status":"notSeen","pass":0,"fail":0,"unknown":0,"nodes":[]}]}`

func runNodes(t *testing.T, body, check, output string) (string, string, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/node/checks" {
			t.Errorf("path %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(body))
	}))
	orig := api.BrokerBaseURL
	api.BrokerBaseURL = srv.URL
	defer func() { api.BrokerBaseURL = orig; srv.Close() }()
	var out, errOut bytes.Buffer
	err := nodeChecks(check, output, &out, &errOut)
	return out.String(), errOut.String(), err
}

func TestNodeChecks(t *testing.T) {
	out, _, err := runNodes(t, nodeChecksBody, "", "table")
	if err != nil || !strings.Contains(out, "not seen") || !strings.Contains(out, "failing") {
		t.Fatalf("%v\n%s", err, out)
	}
	out, warn, err := runNodes(t, nodeChecksBody, "KUBELETFILES", "table")
	if err != nil || !strings.Contains(out, "users other than root") || !strings.Contains(warn, "71 nodes; only 1") {
		t.Fatalf("%v\n%s\n%s", err, out, warn)
	}
	if _, _, err = runNodes(t, nodeChecksBody, "nope", "table"); err == nil {
		t.Fatal("an unknown check must be an error")
	}
	out, _, err = runNodes(t, nodeChecksBody, "", "csv")
	if err != nil || strings.Contains(out, ",=n1") || strings.Count(out, "\n") != 3 {
		t.Fatalf("%v\n%s", err, out)
	}
	out, warn, err = runNodes(t, `{"nodes":[],"managedCluster":{"name":"EKS cluster prod","stale":true},"checks":[]}`, "", "table")
	if err != nil || warn != "" || !strings.Contains(out, "EKS cluster prod (not read") {
		t.Fatalf("%v\n%s\n%s", err, out, warn)
	}
	_, warn, err = runNodes(t, `{"nodes":[],"checks":[]}`, "", "table")
	if err != nil || !strings.Contains(warn, "controller.nodeChecks.enabled") {
		t.Fatalf("%v %s", err, warn)
	}
}
