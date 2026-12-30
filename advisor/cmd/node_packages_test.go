package cmd

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
)

const nodePackagesBody = `{"nodes":[
{"name":"n1","os":{"id":"debian","version":"12","name":"Debian 12"},"kernel":"6.1","source":"dpkg","complete":true,"packages":88,"notCompared":0,"counts":{"critical":1,"high":2,"medium":3,"low":4,"unknown":5,"kev":6}},
{"name":"n2","os":{"id":"bottlerocket"},"kernel":"6.1","complete":false,"reason":"no package list","packages":2,"notCompared":0,"counts":null}]}`

const nodeDetailBody = `{"name":"n1","os":{"name":"Debian 12"},"kernel":"6.1","complete":true,"packages":88,"notCompared":2,"counts":{"critical":1},
"findings":[{"id":"CVE-1","package":"=cmd","version":"1","fixedVersion":"2","severity":"critical","kev":true,"epss":0.5}],"totalFindings":9,"notComparedPackages":["a 1","b 2"]}`

func runNodePackages(t *testing.T, status int, body string, f func(out, errOut io.Writer) error) (string, string, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	orig := api.BrokerBaseURL
	api.BrokerBaseURL = srv.URL
	defer func() { api.BrokerBaseURL = orig; srv.Close() }()
	var out, errOut bytes.Buffer
	err := f(&out, &errOut)
	return out.String(), errOut.String(), err
}

func TestNodePackagesNamesAKernelThatDoesNotRun(t *testing.T) {
	body := `{"nodes":[{"name":"n1","complete":true,"kernel":"6.1.0-9","newerKernel":"6.1.0-28"},{"name":"n2","complete":true,"newerKernel":null}]}`
	_, warn, err := runNodePackages(t, 200, body, func(o, e io.Writer) error { return nodePackages("table", o, e) })
	if err != nil || !strings.Contains(warn, "n1: kernel 6.1.0-28 is installed but not running") || strings.Contains(warn, "n2: kernel") {
		t.Fatalf("%v %s", err, warn)
	}
}

func TestNodePackages(t *testing.T) {
	list := func(o, e io.Writer) error { return nodePackages("table", o, e) }
	out, warn, err := runNodePackages(t, 200, nodePackagesBody, list)
	if err != nil {
		t.Fatal(err)
	}
	// A node that was not compared must not look clean.
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "n2") && (!strings.Contains(l, "?") || !strings.Contains(l, "partial")) {
			t.Fatal(l)
		}
	}
	if !strings.Contains(warn, "1 of 2 nodes") || !strings.Contains(warn, "no package list") {
		t.Fatal(warn)
	}
	_, warn, err = runNodePackages(t, 200, `{"nodes":[]}`, list)
	if err != nil || !strings.Contains(warn, "nodeCatalog.nodePackages") {
		t.Fatalf("%v %s", err, warn)
	}
	if _, _, err = runNodePackages(t, 404, "", list); err == nil {
		t.Fatal("an old broker must be an error")
	}
}

func TestNodePackageDetail(t *testing.T) {
	show := func(output string) func(o, e io.Writer) error {
		return func(o, e io.Writer) error { return nodePackageDetail("n1", output, o, e) }
	}
	out, warn, err := runNodePackages(t, 200, nodeDetailBody, show("table"))
	if err != nil || !strings.Contains(out, "CVE-1") || !strings.Contains(out, "0.500") {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(warn, "9 findings; only the 1") || !strings.Contains(warn, "2 packages could not") {
		t.Fatal(warn)
	}
	out, _, err = runNodePackages(t, 200, nodeDetailBody, show("csv"))
	if err != nil || strings.Contains(out, ",=cmd") || strings.Count(out, "\n") != 2 {
		t.Fatalf("%v\n%s", err, out)
	}
	_, warn, err = runNodePackages(t, 200, strings.Replace(nodeDetailBody, `{"critical":1}`, "null", 1), show("table"))
	if err != nil || !strings.Contains(warn, "not compared with") {
		t.Fatalf("%v %s", err, warn)
	}
	if _, _, err = runNodePackages(t, 404, "", show("table")); err == nil {
		t.Fatal("an unknown node must be an error")
	}
}
