package admissionimages

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// The policies compute the key from what a workload says; test/admission-images.sh
// checks them with the same file.
func TestKey(t *testing.T) {
	raw, err := os.ReadFile("../../../test/fixtures/contracts/admission-image-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Full, Key string }
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		t.Fatal(err, len(cases))
	}
	for _, c := range cases {
		if got := Key(c.Full); got != c.Key || !validKey.MatchString(got) {
			t.Errorf("%s: got %s", c.Full, got)
		}
	}
}

func TestBuild(t *testing.T) {
	a := &answer{Items: []image{
		{Digest: "sha256:" + hex, Refs: []string{"docker.io/library/a:1", "bad key:$"}, Scanned: true,
			Exploited: vulnerabilities{2, []string{"CVE-1", "CVE-2\n"}},
			Urgent:    vulnerabilities{9, []string{"CVE-1", "CVE-2", "CVE-3"}}, Secrets: []string{"private key"}},
		{Digest: "sha256:b", Refs: []string{"docker.io/library/a:1", "x/b:1"}, Scanned: true},
		{Digest: "sha256:c"},
	}}
	data, n, _ := build(a, maxData)
	bad := "exploitedVulnerabilities: CVE-1, CVE-2\nurgentVulnerabilities: 9, such as CVE-1, CVE-2, CVE-3\nimageSecrets: private key"
	want := map[string]string{
		"sha256." + hex: bad, "docker.io..library..a_.1": bad,
		"sha256.b": "ok", "x..b_.1": "ok", "sha256.c": "unscanned", "complete": "true",
	}
	if n != 3 || !same(data, want) {
		t.Fatalf("%d %q", n, data)
	}

	a.Truncated = true
	if data, _, _ := build(a, maxData); data[CompleteKey] != "" {
		t.Error("a truncated list says it is complete")
	}
	a.Truncated = false
	// Room for the first image and nothing else.
	limit := 0
	for n = 0; n < 1; limit++ {
		data, n, _ = build(a, limit)
	}
	if n != 1 || data[CompleteKey] != "" || data["sha256."+hex] != bad {
		t.Errorf("a full list: %d %q", n, data)
	}
}

func TestBuildWithCIScans(t *testing.T) {
	cve := func(id string) vulnerabilities { return vulnerabilities{1, []string{id}} }
	a := &answer{
		Items: []image{
			{Digest: "sha256:a", Refs: []string{"x/a:1"}, Scanned: true, Exploited: cve("CVE-1")},
			{Digest: "sha256:b", Refs: []string{"x/b:1"}, Scanned: true},
			{Digest: "sha256:c"},
		},
		CI: []image{
			{Digest: "sha256:a"},
			{Digest: "sha256:b", Exploited: cve("CVE-2")},
			{Digest: "sha256:d", Refs: []string{"x/a:1"}, Scanned: true},
		},
	}
	data, n, skipped := build(a, maxData)
	want := map[string]string{
		"sha256.a": "exploitedVulnerabilities: CVE-1", "x..a_.1": "exploitedVulnerabilities: CVE-1",
		"sha256.b": "exploitedVulnerabilities: CVE-2", "x..b_.1": "exploitedVulnerabilities: CVE-2",
		"sha256.c": "unscanned", "sha256.d": "unscanned", "complete": "true",
	}
	if n != 3 || skipped != 0 || !same(data, want) {
		t.Fatalf("a CI scan adds and never takes away: %d %d %q", n, skipped, data)
	}

	// However much CI posts, what kguardian found stays, and so does "complete".
	own, _, _ := build(&answer{Items: a.Items}, maxData)
	limit := 0
	for n = 0; n < len(a.Items); limit++ {
		_, n, _ = build(&answer{Items: a.Items}, limit)
	}
	for i := range 2000 {
		a.CI = append(a.CI, image{Digest: fmt.Sprintf("sha256:%064d", i), Urgent: cve("CVE-3")})
	}
	if data, n, skipped = build(a, limit-1); n != 3 || skipped < 2000 || !same(data, own) {
		t.Errorf("CI scans took the room of known images: %d %d %q", n, skipped, data)
	}
}

func TestPass(t *testing.T) {
	status, body, asked := 200, `{"items":[{"digest":"sha256:b","refs":[],"scanned":true}],"truncated":false}`, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.Header.Get("X-Kguardian-Component") + " " + r.Header.Get("Authorization") + " " + r.URL.String()
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, body)
	}))
	defer srv.Close()
	kc := fake.NewClientset(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kg", Name: "list", Labels: map[string]string{"a": "b"}}})
	log := logrus.New()
	log.SetOutput(io.Discard)
	r := &Runner{Client: kc, Namespace: "kg", Name: "list", BrokerURL: srv.URL + "/", Token: "t", CIScans: true, Log: log}
	get := func() *corev1.ConfigMap {
		cm, err := kc.CoreV1().ConfigMaps("kg").Get(context.Background(), "list", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return cm
	}

	if n, err := r.Pass(context.Background()); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if asked != "evaluator Bearer t /admission/images?ci_scans=true" {
		t.Error(asked)
	}
	if cm := get(); cm.Data["sha256.b"] != "ok" || cm.Labels["a"] != "b" {
		t.Errorf("%v", cm)
	}
	// Nothing changed: nothing written.
	kc.ClearActions()
	if _, err := r.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, a := range kc.Actions() {
		if a.GetVerb() != "get" {
			t.Errorf("unexpected %s", a.GetVerb())
		}
	}
	// Whatever goes wrong, the last list stays.
	for _, c := range []struct {
		status int
		body   string
	}{{500, "x"}, {401, "x"}, {200, "{}"}, {200, "<html>"}} {
		status, body = c.status, c.body
		if _, err := r.Pass(context.Background()); err == nil {
			t.Errorf("%v: no error", c)
		}
		if get().Data["sha256.b"] != "ok" {
			t.Errorf("%v: the list was changed", c)
		}
	}
	if s := describe(image{Secrets: []string{strings.Repeat("x", 5000)}}); len(s) > maxValue {
		t.Error("a value is not bounded")
	}
}
