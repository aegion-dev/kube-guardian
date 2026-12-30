package configsecrets

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var repeated = regexp.MustCompile(`\{([^{}:]+):(\d+)\}`)

// expand writes {text:n} out as n characters of text, repeated: a credential
// spelled out in a file would set off secret scanners.
func expand(s string) string {
	return repeated.ReplaceAllStringFunc(s, func(m string) string {
		p := repeated.FindStringSubmatch(m)
		n, _ := strconv.Atoi(p[2])
		return strings.Repeat(p[1], n/len(p[1])+1)[:n]
	})
}

// The controller's test reads this same file.
func TestSharedCases(t *testing.T) {
	raw, err := os.ReadFile("../../../test/fixtures/contracts/plain-secrets.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Name, Value, Want string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		v := expand(c.Value)
		if got := judge(c.Name, v, inFormats(v)); got != c.Want {
			t.Errorf("%s=%s: got %q, want %q", c.Name, c.Value, got, c.Want)
		}
	}
}

func TestFindInFiles(t *testing.T) {
	const pw = "Hunter2Hunter2"
	url := "postgres://app:" + pw + "@db/x"
	for _, c := range []struct{ key, text, want string }{
		{"DB_PASSWORD", pw, "DB_PASSWORD"},
		{"app.yaml", "db:\n  user: app\n  password: " + pw + " # rotate\n", "password in app.yaml"},
		{"app.yaml", "db:\n  password: \"" + pw + "\"\n", "password in app.yaml"},
		{"app.yaml", "auth:\n- clientSecret: " + pw + "\n", "clientSecret in app.yaml"},
		{"app.ini", "[db]\nadmin_password = " + pw + ";\n", "admin_password in app.ini"},
		{"run.sh", "#!/bin/sh\nexport API_KEY='" + pw + "'\n", "API_KEY in run.sh"},
		{"app.json", `{"db":{"user":"a","password":"` + pw + `"}}`, "password in app.json"},
		{"app.json", "{\n  \"apiKey\": \"" + pw + "\",\n}\n", "apiKey in app.json"},
		{"app.xml", "<a>\n<password>" + pw + "</password>\n</a>", "password in app.xml"},
		{"redis.conf", "port 6379\nrequirepass " + pw + "\n", "requirepass in redis.conf"},
		{"app.toml", "x = 1\ndsn = \"" + url + "\"\n", "app.toml (password in a URL)"},
		{"tls.key", "-----BEGIN " + "PRIVATE KEY-----\nMIIabc\n", "tls.key (private key)"},
	} {
		got := Find(map[string]string{c.key: c.text})
		if !reflect.DeepEqual(got, []string{c.want}) {
			t.Errorf("%s %q: got %q, want %q", c.key, c.text, got, c.want)
		}
		if strings.Contains(strings.Join(got, ""), pw) {
			t.Errorf("%s: the value was repeated: %q", c.key, got)
		}
	}
}

func TestWhatOnlyLooksLikeASecret(t *testing.T) {
	for _, line := range []string{
		"# password: Hunter2Hunter2",
		"  // db: postgres://user:Hunter2@localhost/x",
		"; password = Hunter2",
		"password: ${DB_PASSWORD}",
		"password: $DB_PASSWORD",
		"password: \"prefix-${DB_PASSWORD}\"",
		"password: {{ .Values.password }}",
		"password: '{{ .Values.password }}'",
		"password: %(DB_PASSWORD)s",
		"password: \"$__env{DB_PASSWORD}\"",
		"password: \"\"",
		"password:",
		"password: |",
		"password: *default",
		"password: !env DB_PASSWORD",
		"password: { name: db, key: x }",
		"password: string",
		"password: \"********\"",
		"password = os.environ[\"DB_PASSWORD\"]",
		"token = request.auth_token",
		"token = get_token()",
		"password: the password of the database",
		"passwordFile: /run/secrets/db",
		"password_file: Hunter2",
		"existingSecret: web-tls",
		"authToken: disabled",
		"proxy_pass: backend1",
		"url: postgres://app:${PW}@db/x",
		"url: postgres://app:{pw}@db/x",
		"url: http://example.com:8080/a@b",
	} {
		if got := Find(map[string]string{"app.conf": "x: 1\n" + line + "\n"}); len(got) != 0 {
			t.Errorf("%q: got %q", line, got)
		}
	}
}

func TestALongListIsCut(t *testing.T) {
	d := map[string]string{}
	for i := range 9 {
		d["A"+strconv.Itoa(i)+"_PASSWORD"] = "x"
	}
	got := Find(d)
	if len(got) != maxNamed || got[maxNamed-1] != "5 more" {
		t.Fatalf("got %q", got)
	}
}

func pod(ns, name string, spec corev1.PodSpec) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Spec: spec}
}

func ref(name string) corev1.LocalObjectReference { return corev1.LocalObjectReference{Name: name} }

func cm(ns, name, version string, data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, ResourceVersion: version}, Data: data}
}

func TestUsedFindsEveryReference(t *testing.T) {
	key := func(n string) []corev1.EnvVar {
		return []corev1.EnvVar{{Name: "X", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: ref(n)}}}}
	}
	p := pod("a", "p", corev1.PodSpec{
		Volumes: []corev1.Volume{
			{VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: ref("volume")}}},
			{VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{
				{ConfigMap: &corev1.ConfigMapProjection{LocalObjectReference: ref("projected")}},
				{ConfigMap: &corev1.ConfigMapProjection{LocalObjectReference: ref("kube-root-ca.crt")}},
			}}}},
		},
		InitContainers: []corev1.Container{{Env: key("init")}},
		Containers:     []corev1.Container{{Env: key("volume"), EnvFrom: []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: ref("from")}}}}},
		EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{
			Env: key("debug")}}},
	})
	if got, want := used(p), []string{"debug", "from", "init", "projected", "volume"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPass(t *testing.T) {
	uses := func(n string) corev1.PodSpec {
		return corev1.PodSpec{Containers: []corev1.Container{{EnvFrom: []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: ref(n)}}}}}}
	}
	kc := fake.NewClientset(
		cm("shop", "db", "1", map[string]string{"DB_PASSWORD": "abc", "app.yaml": "a: 1\npassword: abc\n"}),
		cm("other", "blocked", "1", nil),
	)
	kc.PrependReactor("get", "configmaps", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.(k8stesting.GetAction).GetName() == "blocked" {
			return true, nil, errors.New("no")
		}
		return false, nil, nil
	})
	var got []string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/config/secrets" || r.Header.Get("Authorization") != "Bearer t" {
			t.Errorf("unexpected request %s %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		got = append(got, string(b))
		w.WriteHeader(status)
	}))
	defer srv.Close()
	pods := []*corev1.Pod{
		pod("shop", "web-2", uses("gone")), pod("shop", "web-1", corev1.PodSpec{}),
		pod("shop", "db-0", uses("db")), pod("other", "p", uses("blocked")),
	}
	r := &Runner{Client: kc, Pods: func() []*corev1.Pod { return pods }, BrokerURL: srv.URL + "/", Token: "t", Log: logrus.New()}

	sent, err := r.Pass(context.Background())
	if sent != 2 || err == nil || !strings.Contains(err.Error(), "other/blocked") {
		t.Fatalf("sent %d, err %v", sent, err)
	}
	// Not read is not reported on.
	if got[0] != `{"namespace":"other","groups":[]}` {
		t.Errorf("got %s", got[0])
	}
	// The broker's test parses this same file.
	raw, err := os.ReadFile("../../../test/fixtures/contracts/config-secrets-post.json")
	if err != nil {
		t.Fatal(err)
	}
	var want, have any
	if json.Unmarshal(raw, &want) != nil || json.Unmarshal([]byte(got[1]), &have) != nil || !reflect.DeepEqual(want, have) {
		t.Errorf("got %s", got[1])
	}

	// A changed ConfigMap is searched again, and one bad post is an error.
	if err := kc.Tracker().Update(corev1.SchemeGroupVersion.WithResource("configmaps"), cm("shop", "db", "2", nil), "shop"); err != nil {
		t.Fatal(err)
	}
	pods, got = pods[:0:0], nil
	pods = append(pods, pod("shop", "db-0", uses("db")))
	if _, err := r.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got[0] != `{"namespace":"shop","groups":[{"pods":["db-0"],"found":[]}]}` {
		t.Errorf("got %s", got[0])
	}
	status = http.StatusForbidden
	if _, err := r.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "rbac key") {
		t.Errorf("got %v", err)
	}
}

func TestEncodeLeavesOutWhatDoesNotFit(t *testing.T) {
	p := Post{Namespace: "a", Groups: []Group{{Pods: []string{"x"}, Found: []string{}}, {Pods: strings.Split(strings.Repeat("pod ", 100), " "), Found: []string{}}}}
	b, err := encode(p, 200)
	if err != nil || len(b) > 200 || !strings.Contains(string(b), `"x"`) {
		t.Fatalf("%d bytes, err %v", len(b), err)
	}
}
