package podlocations

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func pod(ns, name, node string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Spec: corev1.PodSpec{NodeName: node}}
}

func TestPassPostsPlacedPodsByNode(t *testing.T) {
	var got Post
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pod/locations" || r.Header.Get("Authorization") != "Bearer t" {
			t.Errorf("path %q, authorization %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	r := &Runner{BrokerURL: srv.URL + "/", Token: "t", Pods: func() []*corev1.Pod {
		return []*corev1.Pod{pod("b", "x", "n1"), pod("a", "y", "n2"), pod("a", "waiting", ""), pod("a", "x", "n1")}
	}}
	sent, err := r.Pass(context.Background())
	want := map[string][]string{"n1": {"a/x", "b/x"}, "n2": {"a/y"}}
	if err != nil || sent != 3 || !reflect.DeepEqual(got.Nodes, want) {
		t.Fatalf("sent %d, %v, err %v", sent, got.Nodes, err)
	}
}

func TestSplitKeepsEveryPodAndTheLimit(t *testing.T) {
	var pods []*corev1.Pod
	for i := range 500 {
		pods = append(pods, pod("ns", fmt.Sprintf("pod-%03d", i), fmt.Sprintf("node-%d", i%7)))
	}
	posts := split(pods, 1000)
	seen := map[string]bool{}
	for _, p := range posts {
		body, _ := json.Marshal(p)
		if len(body) > 1000 {
			t.Fatalf("post of %d bytes", len(body))
		}
		for node, ids := range p.Nodes {
			for _, id := range ids {
				seen[node+" "+id] = true
			}
		}
	}
	if len(seen) != 500 || len(posts) < 5 {
		t.Fatalf("%d pods in %d posts", len(seen), len(posts))
	}
	if split(nil, 1000) != nil {
		t.Fatal("no pods, no post")
	}
}

func TestPassNamesTheKeyWhenRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "no")
	}))
	defer srv.Close()
	r := &Runner{BrokerURL: srv.URL, Pods: func() []*corev1.Pod { return []*corev1.Pod{pod("a", "x", "n")} }}
	if _, err := r.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "rbac key") {
		t.Fatalf("got %v", err)
	}
}
