package rbacinventory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func meta(ns, name string) metav1.ObjectMeta { return metav1.ObjectMeta{Namespace: ns, Name: name} }

func ref(kind, name string) rbacv1.RoleRef { return rbacv1.RoleRef{Kind: kind, Name: name} }

func saSubject(ns, name string) rbacv1.Subject {
	return rbacv1.Subject{Kind: "ServiceAccount", Namespace: ns, Name: name}
}

var getPods = []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}

var checkout = ServiceAccount{"shop", "checkout"}

func bindings(p Post) []string {
	out := []string{}
	for _, b := range p.BoundRoles {
		out = append(out, b.Binding)
	}
	return out
}

// The body must be what the broker parses; its own test reads the same file.
func TestPostMatchesTheContractFixture(t *testing.T) {
	r := NewResolver(Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: meta("", "metrics-reader"), Rules: []rbacv1.PolicyRule{
			{Verbs: []string{"get"}, NonResourceURLs: []string{"/metrics"}},
		}}},
		Roles: []rbacv1.Role{
			{ObjectMeta: meta("ops", "config"), Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: []string{"checkout-tls"}},
			}},
			{ObjectMeta: meta("shop", "empty")},
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			{ObjectMeta: meta("", "all-metrics"), RoleRef: ref("ClusterRole", "metrics-reader"), Subjects: []rbacv1.Subject{saSubject("shop", "checkout")}},
		},
		RoleBindings: []rbacv1.RoleBinding{
			{ObjectMeta: meta("shop", "empty"), RoleRef: ref("Role", "empty"), Subjects: []rbacv1.Subject{saSubject("shop", "checkout")}},
			{ObjectMeta: meta("ops", "config"), RoleRef: ref("Role", "config"), Subjects: []rbacv1.Subject{saSubject("shop", "checkout")}},
		},
	})
	got, err := json.Marshal(r.For(checkout))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../../test/fixtures/contracts/rbac-post.json")
	if err != nil {
		t.Fatal(err)
	}
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("got %s", got)
	}
}

func TestEverySubjectFormIsResolved(t *testing.T) {
	bind := func(name string, s rbacv1.Subject) rbacv1.ClusterRoleBinding {
		return rbacv1.ClusterRoleBinding{ObjectMeta: meta("", name), RoleRef: ref("ClusterRole", "r"), Subjects: []rbacv1.Subject{s}}
	}
	r := NewResolver(Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: meta("", "r"), Rules: getPods}},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			bind("a-direct", saSubject("shop", "checkout")),
			bind("b-user", rbacv1.Subject{Kind: "User", Name: "system:serviceaccount:shop:checkout"}),
			bind("c-all", rbacv1.Subject{Kind: "Group", Name: "system:serviceaccounts"}),
			bind("d-namespace", rbacv1.Subject{Kind: "Group", Name: "system:serviceaccounts:shop"}),
			bind("e-authenticated", rbacv1.Subject{Kind: "Group", Name: "system:authenticated"}),
			bind("x-other-name", saSubject("shop", "other")),
			bind("x-other-namespace", saSubject("ops", "checkout")),
			bind("x-other-namespace-group", rbacv1.Subject{Kind: "Group", Name: "system:serviceaccounts:ops"}),
			bind("x-unauthenticated", rbacv1.Subject{Kind: "Group", Name: "system:unauthenticated"}),
			// A user cannot be reached through a group of the same name.
			bind("x-group-named-as-user", rbacv1.Subject{Kind: "Group", Name: "system:serviceaccount:shop:checkout"}),
		},
	})
	want := []string{"a-direct", "b-user", "c-all", "d-namespace", "e-authenticated"}
	if got := bindings(r.For(checkout)); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestRoleBindingResolution(t *testing.T) {
	sub := []rbacv1.Subject{saSubject("shop", "checkout"), {Kind: "Group", Name: "system:serviceaccounts"}}
	r := NewResolver(Snapshot{
		Roles:        []rbacv1.Role{{ObjectMeta: meta("ops", "r"), Rules: getPods}},
		ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: meta("", "cr"), Rules: getPods}},
		RoleBindings: []rbacv1.RoleBinding{
			// Named twice by one binding: reported once.
			{ObjectMeta: meta("shop", "to-clusterrole"), RoleRef: ref("ClusterRole", "cr"), Subjects: sub},
			// Role "r" exists only in ops, so this grants nothing.
			{ObjectMeta: meta("shop", "dangling"), RoleRef: ref("Role", "r"), Subjects: sub},
			{ObjectMeta: meta("ops", "elsewhere"), RoleRef: ref("Role", "r"), Subjects: sub},
		},
	})
	p := r.For(checkout)
	if got, want := bindings(p), []string{"ops/elsewhere", "to-clusterrole"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if b := p.BoundRoles[1]; b.Kind != "clusterRole" || b.ClusterWide {
		t.Errorf("a ClusterRole bound by a RoleBinding is not cluster-wide: %+v", b)
	}
}

// API validation lets a RoleBinding leave the namespace out.
func TestSubjectWithoutNamespace(t *testing.T) {
	sub := []rbacv1.Subject{saSubject("", "checkout")}
	r := NewResolver(Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{{ObjectMeta: meta("", "cr"), Rules: getPods}},
		RoleBindings:        []rbacv1.RoleBinding{{ObjectMeta: meta("shop", "rb"), RoleRef: ref("ClusterRole", "cr"), Subjects: sub}},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{{ObjectMeta: meta("", "crb"), RoleRef: ref("ClusterRole", "cr"), Subjects: sub}},
	})
	if got := bindings(r.For(checkout)); !reflect.DeepEqual(got, []string{"rb"}) {
		t.Errorf("got %v", got)
	}
	if got := bindings(r.For(ServiceAccount{"ops", "checkout"})); len(got) != 0 {
		t.Errorf("another namespace's checkout got %v", got)
	}
}

func TestEncodeLeavesOutWhatDoesNotFit(t *testing.T) {
	small := BoundRole{Role: "small", Rules: []Rule{}}
	big := BoundRole{Role: strings.Repeat("x", 3000), Rules: []Rule{}}
	b, err := encode(Post{ServiceAccount: checkout, BoundRoles: []BoundRole{big, small}}, 2048)
	if err != nil || len(b) > 2048 {
		t.Fatalf("%d bytes, err %v", len(b), err)
	}
	var p Post
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	if !p.Truncated || len(p.BoundRoles) != 1 || p.BoundRoles[0].Role != "small" {
		t.Errorf("got %+v", p)
	}
}

// A rejected body must not leave the previous, possibly clean, row in place.
func TestARejectedBodyIsReplacedByATruncatedPost(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge} {
		truncated := 0
		r, _ := runner(t, func(w http.ResponseWriter, req *http.Request) {
			var p Post
			_ = json.NewDecoder(req.Body).Decode(&p)
			if !p.Truncated {
				w.WriteHeader(status)
				return
			}
			truncated++
		})
		if sent, err := r.Pass(context.Background()); err != nil || sent != 3 || truncated != 3 {
			t.Errorf("%d: sent %d, truncated %d, err %v", status, sent, truncated, err)
		}
	}
}

func TestNoBindingsIsAnEmptyListNotNull(t *testing.T) {
	b, _ := json.Marshal(NewResolver(Snapshot{}).For(checkout))
	if !strings.Contains(string(b), `"boundRoles":[]`) {
		t.Errorf("got %s", b)
	}
}

func runner(t *testing.T, h http.HandlerFunc, objs ...runtime.Object) (*Runner, *fake.Clientset) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	log := logrus.New()
	log.SetOutput(io.Discard)
	cs := fake.NewClientset(objs...)
	return &Runner{
		Client:          cs,
		ServiceAccounts: func() []ServiceAccount { return []ServiceAccount{{"a", "one"}, {"a", "two"}, {"a", "three"}} },
		BrokerURL:       srv.URL + "/",
		Token:           "tok",
		Log:             log,
	}, cs
}

func TestPassPostsEachServiceAccount(t *testing.T) {
	var got []Post
	r, _ := runner(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/rbac/spec" || req.Method != http.MethodPost || req.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		}
		var p Post
		if err := json.NewDecoder(req.Body).Decode(&p); err != nil {
			t.Error(err)
		}
		got = append(got, p)
	},
		&rbacv1.ClusterRole{ObjectMeta: meta("", "r"), Rules: getPods},
		&rbacv1.ClusterRoleBinding{ObjectMeta: meta("", "b"), RoleRef: ref("ClusterRole", "r"), Subjects: []rbacv1.Subject{saSubject("a", "two")}},
	)
	sent, err := r.Pass(context.Background())
	if err != nil || sent != 3 || len(got) != 3 {
		t.Fatalf("sent %d, got %d posts, err %v", sent, len(got), err)
	}
	if len(got[0].BoundRoles) != 0 || len(got[1].BoundRoles) != 1 {
		t.Errorf("got %+v", got)
	}
}

func TestAFailedListPostsNothing(t *testing.T) {
	for _, resource := range []string{"roles", "clusterroles", "rolebindings", "clusterrolebindings"} {
		posts := 0
		r, cs := runner(t, func(http.ResponseWriter, *http.Request) { posts++ })
		cs.PrependReactor("list", resource, func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("forbidden")
		})
		if _, err := r.Pass(context.Background()); err == nil || posts != 0 {
			t.Errorf("%s: err %v, %d posts", resource, err, posts)
		}
	}
}

func TestBrokerRefusals(t *testing.T) {
	for status, want := range map[int]struct {
		posts int
		err   bool
	}{
		http.StatusBadRequest:         {2, true}, // the truncated post was refused too
		http.StatusForbidden:          {1, true},
		http.StatusNotFound:           {1, true},
		http.StatusServiceUnavailable: {1, true},
	} {
		posts := 0
		r, _ := runner(t, func(w http.ResponseWriter, _ *http.Request) { posts++; w.WriteHeader(status) })
		sent, err := r.Pass(context.Background())
		if sent != 0 || posts != want.posts || (err != nil) != want.err {
			t.Errorf("%d: sent %d, posts %d, err %v", status, sent, posts, err)
		}
	}
}

// The first pass of an upgrade can meet the old broker (404). It is retried
// well before Interval, and once it works the runner waits a whole Interval.
func TestAFailedPassIsRetriedBeforeTheInterval(t *testing.T) {
	var calls atomic.Int32
	r, _ := runner(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) <= 2 {
			w.WriteHeader(http.StatusNotFound)
		}
	})
	r.ServiceAccounts = func() []ServiceAccount { return []ServiceAccount{checkout} }
	r.Interval, r.retry = time.Hour, time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	for end := time.Now().Add(5 * time.Second); calls.Load() < 3 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if n := calls.Load(); n != 3 {
		t.Fatalf("posts = %d, want 3: two failures, one success, then a wait", n)
	}
}
