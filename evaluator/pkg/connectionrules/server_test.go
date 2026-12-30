package connectionrules

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"k8s.io/client-go/kubernetes/fake"
)

// said is an answer as the Controller reads it.
type said struct {
	Revision  string
	Unchanged bool
	Pods      []PodRule
	Sets      []struct {
		Key, Revision string
		Same          bool
		Entries       []Entry
	}
}

func TestAnswers(t *testing.T) {
	var mu sync.Mutex
	c, failure := cluster(t, "egress: []"), errors.New("not yet")
	log := logrus.New()
	log.SetOutput(io.Discard)
	s := &Server{Log: log, Cluster: func() (*Cluster, error) {
		mu.Lock()
		defer mu.Unlock()
		return c, failure
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := httptest.NewServer(s.Handler("secret "))
	defer srv.Close()
	running, stop := context.WithCancel(ctx)
	defer stop()
	go s.Run(running)

	get := func(query, token string, wait time.Duration) (int, *said) {
		ctx, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"?"+query, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, nil
		}
		defer func() { _ = resp.Body.Close() }()
		r := &said{}
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(r); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode, r
	}
	const soon, long = 100 * time.Millisecond, 10 * time.Second
	if code, _ := get("node=n1", "other", long); code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", code)
	}
	if code, _ := get("", "secret", long); code != http.StatusBadRequest {
		t.Errorf("no node: %d", code)
	}
	// Nothing is said before it is known: "no rules" would be an answer.
	if code, _ := get("node=n1", "secret", soon); code != 0 {
		t.Errorf("answered too early: %d", code)
	}
	mu.Lock()
	failure = nil
	mu.Unlock()
	s.Changed()
	_, first := get("node=n1", "secret", long)
	if first == nil || len(first.Pods) != 1 || first.Revision == "" {
		t.Fatalf("%+v", first)
	}
	if _, other := get("node=n9", "secret", long); other == nil || len(other.Pods) != 0 || other.Revision != "none" {
		t.Errorf("a node without guarded pods: %+v", other)
	}
	// The same rules are not sent again; a change is, at once.
	s.Changed()
	if code, r := get("node=n1&since="+first.Revision, "secret", 3*settle); code != 0 {
		t.Errorf("%d %+v", code, r)
	}
	go func() {
		time.Sleep(soon)
		mu.Lock()
		c = cluster(t, "egress: [{}]")
		mu.Unlock()
		s.Changed()
	}()
	_, r := get("node=n1&since="+first.Revision, "secret", long)
	if r == nil || r.Revision == first.Revision || len(r.Sets) != 1 || len(r.Sets[0].Entries) != 2 {
		t.Fatalf("%+v", r)
	}
	// Entries the node has are left out.
	if _, r := get("node=n1&have=x,"+r.Sets[0].Revision, "secret", long); r == nil || !r.Sets[0].Same || r.Sets[0].Entries != nil {
		t.Errorf("%+v", r)
	}
	// Who waits does not hold up the end.
	ended := make(chan int)
	go func() {
		code, _ := get("node=n1&since="+r.Revision, "secret", long)
		ended <- code
	}()
	time.Sleep(soon)
	stop()
	if code := <-ended; code != http.StatusServiceUnavailable {
		t.Errorf("at the end: %d", code)
	}
}

func TestWatchServices(t *testing.T) {
	svc, es := service1("shop", "db", "10.96.0.2", 80, "10.0.0.2")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changed := make(chan struct{}, 100)
	s, err := WatchServices(ctx, fake.NewSimpleClientset(svc, es), func() { changed <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	for {
		select {
		case <-changed:
		case <-time.After(10 * time.Second):
			t.Fatal("never read")
		}
		c := &Cluster{}
		if s.Fill(c) == nil {
			if len(c.Services) != 1 || len(c.EndpointSlices) != 1 {
				t.Errorf("%+v", c)
			}
			return
		}
	}
}
