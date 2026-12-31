package nodepackages

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kguardian-dev/kguardian/supplychain/pkg/broker"
	"github.com/kguardian-dev/kguardian/supplychain/pkg/match"
	"github.com/kguardian-dev/kguardian/supplychain/pkg/types"
	"github.com/sirupsen/logrus"
)

var built = time.Date(2026, 12, 28, 1, 2, 3, 456, time.UTC)

type fakeMatcher struct {
	db    time.Time
	err   error
	calls [][]string
}

func (m *fakeMatcher) DB() match.DBInfo       { return match.DBInfo{Built: m.db} }
func (m *fakeMatcher) Scanner() types.Scanner { return types.Scanner{Name: "grype", Version: "v1"} }
func (m *fakeMatcher) Match(_ context.Context, s *types.ImageSBOM) (*match.Result, error) {
	var names []string
	for _, c := range s.Components {
		names = append(names, c.Name)
	}
	m.calls = append(m.calls, names)
	if m.err != nil {
		return nil, m.err
	}
	return &match.Result{Vulnerabilities: []types.Vulnerability{{ID: "CVE-1", Severity: "HIGH", Package: types.Package{Name: names[0], Version: s.Components[0].Version}}}}, nil
}

// fakeBroker speaks the broker's HTTP interface.
type fakeBroker struct {
	lists  string
	posted map[string]broker.NodePackageFindings
	status int
}

func (b *fakeBroker) source(t *testing.T, m match.Matcher) *Source {
	b.posted = map[string]broker.NodePackageFindings{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /node/package-lists", func(w http.ResponseWriter, _ *http.Request) {
		if b.status != 0 {
			w.WriteHeader(b.status)
			return
		}
		_, _ = io.WriteString(w, `{"items":`+b.lists+`}`)
	})
	mux.HandleFunc("GET /node/package-lists/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "go" {
			_, _ = io.WriteString(w, `{"components":[{"name":"kubelet","version":"v1.30.1","purl":"pkg:golang/k8s.io/kubernetes@v1.30.1"}]}`)
			return
		}
		if r.PathValue("id") == "none" {
			_, _ = io.WriteString(w, `{"components":[{"name":"kernel","version":"6"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"components":[{"name":"kernel","version":"6"},{"name":"a","version":"1","purl":"pkg:deb/debian/a@1"}]}`)
	})
	mux.HandleFunc("POST /node/package-lists/{id}/vulnerabilities", func(_ http.ResponseWriter, r *http.Request) {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var f broker.NodePackageFindings
		if err := json.NewDecoder(zr).Decode(&f); err != nil {
			t.Error(err)
		}
		b.posted[r.PathValue("id")] = f
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c, err := broker.NewNodePackageClient(srv.URL, "token")
	if err != nil {
		t.Fatal(err)
	}
	log := logrus.New()
	log.SetOutput(io.Discard)
	return &Source{Broker: c, Matcher: m, Log: log}
}

func TestComparesOnlyWhatIsDue(t *testing.T) {
	m := &fakeMatcher{db: built}
	b := &fakeBroker{lists: `[
		{"id":"new","matchedAt":null,"dbBuilt":null},
		{"id":"old","matchedAt":"2026-12-27T00:00:00Z","dbBuilt":"2026-12-27T00:00:00Z"},
		{"id":"done","matchedAt":"2026-12-28T02:00:00Z","dbBuilt":"2026-12-28T01:02:03Z"},
		{"id":"none","matchedAt":null,"dbBuilt":null}]`}
	b.source(t, m).Pass(context.Background())
	if len(b.posted) != 3 || b.posted["done"].DBBuilt != nil {
		t.Fatalf("posted %v", b.posted)
	}
	// The kernel has no package URL, so it is not compared.
	if len(m.calls) != 2 || len(m.calls[0]) != 1 || m.calls[0][0] != "a" {
		t.Fatalf("matched %v", m.calls)
	}
	f := b.posted["new"]
	if len(f.Vulnerabilities) != 1 || !f.DBBuilt.Equal(built) || f.Scanner != "grype v1" {
		t.Fatalf("sent %+v", f)
	}
	if f := b.posted["none"]; f.Vulnerabilities == nil || len(f.Vulnerabilities) != 0 {
		t.Fatalf("sent %+v", f)
	}
}

func TestNothingIsSentWithoutADatabase(t *testing.T) {
	m := &fakeMatcher{}
	b := &fakeBroker{lists: `[{"id":"new"}]`}
	b.source(t, m).Pass(context.Background())
	if len(m.calls)+len(b.posted) != 0 {
		t.Fatal("compared without a database")
	}
}

func TestAFailureIsNotAnEmptyResultAndIsNotRepeated(t *testing.T) {
	m := &fakeMatcher{db: built, err: errors.New("EOF")}
	b := &fakeBroker{lists: `[{"id":"x"}]`}
	s := b.source(t, m)
	s.Pass(context.Background())
	s.Pass(context.Background())
	if len(b.posted) != 0 || len(m.calls) != 1 {
		t.Fatalf("posted %v after %d tries", b.posted, len(m.calls))
	}
	// A new database is a new chance.
	m.db, m.err = built.Add(24*time.Hour), nil
	s.Pass(context.Background())
	if len(b.posted) != 1 {
		t.Fatal("not tried with the new database")
	}
}

func TestAMatcherThatIsAwayIsAskedAgain(t *testing.T) {
	m := &fakeMatcher{db: built, err: match.ErrUnavailable}
	b := &fakeBroker{lists: `[{"id":"x"},{"id":"y"}]`}
	s := b.source(t, m)
	s.Pass(context.Background())
	if len(m.calls) != 1 {
		t.Fatalf("%d tries", len(m.calls))
	}
	m.err = nil
	s.Pass(context.Background())
	if len(b.posted) != 2 {
		t.Fatalf("posted %v", b.posted)
	}
}

func TestAnOldBrokerIsLeftAlone(t *testing.T) {
	m := &fakeMatcher{db: built}
	b := &fakeBroker{status: http.StatusNotFound}
	s := b.source(t, m)
	s.Pass(context.Background())
	if !s.quiet || len(m.calls) != 0 {
		t.Fatal("expected one log line and no work")
	}
}

func TestGoModulesAreComparedByTheirPath(t *testing.T) {
	m := &fakeMatcher{db: built}
	b := &fakeBroker{lists: `[{"id":"go"}]`}
	b.source(t, m).Pass(context.Background())
	if len(m.calls) != 1 || m.calls[0][0] != "k8s.io/kubernetes" {
		t.Fatalf("matched %v", m.calls)
	}
	if p := b.posted["go"].Vulnerabilities[0].Package; p.Name != "kubelet" {
		t.Fatalf("reported as %q", p.Name)
	}
	for in, want := range map[string]string{
		"pkg:golang/stdlib@1.26.10":                                  "stdlib",
		"pkg:golang/github.com/%21azure/x/v2@v2.0.0?type=module#sub": "github.com/!azure/x/v2",
		"pkg:deb/debian/a@1":                                         "",
	} {
		if got := goModule(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}
