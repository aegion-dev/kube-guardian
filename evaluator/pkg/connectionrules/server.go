package connectionrules

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	// A burst of changes, a rollout say, is taken together. A new pod waits
	// this long to be allowed anywhere.
	settle = 100 * time.Millisecond
	// At most one part in this many of the time goes into working rules out.
	idle = 5
	// Also without a change that was noticed.
	refresh = time.Minute
	// Under the 30 seconds after which the Controller gives up on an answer.
	maxWait = 20 * time.Second
)

// answer is what a node is told, in the pieces it is written in. The entries
// of a set are one piece for all nodes that have it.
type answer struct {
	revision string
	pods     []byte
	sets     []*written
}

type written struct {
	key, entries []byte
	revision     string
}

// Server keeps the rules and answers the nodes that ask for theirs.
type Server struct {
	// Cluster as it is now. An error leaves the rules as they are.
	Cluster func() (*Cluster, error)
	Log     *logrus.Logger

	changed chan struct{}
	done    chan struct{}
	once    sync.Once

	mu    sync.Mutex
	nodes map[string]*answer
	// Closed when nodes are others.
	next     chan struct{}
	problems []string
}

func (s *Server) init() {
	s.once.Do(func() {
		s.changed = make(chan struct{}, 1)
		s.done = make(chan struct{})
		s.next = make(chan struct{})
	})
}

// Changed says that the rules may be others now. It does not wait.
func (s *Server) Changed() {
	s.init()
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// Run keeps the rules until ctx is done, and then ends the waiting of those
// who asked. Call it once.
func (s *Server) Run(ctx context.Context) {
	s.init()
	defer close(s.done)
	for {
		start := time.Now()
		s.update()
		pause := max(settle, idle*time.Since(start))
		select {
		case <-ctx.Done():
			return
		case <-s.changed:
		case <-time.After(refresh):
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		// What came while waiting is in the next pass already.
		select {
		case <-s.changed:
		default:
		}
	}
}

func revision(parts ...[]byte) string {
	h := sha256.New()
	for _, p := range parts {
		// The length, so that nothing can move from one to the next.
		_, _ = h.Write([]byte(strconv.Itoa(len(p)) + ":"))
		_, _ = h.Write(p)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func write(nodes map[string]*Node) (map[string]*answer, error) {
	out := make(map[string]*answer, len(nodes))
	sets := map[*RuleSet]*written{}
	for name, n := range nodes {
		pods, err := json.Marshal(n.Pods)
		if err != nil {
			return nil, err
		}
		a := &answer{pods: pods}
		all := [][]byte{pods}
		for _, set := range n.Sets {
			w := sets[set]
			if w == nil {
				w = &written{}
				if w.key, err = json.Marshal(set.Key); err != nil {
					return nil, err
				}
				if w.entries, err = json.Marshal(set.Entries); err != nil {
					return nil, err
				}
				w.revision = revision(w.key, w.entries)
				sets[set] = w
			}
			a.sets = append(a.sets, w)
			all = append(all, []byte(w.revision))
		}
		a.revision = revision(all...)
		out[name] = a
	}
	return out, nil
}

func (s *Server) update() {
	c, err := s.Cluster()
	var nodes map[string]*answer
	var problems []string
	if err == nil {
		var byNode map[string]*Node
		byNode, problems = c.Compile()
		nodes, err = write(byNode)
	}
	if err != nil {
		s.Log.WithError(err).Warn("connection guard: the rules could not be worked out; the nodes keep the last ones")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Equal(problems, s.problems) {
		for _, p := range problems {
			s.Log.WithField("policies", p).Error("connection guard: this cannot be enforced, and restricts no pod")
		}
		s.problems = problems
	}
	same := s.nodes != nil && len(nodes) == len(s.nodes)
	for n, a := range nodes {
		same = same && s.nodes[n] != nil && s.nodes[n].revision == a.revision
	}
	if same {
		return
	}
	s.nodes = nodes
	close(s.next)
	s.next = make(chan struct{})
}

// none is what a node without guarded pods is told.
var none = &answer{revision: "none", pods: []byte("[]")}

// of a node, and what is closed when it may be another. ok is false before
// there is any.
func (s *Server) of(node string) (a *answer, next chan struct{}, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nodes == nil {
		return nil, s.next, false
	}
	if a = s.nodes[node]; a == nil {
		a = none
	}
	return a, s.next, true
}

// Handler serves GET ?node=&since=&have=: the rules of a node, as soon as they
// are not those of revision `since`. After a while it says that they still
// are. Of the sets with a revision in `have` it leaves out the entries. token
// is the Broker's read token, empty when it has none.
func (s *Server) Handler(token string) http.Handler {
	s.init()
	token = strings.TrimSpace(token)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		given := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		if token != "" && subtle.ConstantTimeCompare([]byte(given), []byte(token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		q := req.URL.Query()
		node, since, have := q.Get("node"), q.Get("since"), strings.Split(q.Get("have"), ",")
		if node == "" {
			http.Error(w, "node is required", http.StatusBadRequest)
			return
		}
		timeout := time.NewTimer(maxWait)
		defer timeout.Stop()
		for {
			a, next, ok := s.of(node)
			if ok && a.revision != since {
				send(w, a.pieces(have))
				return
			}
			select {
			case <-next:
			case <-req.Context().Done():
				return
			case <-s.done:
				http.Error(w, "shutting down", http.StatusServiceUnavailable)
				return
			case <-timeout.C:
				if !ok {
					http.Error(w, "not worked out yet", http.StatusServiceUnavailable)
					return
				}
				send(w, [][]byte{[]byte(`{"revision":"` + a.revision + `","unchanged":true}`)})
				return
			}
		}
	})
}

func (a *answer) pieces(have []string) [][]byte {
	out := [][]byte{[]byte(`{"revision":"` + a.revision + `","pods":`), a.pods, []byte(`,"sets":[`)}
	for i, s := range a.sets {
		comma := ","
		if i == 0 {
			comma = ""
		}
		out = append(out, []byte(comma+`{"key":`), s.key, []byte(`,"revision":"`+s.revision+`"`))
		if slices.Contains(have, s.revision) {
			out = append(out, []byte(`,"same":true}`))
		} else {
			out = append(out, []byte(`,"entries":`), s.entries, []byte("}"))
		}
	}
	return append(out, []byte("]}"))
}

func send(w http.ResponseWriter, pieces [][]byte) {
	size := 0
	for _, p := range pieces {
		size += len(p)
	}
	w.Header().Set("Content-Type", "application/json")
	// The Broker sets memory aside by it.
	w.Header().Set("Content-Length", strconv.Itoa(size))
	for _, p := range pieces {
		if _, err := w.Write(p); err != nil {
			return
		}
	}
}
