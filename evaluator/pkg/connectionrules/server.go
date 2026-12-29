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
	// Also without a change that was noticed.
	refresh = time.Minute
	// Under the 30 seconds after which the Controller gives up on an answer.
	maxWait = 20 * time.Second
)

// Server keeps the rules and answers the nodes that ask for theirs.
type Server struct {
	// Cluster as it is now. An error leaves the rules as they are.
	Cluster func() (*Cluster, error)
	Log     *logrus.Logger

	changed chan struct{}
	once    sync.Once

	mu    sync.Mutex
	nodes map[string]*Rules
	// Closed when nodes are others.
	next     chan struct{}
	problems []string
}

func (s *Server) init() {
	s.once.Do(func() {
		s.changed = make(chan struct{}, 1)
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

// Run keeps the rules until ctx is done.
func (s *Server) Run(ctx context.Context) {
	s.init()
	for {
		s.update()
		select {
		case <-ctx.Done():
			return
		case <-s.changed:
		case <-time.After(refresh):
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(settle):
		}
		// What came while waiting is in the next pass already.
		select {
		case <-s.changed:
		default:
		}
	}
}

func revision(r *Rules) string {
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:12])
}

func (s *Server) update() {
	c, err := s.Cluster()
	if err != nil {
		s.Log.WithError(err).Warn("connection guard: the rules could not be worked out; the nodes keep the last ones")
		return
	}
	nodes, problems := c.Compile()
	for _, r := range nodes {
		r.Revision = revision(r)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Equal(problems, s.problems) {
		for _, p := range problems {
			s.Log.WithField("policies", p).Error("connection guard: these policies cannot be enforced, and their pods are not restricted")
		}
		s.problems = problems
	}
	same := s.nodes != nil && len(nodes) == len(s.nodes)
	for n, r := range nodes {
		same = same && s.nodes[n] != nil && s.nodes[n].Revision == r.Revision
	}
	if same {
		return
	}
	s.nodes = nodes
	close(s.next)
	s.next = make(chan struct{})
}

// none is what a node without guarded pods is told.
var none = &Rules{Revision: "none"}

// rules of a node, and what is closed when they may be others. ok is false
// before there are any.
func (s *Server) rules(node string) (r *Rules, next chan struct{}, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nodes == nil {
		return nil, s.next, false
	}
	if r = s.nodes[node]; r == nil {
		r = none
	}
	return r, s.next, true
}

// Handler serves GET ?node=&since=: the rules of a node, as soon as they are
// not those of revision `since`. After a while it says that they still are.
// token is the Broker's read token, empty when it has none.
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
		node, since := req.URL.Query().Get("node"), req.URL.Query().Get("since")
		if node == "" {
			http.Error(w, "node is required", http.StatusBadRequest)
			return
		}
		timeout := time.NewTimer(maxWait)
		defer timeout.Stop()
		for {
			r, next, ok := s.rules(node)
			if ok && r.Revision != since {
				answer(w, r)
				return
			}
			select {
			case <-next:
			case <-req.Context().Done():
				return
			case <-timeout.C:
				if !ok {
					http.Error(w, "not worked out yet", http.StatusServiceUnavailable)
					return
				}
				answer(w, &Rules{Revision: since, Unchanged: true})
				return
			}
		}
	})
}

func answer(w http.ResponseWriter, r *Rules) {
	body, err := json.Marshal(r)
	if err != nil {
		http.Error(w, "could not be written", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// The Broker sets memory aside by it.
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}
