// Package nodepackages compares the packages installed on the nodes with the
// vulnerability database. The Controllers send them to the broker, which keeps
// one list for all nodes that have the same packages. This source reads the
// lists that are new, or were compared with another database, has the matcher
// compare them, and sends the findings back.
//
// Packages without a package URL are left out: a name and a version alone
// match thousands of unrelated entries. The broker counts them as not
// compared.
package nodepackages

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/kguardian-dev/kguardian/supplychain/pkg/broker"
	"github.com/kguardian-dev/kguardian/supplychain/pkg/match"
	"github.com/kguardian-dev/kguardian/supplychain/pkg/types"
	"github.com/sirupsen/logrus"
)

// Broker is the part of broker.NodePackageClient this source uses.
type Broker interface {
	NodePackageLists(ctx context.Context) ([]broker.NodePackageList, error)
	NodePackages(ctx context.Context, id string) ([]types.Component, error)
	SubmitNodePackageFindings(ctx context.Context, id string, f *broker.NodePackageFindings) error
}

// Source compares lists until its context ends.
type Source struct {
	Broker  Broker
	Matcher match.Matcher
	Log     *logrus.Logger
	// Interval between looks at the broker. Default 5m.
	Interval time.Duration

	quiet bool // a failure to list was logged already
	// Lists the matcher failed on, and the database it had: the same try
	// would fail again, and one that crashes the matcher would keep it from
	// comparing images.
	failed map[string]time.Time
}

// Run looks for lists to compare until ctx is cancelled.
func (s *Source) Run(ctx context.Context) {
	if s.Interval <= 0 {
		s.Interval = 5 * time.Minute
	}
	for {
		s.Pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.Interval):
		}
	}
}

// Pass compares every list that is due once.
func (s *Source) Pass(ctx context.Context) {
	db := s.Matcher.DB()
	if db.Built.IsZero() {
		return // still loading its database
	}
	lists, err := s.Broker.NodePackageLists(ctx)
	if err != nil {
		if !s.quiet && ctx.Err() == nil {
			s.quiet = true
			if errors.Is(err, broker.ErrNoNodePackages) {
				s.Log.Info("node packages: the broker does not have them; checking again")
			} else {
				s.Log.WithError(err).Warn("node packages: cannot list them; trying again")
			}
		}
		return
	}
	s.quiet = false
	failed := map[string]time.Time{}
	for _, l := range lists {
		if ctx.Err() != nil {
			return
		}
		if l.MatchedAt != nil && l.DBBuilt != nil && sameTime(*l.DBBuilt, db.Built) {
			continue
		}
		if at, ok := s.failed[l.ID]; ok && at.Equal(db.Built) {
			failed[l.ID] = at
			continue
		}
		err := s.compare(ctx, l.ID, db.Built)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, match.ErrUnavailable) {
			break // nor would the other lists get an answer
		}
		if err != nil {
			s.Log.WithError(err).WithField("list", l.ID).Warn("node packages: could not be compared")
		}
		if errors.Is(err, errMatch) || errors.Is(err, broker.ErrPayloadTooLarge) {
			failed[l.ID] = db.Built
		}
	}
	for id, at := range s.failed {
		if _, ok := failed[id]; !ok && at.Equal(db.Built) {
			failed[id] = at
		}
	}
	s.failed = failed
}

// sameTime compares to the second: the broker keeps no more than microseconds.
func sameTime(a, b time.Time) bool {
	return a.Truncate(time.Second).Equal(b.Truncate(time.Second))
}

// goModule is the module path in a Go package URL, or "".
func goModule(purl string) string {
	path, ok := strings.CutPrefix(purl, "pkg:golang/")
	if !ok {
		return ""
	}
	path, _, _ = strings.Cut(path, "#")
	path, _, _ = strings.Cut(path, "?")
	if i := strings.LastIndexByte(path, '@'); i > 0 {
		path = path[:i]
	}
	if u, err := url.PathUnescape(path); err == nil {
		path = u
	}
	return path
}

var errMatch = errors.New("the matcher failed")

// compare labels the findings with the database there was before: if it is
// replaced meanwhile, the list is compared once more, not once too few.
func (s *Source) compare(ctx context.Context, id string, built time.Time) error {
	all, err := s.Broker.NodePackages(ctx, id)
	if err != nil {
		return err
	}
	in := &types.ImageSBOM{}
	in.Image.Digest = "sha256:" + id
	// The matcher looks a Go module up by the name of the package, not by its
	// URL: "kubelet" would match nothing.
	shown := map[string]string{}
	for _, c := range all {
		if c.PURL == "" {
			continue
		}
		if m := goModule(c.PURL); m != "" && m != c.Name {
			shown[m+"@"+c.Version] = c.Name
			c.Name = m
		}
		in.Components = append(in.Components, c)
	}
	out := &broker.NodePackageFindings{DBBuilt: &built}
	if len(in.Components) > 0 {
		res, err := s.Matcher.Match(ctx, in)
		if err != nil {
			return fmt.Errorf("%w: %w", errMatch, err)
		}
		out.Vulnerabilities = res.Vulnerabilities
		for i := range out.Vulnerabilities {
			p := &out.Vulnerabilities[i].Package
			if n, ok := shown[p.Name+"@"+p.Version]; ok {
				p.Name = n
			}
		}
	}
	sc := s.Matcher.Scanner()
	out.Scanner = sc.Name + " " + sc.Version
	if err := s.Broker.SubmitNodePackageFindings(ctx, id, out); err != nil {
		return err
	}
	s.Log.WithFields(logrus.Fields{"list": id, "packages": len(in.Components), "findings": len(out.Vulnerabilities)}).
		Info("node packages: compared")
	return nil
}
