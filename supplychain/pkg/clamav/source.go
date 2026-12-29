package clamav

import (
	"context"
	"errors"
	"time"

	"github.com/sirupsen/logrus"
)

// Broker takes the set; broker.HTTPClient does.
type Broker interface {
	SubmitMalwareSignatures(ctx context.Context, gz []byte) error
}

// again is after how long a set that the broker has is sent once more, in case
// it lost it. It stores nothing then.
const again = 6 * time.Hour

// Source sends the broker a new set whenever freshclam has fetched a database.
type Source struct {
	Dir    string
	Broker Broker
	Log    *logrus.Logger
	// Interval between looks at the directory. Default 5m; a tenth of it until
	// the first set is sent.
	Interval time.Duration

	sent    string
	sentAt  time.Time
	waiting bool
}

// Run looks at the directory until ctx is cancelled.
func (s *Source) Run(ctx context.Context) {
	if s.Interval <= 0 {
		s.Interval = 5 * time.Minute
	}
	for {
		s.Pass(ctx, time.Now())
		wait := s.Interval
		if s.sent == "" {
			wait /= 10
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Pass sends the set when it is due.
func (s *Source) Pass(ctx context.Context, now time.Time) {
	version, made, err := Version(s.Dir)
	if err != nil {
		if errors.Is(err, ErrNone) {
			if !s.waiting {
				s.Log.WithField("dir", s.Dir).Info("malware signatures: waiting for the first ClamAV database")
			}
			s.waiting = true
			return
		}
		s.Log.WithError(err).Warn("malware signatures: cannot read the ClamAV databases")
		return
	}
	s.waiting = false
	if version == s.sent && now.Sub(s.sentAt) < again {
		return
	}
	set, err := Build(s.Dir)
	if err != nil {
		s.Log.WithError(err).Warn("malware signatures: cannot make a set of them; trying again")
		return
	}
	if err := s.Broker.SubmitMalwareSignatures(ctx, set.GZ); err != nil {
		if ctx.Err() == nil {
			s.Log.WithError(err).Warn("malware signatures: the broker did not take them; trying again")
		}
		return
	}
	if set.Version != s.sent {
		s.Log.WithFields(logrus.Fields{"version": set.Version, "made": made.Format(time.RFC3339), "signatures": set.Lines, "bytes": len(set.GZ)}).
			Info("malware signatures sent to the broker")
	}
	s.sent, s.sentAt = set.Version, now
}
