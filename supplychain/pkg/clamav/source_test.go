package clamav

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

type taker struct {
	got int
	err error
}

func (t *taker) SubmitMalwareSignatures(_ context.Context, gz []byte) error {
	if len(gz) == 0 {
		return errors.New("empty")
	}
	if t.err == nil {
		t.got++
	}
	return t.err
}

func TestASetIsSentWhenThereIsANewOne(t *testing.T) {
	dir := t.TempDir()
	log := logrus.New()
	log.SetOutput(io.Discard)
	b := &taker{}
	s := &Source{Dir: dir, Broker: b, Log: log}
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	pass := func(want int, why string) {
		t.Helper()
		s.Pass(context.Background(), now)
		if b.got != want {
			t.Errorf("%s: sent %d times, want %d", why, b.got, want)
		}
	}
	pass(0, "no database yet")
	db := func(name string, version int) {
		database(t, filepath.Join(dir, name), version, 1766900000, true, map[string]string{"x.ndb": "Unix.A:0:*:4556494c4556494c\n"})
	}
	db("main.cvd", 63)
	pass(0, "only one of them")
	db("daily.cvd", 1)
	b.err = errors.New("the broker is away")
	pass(0, "not taken")
	b.err = nil
	pass(1, "tried again")
	pass(1, "the same")
	db("daily.cld", 2)
	pass(2, "a new one")
	now = now.Add(again)
	pass(3, "in case it was lost")
}
