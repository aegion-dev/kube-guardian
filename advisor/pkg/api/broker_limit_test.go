package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	log "github.com/rs/zerolog/log"
)

// Tests for the broker response bound: a body past it is refused with
// ErrResponseTooLarge instead of being cut off and parsed.

// serveBroker points the package's broker client at a server that answers
// every request with handler, for the duration of the test.
func serveBroker(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	origURL, origTok := BrokerBaseURL, BrokerAuthToken
	BrokerBaseURL, BrokerAuthToken = srv.URL, ""
	t.Cleanup(func() {
		BrokerBaseURL, BrokerAuthToken = origURL, origTok
		srv.Close()
	})
}

// captureLog redirects the global logger into a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = orig })
	return &buf
}

// TestBrokerReads_OverLimitIsExplicit covers the reads that share
// maxBrokerResponseBytes. Each is served a well-formed document larger than
// the limit; each must report the size, not a JSON parse error.
func TestBrokerReads_OverLimitIsExplicit(t *testing.T) {
	pad := strings.Repeat("a", maxBrokerResponseBytes)
	object := []byte(`{"pad":"` + pad + `"}`)
	array := []byte(`[{"pad":"` + pad + `"}]`)

	cases := []struct {
		name string
		body []byte
		read func() error
	}{
		{"GetPodPolicy", object, func() error { _, err := getRealPodPolicy("", "web-1", "cilium"); return err }},
		{"GetPodSysCall", array, func() error { _, err := GetPodSysCall("", "web-1"); return err }},
		{"GetComputeFindings", object, func() error { _, _, err := getRealComputeFindings("", ""); return err }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serveBroker(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(tc.body) })
			captureLog(t)

			err := tc.read()
			if !errors.Is(err, ErrResponseTooLarge) {
				t.Fatalf("want ErrResponseTooLarge, got %v", err)
			}
			if !strings.Contains(err.Error(), fmt.Sprint(maxBrokerResponseBytes)) {
				t.Errorf("error must name the limit: %v", err)
			}
		})
	}
}

// TestLimitBody pins the boundary: exactly limit bytes is a complete read,
// one byte more is an error, through both ways the callers consume a body.
func TestLimitBody(t *testing.T) {
	const limit = 64
	exact := `{"pad":"` + strings.Repeat("a", limit-len(`{"pad":""}`)) + `"}`
	over := `{"pad":"` + strings.Repeat("a", limit-len(`{"pad":""}`)+1) + `"}`
	if len(exact) != limit || len(over) != limit+1 {
		t.Fatalf("fixture sizes: exact=%d over=%d", len(exact), len(over))
	}

	got, err := io.ReadAll(limitBody(strings.NewReader(exact), limit))
	if err != nil || string(got) != exact {
		t.Errorf("ReadAll at the limit: got %d bytes, err %v", len(got), err)
	}
	var v map[string]string
	if err := json.NewDecoder(limitBody(strings.NewReader(exact), limit)).Decode(&v); err != nil {
		t.Errorf("Decode at the limit: %v", err)
	}

	if _, err := io.ReadAll(limitBody(strings.NewReader(over), limit)); !errors.Is(err, ErrResponseTooLarge) {
		t.Errorf("ReadAll one byte over: want ErrResponseTooLarge, got %v", err)
	}
	err = json.NewDecoder(limitBody(strings.NewReader(over), limit)).Decode(&v)
	var tooLarge *ResponseTooLargeError
	if !errors.As(err, &tooLarge) || tooLarge.Limit != limit {
		t.Errorf("Decode one byte over: want a ResponseTooLargeError with limit %d, got %v", limit, err)
	}
}
