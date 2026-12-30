package api

import (
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// BrokerBaseURL is the base URL of the kguardian broker. It defaults to the
// port-forward target the kubectl-plugin CLI sets up (a forward to
// localhost:9090).
//
// BrokerBaseURL and BrokerAuthToken are configure-once values: the CLI sets
// them before its first broker call and only reads them afterwards, so
// concurrent broker calls need no synchronisation.
var BrokerBaseURL = "http://127.0.0.1:9090"

// BrokerAuthToken, when non-empty, is sent as a Bearer token on every broker
// request. With broker.auth.enabled the broker refuses unauthenticated data
// requests; the CLI takes the read token from KGUARDIAN_BROKER_TOKEN,
// BROKER_AUTH_TOKEN or --broker-token-file (see cmd/root.go).
var BrokerAuthToken = ""

// maxBrokerResponseBytes bounds a broker response body (10 MiB) so an
// oversized or hostile response cannot exhaust memory. A longer body is
// refused with ErrResponseTooLarge (see limitBody), never cut off at the
// bound and parsed.
const maxBrokerResponseBytes = 10 * 1024 * 1024

// brokerHTTPClient bounds every broker call with a timeout so a hung broker
// can't pin a goroutine until the serve WriteTimeout fires.
var brokerHTTPClient = &http.Client{Timeout: 30 * time.Second}

// brokerGet performs an authenticated, timeout-bounded GET against the broker.
// path is the URL path (already escaped by the caller) appended to
// BrokerBaseURL. Callers are responsible for closing the returned body.
func brokerGet(path string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, BrokerBaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	if BrokerAuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+BrokerAuthToken)
	}
	resp, err := brokerHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	// 401/403 is an error, never an answer: a caller that reads a non-200 as
	// "the broker has no row" would otherwise say so for a missing token.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		_ = resp.Body.Close()
		return nil, &BrokerAuthError{Status: resp.StatusCode, TokenSet: BrokerAuthToken != ""}
	}
	return resp, nil
}

// BrokerAuthError is returned when the broker refuses a request for lack of
// a valid token (401) or scope (403).
type BrokerAuthError struct {
	Status   int
	TokenSet bool
}

func (e *BrokerAuthError) Error() string {
	if !e.TokenSet {
		return fmt.Sprintf("broker requires authentication (HTTP %d): set KGUARDIAN_BROKER_TOKEN or --broker-token-file to the broker's read token", e.Status)
	}
	return fmt.Sprintf("broker rejected the configured token (HTTP %d): check it is the broker's read token", e.Status)
}

// podPath is the broker path of what it has about one pod. The names are
// escaped so that neither can change the rest of the request.
func podPath(what, namespace, podName string) string {
	path := "/pod/" + what + "/" + url.PathEscape(podName)
	if namespace != "" {
		path += "?namespace=" + url.QueryEscape(namespace)
	}
	return path
}
