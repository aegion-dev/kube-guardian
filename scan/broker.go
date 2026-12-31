package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// broker is where --record sends a scan. checkRecord sets it.
var broker struct{ url, token string }

// brokerURLEnv names the address CI reaches the Broker at.
const brokerURLEnv = "KGUARDIAN_BROKER_URL"

// directBrokerURL validates the KGUARDIAN_BROKER_URL value: an http(s) URL
// with a host and nothing after the path. "" = not set.
func directBrokerURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%s must be an http(s) URL such as http://127.0.0.1:9090, got %q", brokerURLEnv, raw)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// plainHTTPTokenWarning is the warning for sending the broker token in
// clear text: an http:// URL whose host is not loopback. "" = no warning.
func plainHTTPTokenWarning(direct, token string) string {
	u, err := url.Parse(direct)
	if err != nil || u.Scheme != "http" || strings.TrimSpace(token) == "" {
		return ""
	}
	host := u.Hostname()
	if host == "localhost" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return ""
	}
	return fmt.Sprintf("%s is plain http to %s: the broker token is sent unencrypted; use https", brokerURLEnv, host)
}

// resolveBrokerToken returns the bearer token the CLI presents to the broker:
// the contents of --broker-token-file when given, else $KGUARDIAN_BROKER_TOKEN,
// else $BROKER_AUTH_TOKEN, else "": the port-forward then looks for it in the
// cluster (k8s.Config.UseToken).
// There is deliberately no flag taking the token itself: argv is visible to
// every user on the machine through ps.
func resolveBrokerToken(file string, getenv func(string) string, readFile func(string) ([]byte, error)) (string, error) {
	if file != "" {
		b, err := readFile(file)
		if err != nil {
			return "", fmt.Errorf("--broker-token-file: %w", err)
		}
		tok := strings.TrimSpace(string(b))
		if tok == "" {
			return "", fmt.Errorf("--broker-token-file %s is empty", file)
		}
		return tok, nil
	}
	for _, key := range []string{"KGUARDIAN_BROKER_TOKEN", "BROKER_AUTH_TOKEN"} {
		if tok := strings.TrimSpace(getenv(key)); tok != "" {
			return tok, nil
		}
	}
	return "", nil
}

// postCIScan records an image scan (POST /ci/scans, the broker's ci token).
func postCIScan(scan any) error {
	var body bytes.Buffer
	zw := gzip.NewWriter(&body)
	if err := json.NewEncoder(zw).Encode(scan); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, broker.url+"/ci/scans", &body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+broker.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	// A redirect would turn the POST into a GET, or carry the token along.
	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusCreated {
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("the broker refused the token (HTTP %d): use the ci key of the broker auth Secret", resp.StatusCode)
	case http.StatusNotFound:
		return fmt.Errorf("the broker does not record CI scans (HTTP 404): upgrade it, or check that /ci/scans is reachable")
	}
	return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
}
