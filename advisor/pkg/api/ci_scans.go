package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// PostCIScan records an image scan (POST /ci/scans, the broker's ci token).
func PostCIScan(scan any) error {
	var body bytes.Buffer
	zw := gzip.NewWriter(&body)
	if err := json.NewEncoder(zw).Encode(scan); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, BrokerBaseURL+"/ci/scans", &body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+BrokerAuthToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	// A redirect would turn the POST into a GET, or carry the token along.
	client := &http.Client{
		Timeout:       brokerHTTPClient.Timeout,
		Transport:     brokerHTTPClient.Transport,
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
