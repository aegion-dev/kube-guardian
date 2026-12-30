package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

// APIKey is one key for reading the API from outside the cluster. The key
// itself is not in it: the broker does not have it.
type APIKey struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// Hint is how the key begins.
	Hint string `json:"hint"`
	// Namespaces it is limited to; null for all.
	Namespaces []string `json:"namespaces"`
	// Clusters it is also for, besides its own.
	Clusters   []string `json:"clusters,omitempty"`
	CreatedBy  string   `json:"createdBy"`
	CreatedAt  string   `json:"createdAt"`
	ExpiresAt  string   `json:"expiresAt"`
	LastUsedAt *string  `json:"lastUsedAt"`
	RevokedAt  *string  `json:"revokedAt"`
	RevokedBy  *string  `json:"revokedBy"`
}

// APIKeyList is GET /api-keys.
type APIKeyList struct {
	Enabled bool     `json:"enabled"`
	MaxDays int      `json:"maxDays"`
	Items   []APIKey `json:"items"`
}

// NewAPIKey is what POST /api-keys takes.
type NewAPIKey struct {
	Name          string   `json:"name"`
	ExpiresInDays int      `json:"expiresInDays"`
	Namespaces    []string `json:"namespaces,omitempty"`
	Clusters      []string `json:"clusters,omitempty"`
}

// GetAPIKeys lists all keys, the newest first.
func GetAPIKeys() (*APIKeyList, error) {
	body, err := brokerGetBody("GetAPIKeys", "/api-keys")
	if err != nil {
		return nil, err
	}
	list, _, err := decodeInto[APIKeyList]("GetAPIKeys", body)
	return list, err
}

// CreateAPIKey makes a key and returns it. Nothing else ever does.
func CreateAPIKey(want NewAPIKey) (*APIKey, string, error) {
	in, err := json.Marshal(want)
	if err != nil {
		return nil, "", err
	}
	var out struct {
		Item APIKey `json:"item"`
		Key  string `json:"key"`
	}
	if err := brokerWrite(http.MethodPost, "/api-keys", in, http.StatusCreated, &out); err != nil {
		return nil, "", err
	}
	if out.Key == "" {
		return nil, "", fmt.Errorf("the broker's answer has no key")
	}
	return &out.Item, out.Key, nil
}

// RevokeAPIKey ends a key. Doing it again changes nothing.
func RevokeAPIKey(id int64) (*APIKey, error) {
	var out struct {
		Item APIKey `json:"item"`
	}
	if err := brokerWrite(http.MethodDelete, "/api-keys/"+strconv.FormatInt(id, 10), nil, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return &out.Item, nil
}

func brokerWrite(method, path string, in []byte, want int, out any) error {
	req, err := http.NewRequest(method, BrokerBaseURL+path, bytes.NewReader(in))
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if BrokerAuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+BrokerAuthToken)
	}
	resp, err := brokerHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var eb brokerErrorBody
	switch resp.StatusCode {
	case want:
		return json.Unmarshal(body, out)
	case http.StatusUnauthorized, http.StatusForbidden:
		return &BrokerAuthError{Status: resp.StatusCode, TokenSet: BrokerAuthToken != ""}
	case http.StatusNotFound:
		_ = json.Unmarshal(body, &eb)
		return &NotFoundError{Code: eb.Error, Message: eb.Message}
	}
	if json.Unmarshal(body, &eb) == nil && eb.Message != "" {
		return fmt.Errorf("%s", eb.Message)
	}
	return fmt.Errorf("the broker returned HTTP %d", resp.StatusCode)
}
