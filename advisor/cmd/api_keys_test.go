package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
)

func TestAPIKeys(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization")+" "+string(body))
		switch {
		case r.Header.Get("Authorization") != "Bearer adm":
			w.WriteHeader(http.StatusForbidden)
		case r.Method == http.MethodPost && strings.Contains(string(body), "taken"):
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"name_taken","message":"there is a key with this name"}`)
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"key":"kgk_secret","item":{"id":3,"name":"grafana","expiresAt":"2027-03-01T00:00:00Z"}}`)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not_found","message":"there is no such key"}`)
		default:
			_, _ = io.WriteString(w, `{"enabled":false,"items":[
{"id":3,"name":"a\u001b[31m","hint":"kgk_aa","namespaces":["shop"],"clusters":["staging","lab"],"createdBy":"","expiresAt":"2027-03-01T00:00:00Z","lastUsedAt":"2026-12-30T00:00:00Z"},
{"id":2,"name":"b","hint":"kgk_bb","namespaces":null,"createdBy":"ann","expiresAt":"2026-12-01T00:00:00.5Z"},
{"id":1,"name":"c","hint":"kgk_cc","namespaces":null,"createdBy":"ann","expiresAt":"2027-12-01T00:00:00Z","revokedAt":"2026-12-02T00:00:00Z"}]}`)
		}
	}))
	defer srv.Close()
	url, token := api.BrokerBaseURL, api.BrokerAuthToken
	defer func() { api.BrokerBaseURL, api.BrokerAuthToken = url, token }()
	api.BrokerBaseURL, api.BrokerAuthToken = srv.URL, "adm"

	var out, errOut bytes.Buffer
	if err := createAPIKey(api.NewAPIKey{Name: "grafana", ExpiresInDays: 90, Clusters: []string{"staging"}}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if out.String() != "kgk_secret\n" || strings.Contains(errOut.String(), "kgk_") || !strings.Contains(errOut.String(), "2027-03-01") {
		t.Errorf("%q %q", out.String(), errOut.String())
	}
	if want := `POST /api-keys Bearer adm {"name":"grafana","expiresInDays":90,"clusters":["staging"]}`; got[0] != want {
		t.Errorf("sent %q", got[0])
	}
	if err := createAPIKey(api.NewAPIKey{Name: "taken"}, &out, &errOut); err == nil || err.Error() != "there is a key with this name" {
		t.Errorf("%v", err)
	}
	if _, err := api.RevokeAPIKey(9); err == nil || apiKeysErr(err).Error() != "there is no such key" {
		t.Errorf("%v", err)
	}
	out.Reset()
	errOut.Reset()
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	if err := listAPIKeys("table", now, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"a?[31m", "valid until 2027-03-01", "expired 2026-12-01", "revoked 2026-12-02", "shop", "staging,lab", "never", "2026-12-30T00:00Z"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	if !strings.Contains(errOut.String(), "takes no API keys") {
		t.Errorf("%q", errOut.String())
	}
	out.Reset()
	if err := listAPIKeys("json", now, &out, &errOut); err != nil || !json.Valid(out.Bytes()) {
		t.Errorf("%v %s", err, out.String())
	}
	api.BrokerAuthToken = "other"
	if err := listAPIKeys("table", now, &out, &errOut); err == nil || !strings.Contains(err.Error(), "admin or apikeys token") {
		t.Errorf("%v", err)
	}
}
