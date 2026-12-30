package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Two namespaces have a pod redis-0. A broker that knows of namespaces is asked
// for the one; the rows of the other are dropped if it answers with both.
func TestAPodIsAskedForWithItsNamespace(t *testing.T) {
	asked := []string{}
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.RequestURI())
		switch r.URL.Path {
		case "/pod/traffic/redis-0":
			_, _ = w.Write([]byte(`[{"uuid":"a","pod_name":"redis-0","pod_namespace":"prod"},
				{"uuid":"b","pod_name":"redis-0","pod_namespace":"staging"}]`))
		case "/pod/syscalls/redis-0":
			_, _ = w.Write([]byte(`[{"pod_name":"redis-0","pod_namespace":"staging","syscalls":"ptrace","arch":"x86_64"},
				{"pod_name":"redis-0","pod_namespace":"prod","syscalls":"read","arch":"x86_64"}]`))
		}
	}))
	defer broker.Close()
	prev := BrokerBaseURL
	BrokerBaseURL = broker.URL
	defer func() { BrokerBaseURL = prev }()

	rows, err := getRealPodTraffic("prod", "redis-0")
	assert.NoError(t, err)
	if assert.Len(t, rows, 1) {
		assert.Equal(t, "a", rows[0].UUID)
	}
	calls, err := GetPodSysCall("prod", "redis-0")
	assert.NoError(t, err)
	assert.Equal(t, []string{"read"}, calls.Syscalls)
	_, err = GetPodSysCall("dev&x=1", "redis-0")
	assert.Error(t, err)
	assert.Equal(t, []string{
		"/pod/traffic/redis-0?namespace=prod",
		"/pod/syscalls/redis-0?namespace=prod",
		"/pod/syscalls/redis-0?namespace=dev%26x%3D1",
	}, asked)
}
