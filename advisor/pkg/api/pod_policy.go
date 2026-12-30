package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
)

// PodPolicy is the policy the broker generated for a pod
// (GET /pod/policy/{name}).
type PodPolicy struct {
	Namespace    string `json:"namespace"`
	PodName      string `json:"podName"`
	WorkloadKind string `json:"workloadKind"`
	WorkloadName string `json:"workloadName"`
	// Flows is how many connections it was made from.
	Flows int `json:"flows"`
	// Truncated is true when there are more: the newest are in it.
	Truncated bool            `json:"truncated"`
	Policy    json.RawMessage `json:"policy"`
	Comments  json.RawMessage `json:"comments"`
	YAML      string          `json:"yaml"`
}

// GetPodPolicyFunc is replaced in tests.
var GetPodPolicyFunc = getRealPodPolicy

// GetPodPolicy asks the broker for a pod's policy; kind is "kubernetes" or
// "cilium".
func GetPodPolicy(namespace, podName, kind string) (*PodPolicy, error) {
	return GetPodPolicyFunc(namespace, podName, kind)
}

func getRealPodPolicy(namespace, podName, kind string) (*PodPolicy, error) {
	q := url.Values{"type": {kind}}
	setNonEmpty(q, "namespace", namespace)
	body, err := brokerGetBody("GetPodPolicy", withQuery("/pod/policy/"+url.PathEscape(podName), q))
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("no record of pod %s, or the broker is older than 1.21.0 (chart 1.30.0) and has no policies to give: %w", podName, err)
	}
	if err != nil {
		return nil, err
	}
	p, _, err := decodeInto[PodPolicy]("GetPodPolicy", body)
	return p, err
}
