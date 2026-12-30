package inventory

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// While the server behind an API is down, discovery names the group and none of
// its versions.
func TestAGroupWithoutVersionsMayBeInUse(t *testing.T) {
	if !InUse(context.Background(), nil, nil, metav1.APIGroup{Name: "route.openshift.io"}, []string{"routes"}) {
		t.Error("what cannot be read counts as in use")
	}
}
