package k8s

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	fakeclient "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
)

// IsPodReady is the gate that decides which broker pod the
// port-forwarder targets. The pre-fix inline check defaulted to
// "ready" and only flipped on an explicit Ready=False — so a
// freshly-created pod whose status.conditions slice was still empty
// got picked, and `kguardian gen networkpolicy` failed with a
// connection-refused error instead of waiting for the pod to come
// up.

func TestIsPodReady_NilReturnsFalse(t *testing.T) {
	assert.False(t, IsPodReady(nil))
}

func TestIsPodReady_NoConditionsReturnsFalse(t *testing.T) {
	// The bug case: a brand-new pod with no conditions populated.
	// Pre-fix returned true; must return false.
	assert.False(t, IsPodReady(&corev1.Pod{}),
		"a pod with NO Ready condition is not ready — it just hasn't been scheduled yet")
}

func TestIsPodReady_ReadyTrue(t *testing.T) {
	pod := &corev1.Pod{
		Status: corev1.PodStatus{
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodReady, Status: corev1.ConditionTrue},
			},
		},
	}
	assert.True(t, IsPodReady(pod))
}

func TestIsPodReady_ReadyFalse(t *testing.T) {
	pod := &corev1.Pod{
		Status: corev1.PodStatus{
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodReady, Status: corev1.ConditionFalse, Message: "readiness probe failed"},
			},
		},
	}
	assert.False(t, IsPodReady(pod))
}

func TestIsPodReady_ReadyUnknownReturnsFalse(t *testing.T) {
	// Ready=Unknown happens during a node partition — treat as
	// not-ready. The pod might be running but we can't reach it.
	pod := &corev1.Pod{
		Status: corev1.PodStatus{
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodReady, Status: corev1.ConditionUnknown},
			},
		},
	}
	assert.False(t, IsPodReady(pod))
}

func TestIsPodReady_OtherConditionsDontImplyReady(t *testing.T) {
	// PodScheduled / Initialized / ContainersReady are NOT the same
	// as Ready. The function must specifically check Type=Ready.
	pod := &corev1.Pod{
		Status: corev1.PodStatus{
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodScheduled, Status: corev1.ConditionTrue},
				{Type: corev1.PodInitialized, Status: corev1.ConditionTrue},
				{Type: corev1.ContainersReady, Status: corev1.ConditionTrue},
				// No PodReady condition!
			},
		},
	}
	assert.False(t, IsPodReady(pod),
		"PodScheduled / Initialized / ContainersReady do NOT imply Ready")
}

func TestIsPodReady_FindsReadyAmongOtherConditions(t *testing.T) {
	pod := &corev1.Pod{
		Status: corev1.PodStatus{
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodScheduled, Status: corev1.ConditionTrue},
				{Type: corev1.PodInitialized, Status: corev1.ConditionTrue},
				{Type: corev1.ContainersReady, Status: corev1.ConditionTrue},
				{Type: corev1.PodReady, Status: corev1.ConditionTrue},
			},
		},
	}
	assert.True(t, IsPodReady(pod))
}

func TestPortForward(t *testing.T) {
	// Test basic validation failures
	// Test nil config
	stopChan, errChan, done := PortForward(nil, "", "")
	select {
	case err := <-errChan:
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "nil Kubernetes configuration")
	case <-time.After(time.Second):
		t.Fatal("Expected error but none received")
	}
	<-done          // Wait for done signal
	close(stopChan) // Clean up

	// Test nil clientset
	nilClientConfig := &Config{
		Clientset: nil,
		Config:    &rest.Config{},
	}
	stopChan, errChan, done = PortForward(nilClientConfig, "", "")
	select {
	case err := <-errChan:
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "nil Kubernetes clientset")
	case <-time.After(time.Second):
		t.Fatal("Expected error but none received")
	}
	<-done          // Wait for done signal
	close(stopChan) // Clean up

	// Test nil REST config
	nilRestConfig := &Config{
		Clientset: &kubernetes.Clientset{},
		Config:    nil,
	}
	stopChan, errChan, done = PortForward(nilRestConfig, "", "")
	select {
	case err := <-errChan:
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "nil REST configuration")
	case <-time.After(time.Second):
		t.Fatal("Expected error but none received")
	}
	<-done          // Wait for done signal
	close(stopChan) // Clean up
}

func TestWriterFunc(t *testing.T) {
	// Test the writerFunc adapter
	var called bool
	var capturedData []byte

	// Create a writerFunc that captures the data
	w := writerFunc(func(p []byte) (int, error) {
		called = true
		capturedData = make([]byte, len(p))
		copy(capturedData, p)
		return len(p), nil
	})

	testData := []byte("test data")
	n, err := w.Write(testData)

	assert.NoError(t, err)
	assert.Equal(t, len(testData), n)
	assert.True(t, called)
	assert.Equal(t, testData, capturedData)
}

// The chart calls the Service kguardian-broker. The CLI looked for "broker"
// only, so every command that opens a port-forward failed on a chart install.
func TestFindBrokerService(t *testing.T) {
	svc := func(name string) *corev1.Service {
		return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "kguardian", Name: name}}
	}
	for _, tc := range []struct {
		has       []string
		ask, want string
	}{
		{has: []string{"kguardian-broker"}, want: "kguardian-broker"},
		{has: []string{"broker"}, want: "broker"},
		{has: []string{"broker", "kguardian-broker"}, want: "kguardian-broker"},
		{has: []string{"broker", "other"}, ask: "other", want: "other"},
		{has: []string{"broker"}, ask: "other"},
		{},
	} {
		cs := fakeclient.NewSimpleClientset()
		for _, n := range tc.has {
			_, err := cs.CoreV1().Services("kguardian").Create(context.Background(), svc(n), metav1.CreateOptions{})
			require.NoError(t, err)
		}
		got, err := findBrokerService(context.Background(), cs, "kguardian", tc.ask)
		if tc.want == "" {
			require.ErrorContains(t, err, "--broker-service")
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, tc.want, got.Name)
	}
}

// What the chart calls the Service is what the CLI looks for first.
func TestBrokerServiceNameIsTheCharts(t *testing.T) {
	values, err := os.ReadFile(filepath.Join("..", "..", "..", "charts", "kguardian", "values.yaml"))
	if os.IsNotExist(err) {
		t.Skip("the chart is not here")
	}
	require.NoError(t, err)
	assert.Regexp(t, regexp.MustCompile(`(?m)^    name: "?`+serviceNames[0]+`"?$`), string(values))
}

func TestReadToken(t *testing.T) {
	env := func(name, secret, key string) corev1.PodSpec {
		return corev1.PodSpec{Containers: []corev1.Container{{Env: []corev1.EnvVar{
			{Name: "RUST_LOG", Value: "info"},
			{Name: name, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: secret}, Key: key,
			}}},
		}}}}
	}
	cs := fakeclient.NewClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kg", Name: "tokens"},
		Data:       map[string][]byte{"ui": []byte("r-token\n"), "ingest": []byte("i-token")},
	})
	for name, c := range map[string]struct {
		spec corev1.PodSpec
		want string
	}{
		"scoped":         {env("BROKER_TOKEN_READ", "tokens", "ui"), "r-token"},
		"shared":         {env("BROKER_AUTH_TOKEN", "tokens", "ui"), "r-token"},
		"never ingest":   {env("BROKER_TOKEN_INGEST", "tokens", "ingest"), ""},
		"secret is gone": {env("BROKER_TOKEN_READ", "other", "ui"), ""},
		"auth is off":    {corev1.PodSpec{Containers: []corev1.Container{{}}}, ""},
	} {
		if got := readToken(context.Background(), cs, "kg", c.spec); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestForward_SaysWhyItFailed(t *testing.T) {
	for range 50 { // one select over both channels said "ready" half the time
		stop, err := Forward(context.Background(), nil, "", "")
		if err == nil || stop != nil {
			t.Fatal("a failed port-forward must not count as ready")
		}
	}
}
