package network

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	"github.com/kguardian-dev/kguardian/advisor/pkg/common"
	"github.com/stretchr/testify/assert"
	"k8s.io/apimachinery/pkg/types"
)

type mockConfigProvider struct {
	clientset interface{}
	dryRun    bool
	outputDir string
}

func (m *mockConfigProvider) GetClientset() interface{} { return m.clientset }
func (m *mockConfigProvider) IsDryRun() bool            { return m.dryRun }
func (m *mockConfigProvider) GetOutputDir() string      { return m.outputDir }

// brokerGives replaces the broker's answer about policies.
func brokerGives(t *testing.T, f func(namespace, name, kind string) (*api.PodPolicy, error)) {
	t.Helper()
	before := api.GetPodPolicyFunc
	api.GetPodPolicyFunc = f
	t.Cleanup(func() { api.GetPodPolicyFunc = before })
}

func TestGeneratePolicy_IsTheBrokers(t *testing.T) {
	const text = "# WARNING: x\nkind: NetworkPolicy\n"
	brokerGives(t, func(ns, name, kind string) (*api.PodPolicy, error) {
		assert.Equal(t, []string{"shop", "web-1", "kubernetes"}, []string{ns, name, kind})
		return &api.PodPolicy{Namespace: ns, PodName: name, Flows: 3, Policy: json.RawMessage("{}"), YAML: text}, nil
	})
	out, err := NewPolicyService(&mockConfigProvider{}).GeneratePolicy("shop", "web-1", StandardPolicy)
	assert.NoError(t, err)
	assert.Equal(t, &PolicyOutput{YAML: []byte(text), PodName: "web-1", Namespace: "shop", Type: StandardPolicy}, out)
}

// Without traffic the broker's policy denies everything. Nobody asked for that.
func TestGeneratePolicy_NothingObserved(t *testing.T) {
	brokerGives(t, func(ns, name, _ string) (*api.PodPolicy, error) {
		return &api.PodPolicy{Namespace: ns, PodName: name}, nil
	})
	_, err := NewPolicyService(&mockConfigProvider{}).GeneratePolicy("shop", "web-1", StandardPolicy)
	assert.ErrorContains(t, err, "no traffic data found for pod web-1")
}

// One pod that fails does not keep the others from getting a policy, and the
// first error is the one reported.
func TestBatchGenerateAndHandlePolicies(t *testing.T) {
	first := errors.New("first")
	var asked []string
	brokerGives(t, func(ns, name, _ string) (*api.PodPolicy, error) {
		asked = append(asked, ns+"/"+name)
		switch name {
		case "a":
			return nil, first
		case "c":
			return nil, errors.New("second")
		}
		return &api.PodPolicy{Namespace: ns, PodName: name, Flows: 1, YAML: "kind: NetworkPolicy\n"}, nil
	})
	s := NewPolicyService(&mockConfigProvider{})
	pods := []types.NamespacedName{{Namespace: "x", Name: "a"}, {Namespace: "x", Name: "b"}, {Namespace: "y", Name: "c"}}
	assert.Equal(t, first, s.BatchGenerateAndHandlePolicies(pods, StandardPolicy))
	assert.Equal(t, []string{"x/a", "x/b", "y/c"}, asked)
	assert.NoError(t, s.BatchGenerateAndHandlePolicies(nil, StandardPolicy))
}

func TestHandlePolicyOutput_DryRunNoDir(t *testing.T) {
	// --- Setup Mocks ---
	origCommonPrint := common.PrintDryRunMessageFunc // Use exported func var
	printCalled := false
	common.PrintDryRunMessageFunc = func(resourceType, name string, content []byte, outputDir string) {
		printCalled = true
		assert.Equal(t, "standard-networkpolicy", resourceType)
		assert.Equal(t, "test-pod", name)
		assert.NotEmpty(t, content)
		assert.Empty(t, outputDir)
	}
	defer func() { common.PrintDryRunMessageFunc = origCommonPrint }()

	mockConfig := &mockConfigProvider{dryRun: true, outputDir: ""}
	service := NewPolicyService(mockConfig)

	output := &PolicyOutput{
		PodName:   "test-pod",
		Namespace: "default",
		Type:      StandardPolicy,
		YAML:      []byte("kind: NetworkPolicy"),
	}
	// --- End Mocks ---

	err := service.HandlePolicyOutput(output)
	assert.NoError(t, err)
	assert.True(t, printCalled)
}

func TestHandlePolicyOutput_DryRunSaveFile(t *testing.T) {
	// --- Setup Mocks ---
	origCommonPrint := common.PrintDryRunMessageFunc // Use exported func var
	printCalled := false
	common.PrintDryRunMessageFunc = func(resourceType, name string, content []byte, outputDir string) {
		printCalled = true
		assert.Equal(t, "test-dir", outputDir)
	}
	defer func() { common.PrintDryRunMessageFunc = origCommonPrint }()

	origCommonSave := common.SaveToFileFunc // Use exported func var
	saveCalled := false
	common.SaveToFileFunc = func(outputDir, resourceType, namespace, name string, content []byte) (string, error) {
		saveCalled = true
		assert.Equal(t, "test-dir", outputDir)
		assert.Equal(t, "standard-networkpolicy", resourceType)
		assert.Equal(t, "default", namespace)
		assert.Equal(t, "test-pod", name)
		assert.Equal(t, []byte("kind: NetworkPolicy"), content)
		return "test-dir/file.yaml", nil
	}
	defer func() { common.SaveToFileFunc = origCommonSave }()

	mockConfig := &mockConfigProvider{dryRun: true, outputDir: "test-dir"}
	service := NewPolicyService(mockConfig)

	output := &PolicyOutput{
		PodName:   "test-pod",
		Namespace: "default",
		Type:      StandardPolicy,
		YAML:      []byte("kind: NetworkPolicy"),
	}
	// --- End Mocks ---

	err := service.HandlePolicyOutput(output)
	assert.NoError(t, err)
	assert.True(t, saveCalled)
	assert.True(t, printCalled)
}

func TestHandlePolicyOutput_ApplyMode(t *testing.T) {
	// --- Setup Mocks ---
	origCommonPrint := common.PrintDryRunMessageFunc // Use exported func var
	printCalled := false
	common.PrintDryRunMessageFunc = func(resourceType, name string, content []byte, outputDir string) {
		printCalled = true // Should NOT be called
	}
	defer func() { common.PrintDryRunMessageFunc = origCommonPrint }()

	origCommonSave := common.SaveToFileFunc // Use exported func var
	saveCalled := false
	common.SaveToFileFunc = func(outputDir, resourceType, namespace, name string, content []byte) (string, error) {
		saveCalled = true
		return "test-dir/file.yaml", nil
	}
	defer func() { common.SaveToFileFunc = origCommonSave }()

	mockConfig := &mockConfigProvider{dryRun: false, outputDir: "test-dir"}
	service := NewPolicyService(mockConfig)

	output := &PolicyOutput{
		PodName:   "test-pod",
		Namespace: "default",
		Type:      StandardPolicy,
		YAML:      []byte("kind: NetworkPolicy"),
	}
	// --- End Mocks ---

	err := service.HandlePolicyOutput(output)
	assert.NoError(t, err)
	assert.True(t, saveCalled)
	assert.False(t, printCalled)
	// TODO: Add assertions for Apply logic when implemented
}

func TestHandlePolicyOutput_SaveError(t *testing.T) {
	// --- Setup Mocks ---
	origCommonSave := common.SaveToFileFunc // Use exported func var
	common.SaveToFileFunc = func(outputDir, resourceType, namespace, name string, content []byte) (string, error) {
		return "", assert.AnError // Simulate save error
	}
	defer func() { common.SaveToFileFunc = origCommonSave }()

	mockConfig := &mockConfigProvider{dryRun: true, outputDir: "test-dir"}
	service := NewPolicyService(mockConfig)
	output := &PolicyOutput{YAML: []byte("test")}
	// --- End Mocks ---

	err := service.HandlePolicyOutput(output)
	assert.Error(t, err)
	assert.Equal(t, assert.AnError, err)
}

func TestInitOutputDirectory(t *testing.T) {
	// --- Setup Mocks ---
	origHandleDir := common.HandleOutputDirFunc // Use exported func var
	handleDirCalled := false
	var capturedDir string
	common.HandleOutputDirFunc = func(outputDir, resourceTypePlural string) error {
		handleDirCalled = true
		capturedDir = outputDir
		assert.Equal(t, "Network policies", resourceTypePlural)
		return nil
	}
	defer func() { common.HandleOutputDirFunc = origHandleDir }()
	// --- End Mocks ---

	// Test with dir
	mockConfigWithDir := &mockConfigProvider{outputDir: "out"}
	serviceWithDir := NewPolicyService(mockConfigWithDir)
	err := serviceWithDir.InitOutputDirectory()
	assert.NoError(t, err)
	assert.True(t, handleDirCalled)
	assert.Equal(t, "out", capturedDir)

	// Test without dir
	handleDirCalled = false // Reset flag
	mockConfigNoDir := &mockConfigProvider{outputDir: ""}
	serviceNoDir := NewPolicyService(mockConfigNoDir)
	err = serviceNoDir.InitOutputDirectory()
	assert.NoError(t, err)
	assert.True(t, handleDirCalled)
	assert.Equal(t, "", capturedDir)

	// Test HandleOutputDir error
	common.HandleOutputDirFunc = func(outputDir, resourceTypePlural string) error {
		return assert.AnError
	}
	err = serviceWithDir.InitOutputDirectory()
	assert.Error(t, err)
	assert.Equal(t, assert.AnError, err)
}
