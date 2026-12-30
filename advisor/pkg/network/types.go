package network

// PolicyType represents the type of network policy
type PolicyType string

const (
	// StandardPolicy is the standard Kubernetes NetworkPolicy
	StandardPolicy PolicyType = "standard"
	// CiliumPolicy is the Cilium NetworkPolicy
	CiliumPolicy PolicyType = "cilium"
)

// brokerKind is what the broker calls it.
func (t PolicyType) brokerKind() string {
	if t == CiliumPolicy {
		return "cilium"
	}
	return "kubernetes"
}

// PolicyOutput represents the output of policy generation
type PolicyOutput struct {
	YAML      []byte
	PodName   string
	Namespace string
	Type      PolicyType
}

// ConfigProvider provides configuration for policy generation
type ConfigProvider interface {
	// GetClientset returns the Kubernetes clientset
	GetClientset() interface{}
	// IsDryRun returns whether we're in dry run mode
	IsDryRun() bool
	// GetOutputDir returns the output directory
	GetOutputDir() string
}
