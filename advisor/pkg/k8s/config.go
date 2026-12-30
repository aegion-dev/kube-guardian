package k8s

import (
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// ConfigKey is used to store/retrieve *Config in context
type contextKey string

const ConfigKey contextKey = "k8sConfig"

// Config holds the Kubernetes configuration
type Config struct {
	Clientset   *kubernetes.Clientset
	ConfigFlags *genericclioptions.ConfigFlags
	Config      *rest.Config
	DryRun      bool
	OutputDir   string
	// UseToken takes the read token that the port-forward found in the
	// cluster. Nil when the user gave one.
	UseToken func(string)
}

// NewConfig connects to the cluster that kubectl's own flags name (--context,
// --kubeconfig, --as and the rest), then the kubeconfig, then the pod it runs in.
// Every command uses it: one that finds its cluster in another way ignores
// those flags and reads the wrong cluster.
func NewConfig(configFlags *genericclioptions.ConfigFlags) (*Config, error) {
	config, err := configFlags.ToRESTConfig()
	if err != nil {
		return nil, err
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, err
	}

	return &Config{
		Clientset:   clientset,
		ConfigFlags: configFlags,
		Config:      config,
	}, nil
}
