package k8s

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"k8s.io/cli-runtime/pkg/genericclioptions"
)

const twoClusters = `
apiVersion: v1
kind: Config
clusters:
- {name: one, cluster: {server: "https://one.example.com"}}
- {name: two, cluster: {server: "https://two.example.com"}}
users:
- {name: u, user: {token: t}}
contexts:
- {name: one, context: {cluster: one, user: u}}
- {name: two, context: {cluster: two, user: u}}
current-context: one
`

func TestNewConfigFollowsKubectlFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	assert.NoError(t, os.WriteFile(path, []byte(twoClusters), 0o600))
	t.Setenv("KUBECONFIG", "")

	for context, want := range map[string]string{"": "https://one.example.com", "two": "https://two.example.com"} {
		flags := genericclioptions.NewConfigFlags(true)
		flags.KubeConfig, flags.Context = &path, &context
		config, err := NewConfig(flags)
		assert.NoError(t, err)
		assert.Equal(t, want, config.Config.Host)
		assert.NotNil(t, config.Clientset)
	}
}
