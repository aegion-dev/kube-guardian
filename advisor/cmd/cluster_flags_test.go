package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A command that finds its cluster by itself ignores --context, and then
// writes a policy from the traffic of another cluster.
func TestCommandsFindTheirClusterThroughTheFlags(t *testing.T) {
	own := regexp.MustCompile(`rest\.InClusterConfig\(|clientcmd\.(BuildConfigFromFlags|NewNonInteractive|NewDefaultClientConfigLoadingRules)`)
	for _, dir := range []string{".", "../pkg/k8s", "../pkg/network"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		assert.NoError(t, err)
		assert.NotEmpty(t, files)
		for _, f := range files {
			if f == "cluster_flags_test.go" {
				continue
			}
			b, err := os.ReadFile(f)
			assert.NoError(t, err)
			assert.Empty(t, own.FindString(string(b)), f)
		}
	}
}
