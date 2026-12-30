package cmd

import (
	"testing"

	"github.com/spf13/cobra"
)

// -n belongs to the kubeconfig flags, which every command reads the namespace
// from. A command with a flag of the same name hides it: the value goes nowhere
// and the command works in the current namespace.
func TestNoCommandHidesTheNamespaceFlag(t *testing.T) {
	global := rootCmd.PersistentFlags().Lookup("namespace")
	if global == nil {
		t.Fatal("there is no global --namespace")
	}
	var visit func(c *cobra.Command)
	visit = func(c *cobra.Command) {
		if f := c.LocalNonPersistentFlags().Lookup("namespace"); f != nil {
			t.Errorf("%s has a --namespace of its own", c.CommandPath())
		}
		for _, sub := range c.Commands() {
			visit(sub)
		}
	}
	visit(rootCmd)

	if err := networkPolicyCmd.ParseFlags([]string{"web-0", "-n", "shop"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = global.Value.Set(""); global.Changed = false })
	if got, _, err := kubeConfigFlags.ToRawKubeConfigLoader().Namespace(); err != nil || got != "shop" {
		t.Errorf("-n shop: got %q, %v", got, err)
	}
}
