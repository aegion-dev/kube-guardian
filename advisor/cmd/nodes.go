package cmd

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	"github.com/spf13/cobra"
)

var (
	nodesCheck  string
	nodesOutput string
)

var nodesCmd = &cobra.Command{
	Use:   "nodes",
	Short: "Show how the kubelets and the control plane are configured",
	Long: `Show the checks of each node's kubelet and of the control plane: the API server,
controller manager, scheduler and etcd. They are off unless the chart value
controller.nodeChecks.enabled is true.

A check is "passing" only when every node it applies to passed. "unknown" means
a node has not reported for two hours, or a setting could not be read. "not
seen" means no node runs that component as a process of its own, as with a
managed control plane or k3s. Neither is a pass. On EKS, GKE and AKS the chart value
evaluator.managedCluster asks the provider about the control plane.

Examples:
  kubectl kguardian nodes
  kubectl kguardian nodes --check kubeletFiles
  kubectl kguardian nodes -o csv > nodes.csv`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		output, err := parseOutput(nodesOutput, "table", "json", "yaml", "csv")
		if err != nil {
			return err
		}
		if nodesCheck != "" && output != "table" {
			return errors.New("--check prints a table")
		}
		closeFn, err := connectBroker(cmd)
		if err != nil {
			return err
		}
		defer closeFn()
		return nodeChecks(nodesCheck, output, os.Stdout, os.Stderr)
	},
}

func init() {
	rootCmd.AddCommand(nodesCmd)
	nodesCmd.Flags().StringVar(&nodesCheck, "check", "", "Show the result of this check on each node")
	nodesCmd.Flags().StringVarP(&nodesOutput, "output", "o", "table", "Output format: table, json, yaml or csv")
}

func nodeChecks(check, output string, out, errOut io.Writer) error {
	r, raw, err := api.GetNodeChecks()
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			return errors.New("this broker has no node checks: upgrade it")
		}
		return brokerReadErr("reading the node checks", err)
	}
	if output == "json" || output == "yaml" {
		return writeRaw(out, raw, output)
	}
	if len(r.Nodes) == 0 && r.ManagedCluster == nil {
		_, _ = fmt.Fprintln(errOut, "warning: no node has reported; set controller.nodeChecks.enabled=true in the chart")
	}
	if output == "csv" {
		return nodeChecksCSV(r, out, errOut)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if check != "" {
		for _, c := range r.Checks {
			if !strings.EqualFold(c.ID, check) {
				continue
			}
			_, _ = fmt.Fprintf(out, "%s: %s\n\n", cell(c.Title), nodeStatus(c.Status))
			_, _ = fmt.Fprintln(w, "NODE\tRESULT\tWHY")
			for _, n := range c.Nodes {
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", cell(n.Node), cell(n.Status), cell(n.Detail))
			}
			warnNamed(errOut, c)
			return w.Flush()
		}
		return fmt.Errorf("there is no check named %q", check)
	}
	_, _ = fmt.Fprintf(out, "Nodes: %d\n", len(r.Nodes))
	if m := r.ManagedCluster; m != nil {
		old := ""
		if m.Stale {
			old = " (not read for over two hours)"
		}
		_, _ = fmt.Fprintf(out, "Control plane: %s%s\n", cell(m.Name), old)
	}
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(w, "COMPONENT\tCHECK\tSTATUS\tPASS\tFAIL\tUNKNOWN\tTITLE")
	for _, c := range r.Checks {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%d\t%s\n", cell(c.Component), cell(c.ID), nodeStatus(c.Status), c.Pass, c.Fail, c.Unknown, cell(c.Title))
	}
	return w.Flush()
}

func nodeStatus(s string) string {
	if s == "notSeen" {
		return "not seen"
	}
	return cell(s)
}

func warnNamed(errOut io.Writer, c api.NodeCheck) {
	if n := c.Pass + c.Fail + c.Unknown; n > len(c.Nodes) {
		_, _ = fmt.Fprintf(errOut, "warning: %s has results from %d nodes; only %d are listed, failing ones first\n", cell(c.ID), n, len(c.Nodes))
	}
}

func nodeChecksCSV(r *api.NodeChecks, out, errOut io.Writer) error {
	w := csv.NewWriter(out)
	_ = w.Write([]string{"component", "check", "title", "check_status", "node", "result", "why"})
	for _, c := range r.Checks {
		head := []string{csvCell(c.Component), csvCell(c.ID), csvCell(c.Title), csvCell(nodeStatus(c.Status))}
		if len(c.Nodes) == 0 {
			_ = w.Write(append(head, "", "", ""))
		}
		for _, n := range c.Nodes {
			_ = w.Write(append(head[:4:4], csvCell(n.Node), csvCell(n.Status), csvCell(n.Detail)))
		}
		warnNamed(errOut, c)
	}
	w.Flush()
	return w.Error()
}
