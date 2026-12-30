package cmd

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"text/tabwriter"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	"github.com/spf13/cobra"
)

var nodePackagesOutput string

var nodePackagesCmd = &cobra.Command{
	Use:   "packages [NODE]",
	Short: "Show known vulnerabilities in the software of the nodes themselves",
	Long: `Show how many packages each node has and how many known vulnerabilities they have.
Name a node to list them. This is off unless the chart value
nodeCatalog.nodePackages is true.

"not compared yet" means that no result is known, not that there is nothing to
find. Packages that advisories have no exact name for cannot be compared; they
are counted under NOT COMPARED. "partial" means the node may have packages that
are not listed.

Examples:
  kubectl kguardian nodes packages
  kubectl kguardian nodes packages worker-1
  kubectl kguardian nodes packages worker-1 -o csv > worker-1.csv`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		output, err := parseOutput(nodePackagesOutput, "table", "json", "yaml", "csv")
		if err != nil {
			return err
		}
		closeFn, err := connectBroker(cmd)
		if err != nil {
			return err
		}
		defer closeFn()
		if len(args) == 1 {
			return nodePackageDetail(args[0], output, os.Stdout, os.Stderr)
		}
		return nodePackages(output, os.Stdout, os.Stderr)
	},
}

func init() {
	nodesCmd.AddCommand(nodePackagesCmd)
	nodePackagesCmd.Flags().StringVarP(&nodePackagesOutput, "output", "o", "table", "Output format: table, json, yaml or csv")
}

func warnKernel(errOut io.Writer, n api.NodePackages) {
	if n.NewerKernel != "" {
		_, _ = fmt.Fprintf(errOut, "warning: %s: kernel %s is installed but not running; its fixes apply after a restart\n", cell(n.Name), cell(n.NewerKernel))
	}
}

func listState(n api.NodePackages) string {
	switch {
	case n.Stale:
		return "out of date"
	case !n.Complete:
		return "partial"
	}
	return "complete"
}

// severityCells never shows a 0 for something that was not compared.
func severityCells(c *api.SeverityCounts) []string {
	if c == nil {
		return []string{"?", "?", "?", "?", "?", "?", "?"}
	}
	out := []string{"?"}
	if c.Urgent != nil {
		out[0] = strconv.Itoa(*c.Urgent)
	}
	for _, n := range []int{c.KEV, c.Critical, c.High, c.Medium, c.Low, c.Unknown} {
		out = append(out, strconv.Itoa(n))
	}
	return out
}

func nodePackages(output string, out, errOut io.Writer) error {
	r, raw, err := api.GetNodePackages()
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			return errors.New("this broker has no node packages: upgrade it")
		}
		return brokerReadErr("reading the node packages", err)
	}
	if output == "json" || output == "yaml" {
		return writeRaw(out, raw, output)
	}
	if len(r.Nodes) == 0 {
		_, _ = fmt.Fprintln(errOut, "warning: no node has reported; set nodeCatalog.enabled=true and nodeCatalog.nodePackages=true in the chart")
	}
	pending := 0
	rows := [][]string{}
	for _, n := range r.Nodes {
		if n.Counts == nil {
			pending++
		}
		os := n.OS.Name
		if os == "" {
			os = n.OS.ID
		}
		row := []string{n.Name, os, n.Kernel, listState(n), strconv.Itoa(n.Packages), strconv.Itoa(n.NotCompared)}
		rows = append(rows, append(row, severityCells(n.Counts)...))
	}
	if pending > 0 {
		_, _ = fmt.Fprintf(errOut, "warning: %d of %d nodes were not compared with the vulnerability database yet; this needs supplychain.grype.enabled=true\n", pending, len(r.Nodes))
	}
	for _, n := range r.Nodes {
		if !n.Complete {
			_, _ = fmt.Fprintf(errOut, "warning: %s: %s\n", cell(n.Name), cell(n.Reason))
		}
		warnKernel(errOut, n)
	}
	return writeRows(output, out,
		[]string{"NODE", "OS", "KERNEL", "LIST", "PACKAGES", "NOT COMPARED", "URGENT", "KEV", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNRATED"}, rows)
}

func nodePackageDetail(node, output string, out, errOut io.Writer) error {
	r, raw, err := api.GetNodePackageDetail(node)
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			return fmt.Errorf("node %q has not reported its packages; see kubectl kguardian nodes packages", node)
		}
		return brokerReadErr("reading the node's packages", err)
	}
	if output == "json" || output == "yaml" {
		return writeRaw(out, raw, output)
	}
	if output == "table" {
		_, _ = fmt.Fprintf(out, "%s: %s, kernel %s, %d packages (%s)\n", cell(r.Name), cell(r.OS.Name), cell(r.Kernel), r.Packages, listState(r.NodePackages))
	}
	if !r.Complete {
		_, _ = fmt.Fprintf(errOut, "warning: there may be packages that are not listed: %s\n", cell(r.Reason))
	}
	warnKernel(errOut, r.NodePackages)
	if r.NotCompared > 0 {
		_, _ = fmt.Fprintf(errOut, "warning: %d packages could not be compared; -o json names them\n", r.NotCompared)
	}
	if r.Counts == nil {
		_, _ = fmt.Fprintln(errOut, "warning: not compared with the vulnerability database yet")
		return nil
	}
	if r.TotalFindings > len(r.Findings) {
		_, _ = fmt.Fprintf(errOut, "warning: %d findings; only the %d most urgent are listed\n", r.TotalFindings, len(r.Findings))
	}
	if output == "table" {
		_, _ = fmt.Fprintln(out)
	}
	rows := [][]string{}
	for _, f := range r.Findings {
		kev, epss := "", ""
		if f.KEV {
			kev = "yes"
		}
		if f.EPSS != nil {
			epss = fmt.Sprintf("%.3f", *f.EPSS)
		}
		rows = append(rows, []string{f.Severity, f.ID, f.Package, f.Version, f.FixedVersion, kev, epss})
	}
	return writeRows(output, out, []string{"SEVERITY", "ID", "PACKAGE", "INSTALLED", "FIXED IN", "KEV", "EPSS"}, rows)
}

func writeRows(output string, out io.Writer, head []string, rows [][]string) error {
	if output == "csv" {
		w := csv.NewWriter(out)
		_ = w.Write(head)
		for _, r := range rows {
			for i := range r {
				r[i] = csvCell(r[i])
			}
			_ = w.Write(r)
		}
		w.Flush()
		return w.Error()
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	line := func(r []string) {
		for i, c := range r {
			if i > 0 {
				_, _ = fmt.Fprint(w, "\t")
			}
			_, _ = fmt.Fprint(w, cell(c))
		}
		_, _ = fmt.Fprintln(w)
	}
	line(head)
	for _, r := range rows {
		line(r)
	}
	return w.Flush()
}
