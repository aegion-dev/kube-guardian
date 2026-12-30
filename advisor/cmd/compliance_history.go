package cmd

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	"github.com/spf13/cobra"
)

var (
	complianceHistoryFramework string
	complianceHistoryDays      int
	complianceHistoryOutput    string
)

var complianceHistoryCmd = &cobra.Command{
	Use:   "history",
	Short: "Show how a framework's controls changed from day to day",
	Long: `Show the compliance report over time: how many controls were passing, failing,
accepted or unknown at the end of each day (UTC), then the controls that differ
between the first and the last day shown.

The broker keeps counts, not the workloads behind them. A day it recorded
nothing on is left out.

Examples:
  kubectl kguardian compliance history --framework cis
  kubectl kguardian compliance history --framework pci-dss -n payments --days 365 -o csv`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		output, err := parseOutput(complianceHistoryOutput, "table", "json", "yaml", "csv")
		if err != nil {
			return err
		}
		if complianceHistoryFramework == "" {
			return errors.New("--framework is required: nsa-cisa, mitre-attack, cis, pci-dss, soc2, iso-27001, nist-800-53, nist-800-190, nist-800-171 or nist-csf")
		}
		if complianceHistoryDays < 1 {
			return errors.New("--days must be at least 1")
		}
		closeFn, err := connectBroker(cmd)
		if err != nil {
			return err
		}
		defer closeFn()
		return complianceHistory(strings.ToLower(complianceHistoryFramework), explicitNamespace(cmd), complianceHistoryDays, output, os.Stdout, os.Stderr)
	},
}

func init() {
	complianceCmd.AddCommand(complianceHistoryCmd)
	complianceHistoryCmd.Flags().StringVar(&complianceHistoryFramework, "framework", "", "The framework: nsa-cisa, mitre-attack, cis, pci-dss, soc2, iso-27001, nist-800-53, nist-800-190, nist-800-171 or nist-csf")
	complianceHistoryCmd.Flags().IntVar(&complianceHistoryDays, "days", 90, "How many days back to show")
	complianceHistoryCmd.Flags().StringVarP(&complianceHistoryOutput, "output", "o", "table", "Output format: table, json, yaml or csv")
}

func complianceHistory(framework, namespace string, days int, output string, out, errOut io.Writer) error {
	h, raw, err := api.GetComplianceHistory(framework, namespace, days)
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			return errors.New("this broker keeps no compliance history: upgrade it")
		}
		return brokerReadErr("reading the compliance history", err)
	}
	if output == "json" || output == "yaml" {
		return writeRaw(out, raw, output)
	}
	if len(h.Days) == 0 {
		msg := "nothing recorded in that time"
		if h.KeptDays == 0 {
			msg = "history is off (broker.compliance.historyDays is 0)"
		}
		_, _ = fmt.Fprintf(errOut, "warning: %s\n", msg)
	}
	for i := 1; i < len(h.Days); i++ {
		if a, b := h.Days[i-1].BrokerVersion, h.Days[i].BrokerVersion; a != b {
			_, _ = fmt.Fprintf(errOut, "note: the broker went from %s to %s by %s; its checks may have changed\n", cell(a), cell(b), cell(h.Days[i].Day))
		}
	}
	if output == "csv" {
		return complianceHistoryCSV(h, out)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "DAY\tPASSING\tFAILING\tACCEPTED\tUNKNOWN\tWORKLOADS\tWITH EVIDENCE")
	for _, d := range h.Days {
		s := d.Summary
		_, _ = fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%d\n", cell(d.Day), s.Passing, s.Failing, s.Accepted, s.Unknown, d.Workloads.Total, d.Workloads.Evaluated)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(h.Days) < 2 {
		return nil
	}
	first, last := cell(h.Days[0].Day), cell(h.Days[len(h.Days)-1].Day)
	if len(h.Changes) == 0 {
		_, err := fmt.Fprintf(out, "\nNo control changed between %s and %s.\n", first, last)
		return err
	}
	_, _ = fmt.Fprintf(out, "\nChanged between %s and %s:\n\n", first, last)
	_, _ = fmt.Fprintln(w, "CONTROL\tBEFORE\tNOW\tFAILING WORKLOADS\tTITLE")
	for _, c := range h.Changes {
		before, now, was, is := "-", "-", "-", "-"
		if c.From != nil {
			before, was = c.From.Status, strconv.Itoa(c.From.Fail)
		}
		if c.To != nil {
			now, is = c.To.Status, strconv.Itoa(c.To.Fail)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s to %s\t%s\n", cell(c.ID), cell(before), cell(now), was, is, cell(c.Title))
	}
	return w.Flush()
}

func complianceHistoryCSV(h *api.ComplianceHistory, out io.Writer) error {
	w := csv.NewWriter(out)
	_ = w.Write([]string{"framework", "day", "control", "control_status", "pass", "fail", "accepted", "unknown", "workloads", "with_evidence", "broker_version"})
	for _, d := range h.Days {
		ids := make([]string, 0, len(d.Controls))
		for id := range d.Controls {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			c := d.Controls[id]
			_ = w.Write([]string{csvCell(h.Name), csvCell(d.Day), csvCell(id), csvCell(c.Status), strconv.Itoa(c.Pass), strconv.Itoa(c.Fail), strconv.Itoa(c.Accepted), strconv.Itoa(c.Unknown), strconv.Itoa(d.Workloads.Total), strconv.Itoa(d.Workloads.Evaluated), csvCell(d.BrokerVersion)})
		}
	}
	w.Flush()
	return w.Error()
}
