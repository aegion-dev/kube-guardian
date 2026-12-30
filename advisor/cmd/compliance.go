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
	complianceFramework string
	complianceControl   string
	complianceOutput    string
)

var complianceCmd = &cobra.Command{
	Use:   "compliance",
	Short: "Report what kguardian's checks show for CIS, NSA/CISA, MITRE ATT&CK, PCI DSS, SOC 2, ISO 27001 and NIST",
	Long: `Report how the running workloads stand against framework controls, from the
checks kguardian already makes on every workload profile.

Without flags it prints a summary per framework. --framework lists that
framework's controls, --control the workloads or nodes behind one control.

A control is "passing" only when every workload passed all of its checks. The
controls about the control plane and the kubelets count nodes instead. They
need controller.nodeChecks.enabled in the chart, and are not assessed without
it, or for one namespace (-n).

"unknown" means some evidence is missing, or older than a day; it is never a
pass. Controls kguardian has no evidence for are listed as not assessed.
"accepted" means every failure is covered by an exception, from the chart's
broker.compliance.exceptions or approved in the UI; it is not a pass either.

The report is evidence for an assessment. It has no score and is not a
statement of compliance. Control titles are kguardian's own wording.

  -o csv writes one row per control and workload check, for a spreadsheet or
  a governance tool.

Examples:
  kubectl kguardian compliance
  kubectl kguardian compliance --framework cis -n payments
  kubectl kguardian compliance --framework cis --control 5.2.2
  kubectl kguardian compliance --framework pci-dss -o csv > pci-evidence.csv`,
	Args: cobra.NoArgs,
	RunE: runCompliance,
}

func init() {
	rootCmd.AddCommand(complianceCmd)
	complianceCmd.Flags().StringVar(&complianceFramework, "framework", "", "Only this framework: nsa-cisa, mitre-attack, cis, pci-dss, soc2, iso-27001, nist-800-53, nist-800-190, nist-800-171 or nist-csf")
	complianceCmd.Flags().StringVar(&complianceControl, "control", "", "Show the workloads behind this control (needs --framework)")
	complianceCmd.Flags().StringVarP(&complianceOutput, "output", "o", "table", "Output format: table, json, yaml or csv")
}

func runCompliance(cmd *cobra.Command, _ []string) error {
	output, err := parseOutput(complianceOutput, "table", "json", "yaml", "csv")
	if err != nil {
		return err
	}
	if complianceControl != "" {
		if complianceFramework == "" {
			return errors.New("--control needs --framework")
		}
		if output == "json" || output == "yaml" {
			return errors.New("--control prints a table or csv")
		}
	}
	closeFn, err := connectBroker(cmd)
	if err != nil {
		return err
	}
	defer closeFn()
	return complianceReport(strings.ToLower(complianceFramework), complianceControl, explicitNamespace(cmd), output, os.Stdout, os.Stderr)
}

func complianceReport(framework, control, namespace, output string, out, errOut io.Writer) error {
	rep, raw, err := api.GetCompliance(framework, namespace)
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			return errors.New("this broker has no compliance report: upgrade it")
		}
		return brokerReadErr("reading the compliance report", err)
	}
	if output == "json" || output == "yaml" {
		return writeRaw(out, raw, output)
	}
	var only *api.ComplianceControl
	if control != "" {
		for _, f := range rep.Frameworks {
			for i, c := range f.Controls {
				if strings.EqualFold(c.ID, control) {
					only = &f.Controls[i]
				}
			}
			for _, g := range f.NotAssessed {
				if strings.EqualFold(g.ID, control) {
					return fmt.Errorf("%s %s is not assessed: %s", f.ID, g.ID, g.Reason)
				}
			}
		}
		if only == nil {
			return fmt.Errorf("%s has no control %q in this report", framework, control)
		}
	}
	// Files keep only the data, so what limits it goes to stderr.
	warnIncomplete(rep, errOut)
	switch {
	case output == "csv":
		return complianceCSV(rep, only, namespace, out)
	case only != nil:
		return complianceWorkloads(rep.Frameworks[0], *only, namespace, out)
	case framework != "":
		if len(rep.Frameworks) == 0 {
			return errors.New("the broker returned no framework")
		}
		return complianceControls(rep, rep.Frameworks[0], out)
	}
	return complianceSummary(rep, out)
}

func warnIncomplete(rep *api.ComplianceReport, w io.Writer) {
	if rep.ExceptionsError != nil {
		_, _ = fmt.Fprintf(w, "warning: no exception was applied: %s\n", cell(*rep.ExceptionsError))
	}
	for _, e := range rep.Exceptions {
		switch e.Status {
		case "invalid":
			_, _ = fmt.Fprintf(w, "warning: %s; it accepts nothing\n", cell(orDash(e.Problem)))
		case "expired":
			_, _ = fmt.Fprintf(w, "warning: the exception for %s owned by %s expired on %s\n", exceptionScope(e), cell(orDash(e.Owner)), cell(orDash(e.Expires)))
		}
	}
	n := rep.Workloads
	if n.Total == 0 {
		_, _ = fmt.Fprintln(w, "warning: no running workloads found, so nothing was checked")
		return
	}
	if n.Truncated {
		_, _ = fmt.Fprintf(w, "warning: only the first %d workloads were read; use -n to report one namespace\n", n.Total)
	}
	if n.Evaluated < n.Total {
		_, _ = fmt.Fprintf(w, "warning: %d of %d workloads have no current evidence and count as unknown\n", n.Total-n.Evaluated, n.Total)
	}
}

// insteadOf is what is done about an accepted failure, as the end of a remark.
func insteadOf(mitigations *string) string {
	if mitigations == nil || *mitigations == "" {
		return ""
	}
	return "; instead: " + strings.Join(strings.Fields(*mitigations), " ")
}

func approvedBy(who *string) string {
	if who == nil || *who == "" {
		return ""
	}
	return ", approved by " + *who
}

func orEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func exceptionScope(e api.ComplianceException) string {
	if e.Node != nil {
		if *e.Node == "*" {
			return "every node"
		}
		return "node " + cell(*e.Node)
	}
	if e.Name == nil {
		return cell(orDash(e.Namespace))
	}
	return cell(orDash(e.Namespace) + "/" + orDash(e.Kind) + "/" + *e.Name)
}

func complianceSummary(rep *api.ComplianceReport, out io.Writer) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tFRAMEWORK\tPASSING\tFAILING\tACCEPTED\tUNKNOWN\tNOT ASSESSED")
	for _, f := range rep.Frameworks {
		s := f.Summary
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%d\t%d\n", cell(f.ID), cell(f.Name), s.Passing, s.Failing, s.Accepted, s.Unknown, s.NotAssessed)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "\n%s\n", cell(rep.Disclaimer))
	return err
}

func complianceControls(rep *api.ComplianceReport, f api.ComplianceFramework, out io.Writer) error {
	_, _ = fmt.Fprintf(out, "%s: %d workloads\n\n", cell(f.Name), rep.Workloads.Total)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "CONTROL\tSTATUS\tPASS\tFAIL\tACCEPTED\tUNKNOWN\tOF\tTITLE")
	for _, c := range f.Controls {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%d\t%s\t%s\n", cell(c.ID), cell(c.Status), c.Pass, c.Fail, c.Accepted, c.Unknown, countsOf(c), cell(c.Title))
	}
	for _, g := range f.NotAssessed {
		_, _ = fmt.Fprintf(w, "%s\tnot assessed\t-\t-\t-\t-\t-\t%s\n", cell(g.ID), cell(g.Title))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "\n%s\n", cell(rep.Disclaimer))
	return err
}

// eachResult walks every page of results.
func eachResult(framework, control, namespace string, fn func(api.ComplianceResult) error) error {
	after := ""
	for {
		page, err := api.GetComplianceResults(framework, control, namespace, after, 200)
		if err != nil {
			return brokerReadErr("reading the compliance results", err)
		}
		for _, r := range page.Items {
			if err := fn(r); err != nil {
				return err
			}
		}
		if page.NextAfter == nil || *page.NextAfter == "" {
			return nil
		}
		if *page.NextAfter == after {
			return errors.New("the broker returned the same page twice")
		}
		after = *page.NextAfter
	}
}

func complianceWorkloads(f api.ComplianceFramework, c api.ComplianceControl, namespace string, out io.Writer) error {
	_, _ = fmt.Fprintf(out, "%s %s: %s\n", cell(f.Name), cell(c.ID), cell(c.Title))
	if c.Note != nil {
		_, _ = fmt.Fprintln(out, cell(*c.Note))
	}
	_, _ = fmt.Fprintln(out)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(w, "%s\tCHECK\tSTATUS\tEVIDENCE\n", strings.ToUpper(strings.TrimSuffix(countsOf(c), "s")))
	err := eachResult(f.ID, c.ID, namespace, func(r api.ComplianceResult) error {
		for _, x := range r.Results {
			ev := orDash(x.Evidence)
			if e := x.Exception; e != nil {
				ev += fmt.Sprintf(" (accepted until %s, owner %s%s: %s%s)", e.Expires, e.Owner, approvedBy(e.ApprovedBy), e.Reason, insteadOf(e.Mitigations))
			}
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", resultName(r), cell(x.Check), cell(x.Status), cell(ev))
		}
		return nil
	})
	if err != nil {
		return err
	}
	return w.Flush()
}

// countsOf is what a control's numbers count. An older broker does not say.
func countsOf(c api.ComplianceControl) string {
	if c.Counts == "nodes" {
		return "nodes"
	}
	return "workloads"
}

func resultName(r api.ComplianceResult) string {
	if r.Namespace == "" && r.Kind == "Node" {
		return cell(r.Name)
	}
	return cell(r.Namespace) + "/" + cell(r.Kind) + "/" + cell(r.Name)
}

// csvCell keeps cluster data from running as a formula in a spreadsheet.
func csvCell(s string) string {
	s = cell(s)
	if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
		return "'" + s
	}
	return s
}

func complianceCSV(rep *api.ComplianceReport, only *api.ComplianceControl, namespace string, out io.Writer) error {
	w := csv.NewWriter(out)
	row := func(cols ...string) error {
		for i := range cols {
			cols[i] = csvCell(cols[i])
		}
		return w.Write(cols)
	}
	if err := row("framework", "control", "title", "control_status", "namespace", "kind", "workload", "check", "result", "evidence", "checked_at", "accepted_reason", "owner", "accepted_until", "treatment", "mitigations", "approved_by"); err != nil {
		return err
	}
	for _, f := range rep.Frameworks {
		controls := f.Controls
		control := ""
		if only != nil {
			controls, control = []api.ComplianceControl{*only}, only.ID
		} else {
			for _, g := range f.NotAssessed {
				if err := row(f.Name, g.ID, g.Title, "not assessed", "", "", "", "", "", g.Reason, "", "", "", "", "", "", ""); err != nil {
					return err
				}
			}
		}
		err := eachResult(f.ID, control, namespace, func(r api.ComplianceResult) error {
			for _, c := range controls {
				for _, x := range r.Results {
					if indexOf(c.Checks, x.Check) < 0 {
						continue
					}
					ev, at := "", ""
					if x.Evidence != nil {
						ev = *x.Evidence
					}
					if r.ComputedAt != nil {
						at = *r.ComputedAt
					}
					var reason, by, until, treatment, instead, approved string
					if e := x.Exception; e != nil {
						reason, by, until = e.Reason, e.Owner, e.Expires
						treatment, instead, approved = orEmpty(e.Treatment), orEmpty(e.Mitigations), orEmpty(e.ApprovedBy)
					}
					if err := row(f.Name, c.ID, c.Title, c.Status, r.Namespace, r.Kind, r.Name, x.Check, x.Status, ev, at, reason, by, until, treatment, instead, approved); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}
