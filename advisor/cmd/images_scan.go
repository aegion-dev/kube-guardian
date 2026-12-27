package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

// `images scan` scans an image with Grype, without a cluster or a broker, and
// gates CI on the result. Grype is a separate program, not a library:
// embedding it takes this binary from about 30 MB to about 70 MB.

type scanOptions struct {
	record    bool
	input     string
	grype     string
	config    string
	platform  string
	failOn    string
	onlyFixed bool
	allowEOL  bool
	allowNoOS bool
	sarif     string
	junit     string
	output    string
}

var scanOpts scanOptions

var imagesScanCmd = &cobra.Command{
	Use:   "scan <image>",
	Short: "Scan an image for vulnerabilities, for example in CI",
	Long: `Scan an image with Grype and optionally fail on what it finds. Needs no
cluster and no broker: only the grype program (https://github.com/anchore/grype)
on PATH, or a Grype JSON report through --input.

With --record the scan is also listed in the kguardian UI. A scan that cannot
be recorded prints a warning and does not change the exit code.

The image is not running anywhere, so findings have a severity but no risk
tier: whether a package is in use or exposed is not known.

Grype runs outside the current directory, so a .grype.yaml in the repository
being tested cannot hide findings. Pass --grype-config to use one on purpose.

Exit codes:
  0  no finding at or above --fail-on (always, without --fail-on)
  1  at least one finding at or above it; UNKNOWN severity counts
  2  the scan could not run
  3  nothing at or above it, but operating system packages could not be
     judged: the distribution is end of life and no longer gets vulnerability
     data (--allow-eol accepts it), or there is none for it, or the image
     names no distribution (--allow-unknown-distro accepts both)

Examples:
  kubectl kguardian images scan ghcr.io/example/app:1.2.3 --fail-on high
  kubectl kguardian images scan ghcr.io/example/app:1.2.3 --sarif kguardian.sarif --junit kguardian.xml
  grype ghcr.io/example/app:1.2.3 -o json | kubectl kguardian images scan --input - --fail-on kev

Prefer letting this command run Grype. Grype says only in its log that it has
no data for a distribution's release, so with --input that cannot be checked;
a note says so.`,
	Args: func(cmd *cobra.Command, args []string) error {
		return asGateResult(cobra.MaximumNArgs(1)(cmd, args))
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		// Every outcome is a gate result: "could not scan" (2) must not
		// look like "found something" (1).
		err := asGateResult(imagesScan(cmd.Context(), args, scanOpts, os.Stdin, os.Stdout, os.Stderr))
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		return err
	},
}

func init() {
	imagesCmd.AddCommand(imagesScanCmd)
	imagesScanCmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return asGateResult(err) })
	f := imagesScanCmd.Flags()
	f.StringVar(&scanOpts.failOn, "fail-on", "", "Exit 1 on a finding at or above critical, high, medium or low, or on any known exploited one (kev)")
	f.BoolVar(&scanOpts.onlyFixed, "only-fixed", false, "Leave out findings with no fixed version, from the reports and from --fail-on")
	f.BoolVar(&scanOpts.allowEOL, "allow-eol", false, "Let an end-of-life distribution pass --fail-on")
	f.BoolVar(&scanOpts.allowNoOS, "allow-unknown-distro", false, "Let an image pass --fail-on whose distribution is not named (built from scratch) or has no vulnerability data")
	f.StringVar(&scanOpts.sarif, "sarif", "", "Also write a SARIF report to this file (GitHub code scanning)")
	f.StringVar(&scanOpts.junit, "junit", "", "Also write a JUnit report to this file")
	f.BoolVar(&scanOpts.record, "record", false, "Also record the scan in kguardian, through "+brokerURLEnv+" with the broker's ci token")
	f.StringVar(&scanOpts.input, "input", "", "Read a Grype JSON report from this file (- for stdin) instead of scanning")
	f.StringVar(&scanOpts.platform, "platform", "", "Platform of a multi-platform image, e.g. linux/arm64")
	f.StringVar(&scanOpts.grype, "grype", "grype", "The grype program: a name on PATH or a path")
	f.StringVar(&scanOpts.config, "grype-config", "", "Grype configuration file, e.g. with ignore rules")
	f.StringVarP(&scanOpts.output, "output", "o", "table", "Output format: table or json")
}

// scanGate is a parsed --fail-on.
type scanGate struct {
	name  string // as given: critical, high, medium, low or kev
	label string
	kev   bool
	max   int // index into severityOrder
}

func parseScanGate(raw string) (*scanGate, error) {
	t := strings.ToUpper(strings.TrimSpace(raw))
	if t == "" {
		return nil, nil
	}
	if t == "KEV" {
		return &scanGate{name: "kev", label: "known exploited", kev: true}, nil
	}
	i := indexOf(severityOrder, t)
	if i < 0 || t == "NONE" {
		return nil, fmt.Errorf("invalid --fail-on %q: use critical, high, medium, low or kev (an image that is not running has no p0, p1 or p2)", raw)
	}
	return &scanGate{name: strings.ToLower(t), label: "at or above " + t, max: i}, nil
}

// hits says whether the finding fails the gate. A severity nobody knows is
// never assumed to be below the bar.
func (g *scanGate) hits(f scanFinding) bool {
	if g.kev {
		return f.KEV
	}
	return f.Severity == "UNKNOWN" || indexOf(severityOrder, f.Severity) <= g.max
}

func imagesScan(ctx context.Context, args []string, o scanOptions, in io.Reader, w, errw io.Writer) error {
	output, err := parseOutput(o.output, "table", "json")
	if err != nil {
		return err
	}
	gate, err := parseScanGate(o.failOn)
	if err != nil {
		return err
	}
	if o.record {
		if err := checkRecord(errw); err != nil {
			return err
		}
	}
	var raw []byte
	noData := false
	switch {
	case o.input != "" && len(args) > 0:
		return errors.New("give an image or --input, not both")
	case o.input == "-":
		raw, err = io.ReadAll(in)
	case o.input != "":
		raw, err = os.ReadFile(o.input)
	case len(args) == 0:
		return errors.New("give an image to scan, or --input with a Grype JSON report")
	default:
		raw, noData, err = runGrype(ctx, args[0], o, errw)
	}
	if err != nil {
		return err
	}
	rep, err := parseGrype(raw)
	if err != nil {
		return err
	}
	rep.DistroUnknown = rep.DistroUnknown || noData
	rep.ReleaseUnverified = o.input != "" && !rep.DistroUnknown
	if o.onlyFixed {
		rep.keepFixed()
	}

	if o.sarif != "" {
		if err := writeReport(o.sarif, func(w io.Writer) error { return writeSARIF(w, rep) }); err != nil {
			return err
		}
	}
	if o.junit != "" {
		if err := writeReport(o.junit, func(w io.Writer) error { return writeJUnit(w, rep, gate) }); err != nil {
			return err
		}
	}
	if output == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		err = enc.Encode(rep)
	} else {
		err = renderScanTable(w, rep)
	}
	if err != nil {
		return err
	}
	for _, n := range rep.notes() {
		_, _ = fmt.Fprintln(errw, "note: "+n)
	}
	result := gateScan(rep, gate, o, errw)
	if o.record {
		// The build's result is the gate's: a broker that is down must not
		// fail it, and must not go unnoticed.
		if err := recordScan(rep, gateOutcome(gate, result)); err != nil {
			_, _ = fmt.Fprintf(errw, "warning: the scan was not recorded in kguardian: %s\n", cell(err.Error()))
		} else {
			_, _ = fmt.Fprintln(errw, "recorded in kguardian (Images, CI scans)")
		}
	}
	return result
}

func gateScan(rep *scanReport, gate *scanGate, o scanOptions, errw io.Writer) error {
	if gate == nil {
		return nil
	}
	n, first := 0, scanFinding{}
	for _, f := range rep.Findings {
		if gate.hits(f) {
			if n == 0 {
				first = f
			}
			n++
		}
	}
	if n > 0 {
		return &gateError{code: exitGateFindings, msg: fmt.Sprintf("gate: %s has %d finding(s) %s (e.g. %s %s in %s) (exit %d)",
			cell(rep.Image), n, gate.label, first.Severity, cell(first.ID), cell(first.Package), exitGateFindings)}
	}
	if rep.DistroUnknown && !o.allowNoOS {
		return &gateError{code: exitGateUnknown, msg: fmt.Sprintf("gate: nothing %s, but %s; unknown is not a pass (exit %d, --allow-unknown-distro to accept)",
			gate.label, rep.distroUnknownNote(), exitGateUnknown)}
	}
	if rep.DistroEOL && !o.allowEOL {
		return &gateError{code: exitGateUnknown, msg: fmt.Sprintf("gate: nothing %s, but %s is end of life and no longer gets vulnerability data; unknown is not a pass (exit %d, --allow-eol to accept)",
			gate.label, cell(rep.Distro), exitGateUnknown)}
	}
	_, err := fmt.Fprintf(errw, "gate: no findings %s\n", gate.label)
	return err
}

// grypeNoData are Grype's warnings that the packages of the image's
// distribution were matched against nothing. Its report does not say so.
var grypeNoData = []string{"no vulnerability data for this distro", "Unable to determine the OS distribution of some packages"}

// runGrype returns Grype's JSON report for image, and whether Grype warned
// that it has no data for the distribution. Grype looks for
// .grype.yaml in its working directory, and in CI that is the code under
// test, which could then ignore its own findings or name another
// vulnerability database: it runs in an empty directory instead.
func runGrype(ctx context.Context, image string, o scanOptions, errw io.Writer) (raw []byte, noData bool, err error) {
	if strings.TrimSpace(image) == "" || strings.HasPrefix(image, "-") {
		return nil, false, fmt.Errorf("invalid image %q", image)
	}
	bin, err := exec.LookPath(o.grype)
	if err != nil {
		return nil, false, fmt.Errorf("grype is needed to scan: install it (https://github.com/anchore/grype#installation), or pass --grype or --input: %w", err)
	}
	if bin, err = filepath.Abs(bin); err != nil {
		return nil, false, err
	}
	args := []string{"-o", "json"}
	if o.config != "" {
		cfg, err := filepath.Abs(o.config)
		if err != nil {
			return nil, false, err
		}
		args = append(args, "-c", cfg)
	}
	if o.platform != "" {
		args = append(args, "--platform="+o.platform)
	}
	dir, err := os.MkdirTemp("", "kguardian-scan-")
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	c := exec.CommandContext(ctx, bin, append(args, "--", image)...)
	c.Dir = dir
	c.Env = append(os.Environ(), "NO_COLOR=1", "GRYPE_LOG_QUIET=false", "GRYPE_LOG_LEVEL=warn") // its warnings are read below
	var out, stderr bytes.Buffer
	c.Stdout, c.Stderr = &out, &stderr
	if err := c.Run(); err != nil {
		why := strings.TrimSpace(stderr.String())
		if len(why) > 2000 {
			why = "..." + why[len(why)-2000:]
		}
		return nil, false, fmt.Errorf("grype could not scan %s: %w: %s", image, err, cell(why))
	}
	// Its warnings can say that something was not checked.
	for _, l := range strings.Split(stderr.String(), "\n") {
		if strings.TrimSpace(l) != "" {
			_, _ = fmt.Fprintln(errw, "grype: "+cell(clip(l, 500)))
		}
	}
	for _, w := range grypeNoData {
		noData = noData || strings.Contains(stderr.String(), w)
	}
	return out.Bytes(), noData, nil
}

func writeReport(path string, write func(io.Writer) error) error {
	var buf bytes.Buffer
	if err := write(&buf); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func renderScanTable(w io.Writer, rep *scanReport) error {
	var out bytes.Buffer
	_, _ = fmt.Fprintf(&out, "Image:   %s\n", cell(rep.Image))
	if rep.Digest != "" {
		_, _ = fmt.Fprintf(&out, "Digest:  %s\n", cell(rep.Digest))
	}
	_, _ = fmt.Fprintf(&out, "Scanner: grype %s, database of %s\n\n", cell(rep.ScannerVersion), cell(orDashStr(rep.DatabaseBuilt)))
	if len(rep.Findings) == 0 {
		out.WriteString("No findings.\n")
	} else {
		tw := tabwriter.NewWriter(&out, 0, 8, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "SEVERITY\tID\tPACKAGE\tINSTALLED\tFIXED\tSCORE\tKEV")
		for _, f := range rep.Findings {
			kev := "no"
			if f.KEV {
				kev = "yes"
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", f.Severity, cell(f.ID), cell(f.Package), cell(f.Version),
				cell(fmtFixed(f.FixedVersions)), fmtFloat(f.Score), kev)
		}
		_ = tw.Flush()
		_, _ = fmt.Fprintf(&out, "\n%s\n", rep.summary())
	}
	_, err := w.Write(out.Bytes())
	return err
}
