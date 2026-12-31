// kguardian-scan scans an image for vulnerabilities, for example in CI. It
// needs no cluster and no Broker, only the grype program.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/pflag"
)

// Version is set when a release is built.
var Version = "development"

const usage = `Scan an image for vulnerabilities, for example in CI.

  kguardian-scan IMAGE [flags]
  grype IMAGE -o json | kguardian-scan --input - [flags]

It runs Grype (https://github.com/anchore/grype), which has to be on PATH, away
from the current directory: a .grype.yaml in the repository being tested cannot
hide findings. Name one with --grype-config to use it.

Exit codes:
  0  no finding at or above --fail-on (always, without --fail-on)
  1  at least one finding at or above it; UNKNOWN severity counts
  2  the scan could not run
  3  nothing at or above it, but operating system packages could not be
     judged: the distribution is end of life and no longer gets vulnerability
     data (--allow-eol accepts it), or there is none for it, or the image
     names no distribution (--allow-unknown-distro accepts both)

Flags:
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := command(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// command returns the exit code. "Could not scan" (2) never looks like "found
// something" (1).
func command(ctx context.Context, args []string, in io.Reader, w, errw io.Writer) int {
	var o scanOptions
	version := false
	f := pflag.NewFlagSet("kguardian-scan", pflag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.SortFlags = false
	f.StringVar(&o.failOn, "fail-on", "", "Exit 1 on a finding at or above critical, high, medium or low, or on any known exploited one (kev)")
	f.BoolVar(&o.onlyFixed, "only-fixed", false, "Leave out findings with no fixed version, from the reports and from --fail-on")
	f.BoolVar(&o.allowEOL, "allow-eol", false, "Let an end-of-life distribution pass --fail-on")
	f.BoolVar(&o.allowNoOS, "allow-unknown-distro", false, "Let an image pass --fail-on whose distribution is not named (built from scratch) or has no vulnerability data")
	f.StringVar(&o.sarif, "sarif", "", "Also write a SARIF report to this file (GitHub code scanning)")
	f.StringVar(&o.junit, "junit", "", "Also write a JUnit report to this file")
	f.StringVarP(&o.output, "output", "o", "table", "Output format: table or json")
	f.StringVar(&o.platform, "platform", "", "Platform of a multi-platform image, e.g. linux/arm64")
	f.StringVar(&o.input, "input", "", "Read a Grype JSON report from this file (- for stdin) instead of scanning")
	f.StringVar(&o.grype, "grype", "grype", "The grype program: a name on PATH or a path")
	f.StringVar(&o.config, "grype-config", "", "Grype configuration file, e.g. with ignore rules")
	f.BoolVar(&o.record, "record", false, "Also list the scan in kguardian, through "+brokerURLEnv+" with the Broker's ci token in KGUARDIAN_BROKER_TOKEN")
	f.StringVar(&o.tokenFile, "broker-token-file", "", "Read the Broker's ci token from this file")
	f.BoolVarP(&version, "version", "v", false, "Print the version")

	err := f.Parse(args)
	switch {
	case errors.Is(err, pflag.ErrHelp):
		_, _ = fmt.Fprint(w, usage+f.FlagUsages())
		return 0
	case err == nil && version:
		_, _ = fmt.Fprintln(w, "kguardian-scan "+Version)
		return 0
	case err == nil && f.NArg() > 1:
		err = errors.New("give one image")
	}
	if err == nil {
		err = run(ctx, f.Args(), o, in, w, errw)
	}
	if err = asGateResult(err); err == nil {
		return 0
	}
	_, _ = fmt.Fprintln(errw, err)
	var g *gateError
	errors.As(err, &g)
	return g.code
}

// gateError is a result with an exit code of its own.
type gateError struct {
	code int
	msg  string
}

func (e *gateError) Error() string { return e.msg }

const (
	exitGateFindings = 1
	exitGateNoCheck  = 2
	exitGateUnknown  = 3
)

// asGateResult makes any other error "could not check".
func asGateResult(err error) error {
	var ge *gateError
	if err == nil || errors.As(err, &ge) {
		return err
	}
	return &gateError{code: exitGateNoCheck, msg: fmt.Sprintf("gate: could not check (exit %d): %v", exitGateNoCheck, err)}
}
