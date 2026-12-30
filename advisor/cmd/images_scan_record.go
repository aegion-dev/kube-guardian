package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
)

// ciScan is the body of POST /ci/scans.
type ciScan struct {
	SchemaVersion int         `json:"schemaVersion"`
	Report        *scanReport `json:"report"`
	Gate          *ciGate     `json:"gate,omitempty"`
	Run           ciRun       `json:"run"`
}

type ciGate struct {
	FailOn string `json:"failOn"`
	Result string `json:"result"`
}

type ciRun struct {
	URL    string `json:"url,omitempty"`
	Ref    string `json:"ref,omitempty"`
	Commit string `json:"commit,omitempty"`
}

// ciRunFromEnv is the pipeline this runs in, from the variables GitHub
// Actions and GitLab CI set.
func ciRunFromEnv(get func(string) string) ciRun {
	if get("GITHUB_ACTIONS") == "true" {
		return ciRun{
			URL: get("GITHUB_SERVER_URL") + "/" + get("GITHUB_REPOSITORY") + "/actions/runs/" + get("GITHUB_RUN_ID"),
			Ref: get("GITHUB_REF_NAME"), Commit: get("GITHUB_SHA"),
		}
	}
	return ciRun{URL: get("CI_PIPELINE_URL"), Ref: get("CI_COMMIT_REF_NAME"), Commit: get("CI_COMMIT_SHA")}
}

// gateOutcome turns what gateScan returned into the recorded result. nil: no
// gate was asked for.
func gateOutcome(gate *scanGate, err error) *ciGate {
	if gate == nil {
		return nil
	}
	g := &ciGate{FailOn: gate.name, Result: "unknown"}
	var ge *gateError
	switch {
	case err == nil:
		g.Result = "pass"
	case errors.As(err, &ge) && ge.code == exitGateFindings:
		g.Result = "fail"
	}
	return g
}

// checkRecord fails before the scan when there is nowhere to record it.
func checkRecord(errw io.Writer) error {
	direct, err := directBrokerURL(os.Getenv(brokerURLEnv))
	if err != nil {
		return err
	}
	if direct == "" {
		return fmt.Errorf("--record needs %s, the address CI reaches the kguardian broker at", brokerURLEnv)
	}
	token, err := resolveBrokerToken(brokerTokenFile, os.Getenv, os.ReadFile)
	if err != nil {
		return err
	}
	if token == "" {
		return errors.New("--record needs the broker's ci token in KGUARDIAN_BROKER_TOKEN or --broker-token-file")
	}
	if w := plainHTTPTokenWarning(direct, token); w != "" {
		_, _ = fmt.Fprintln(errw, "warning: "+w)
	}
	api.BrokerBaseURL, api.BrokerAuthToken = direct, token
	return nil
}

// recordScan posts the scan. The descriptions stay behind: they are most of
// the size, and each finding links to its advisory.
func recordScan(rep *scanReport, gate *ciGate) error {
	slim := *rep
	slim.Findings = make([]scanFinding, len(rep.Findings))
	for i, f := range rep.Findings {
		f.Description, f.Paths, f.PURL = "", nil, ""
		slim.Findings[i] = f
	}
	return api.PostCIScan(ciScan{SchemaVersion: 1, Report: &slim, Gate: gate, Run: ciRunFromEnv(os.Getenv)})
}
