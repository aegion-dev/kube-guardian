package cmd

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
)

const complianceJSON = `{"generatedAt":"2026-12-28T10:00:00Z","namespace":null,"disclaimer":"Not a statement of compliance.",
"workloads":{"total":3,"evaluated":2,"truncated":false},"futureField":1,
"frameworks":[{"id":"cis","name":"CIS","reference":"https://example.com","summary":{"passing":0,"failing":1,"unknown":1,"notAssessed":1},
"controls":[{"id":"5.2.2","title":"No privileged containers","note":null,"checks":["privileged"],"status":"failing","pass":1,"fail":1,"unknown":1},
{"id":"5.6.4","title":"Not in default","note":"n","checks":["defaultNamespace"],"status":"unknown","pass":2,"fail":0,"unknown":1}],
"notAssessed":[{"id":"5.3.2","title":"NetworkPolicies","reason":"not read"}]}]}`

const complianceResultsJSON = `{"items":[{"namespace":"shop","kind":"Deployment","name":"web","computedAt":"2026-12-28T09:59:00Z",
"results":[{"check":"privileged","status":"fail","evidence":"=cmd()"},{"check":"defaultNamespace","status":"pass","evidence":null}]}],"nextAfter":null}`

func complianceOut(t *testing.T, framework, control, output string) (string, string, error) {
	t.Helper()
	startFakeBroker(t, map[string]string{"/compliance": complianceJSON, "/compliance/results": complianceResultsJSON})
	var out, errOut bytes.Buffer
	err := complianceReport(framework, control, "", output, &out, &errOut)
	return out.String(), errOut.String(), err
}

func TestComplianceTables(t *testing.T) {
	out, warn, err := complianceOut(t, "", "", "table")
	if err != nil || !strings.Contains(out, "NOT ASSESSED") || !strings.Contains(out, "Not a statement of compliance.") {
		t.Fatalf("summary: %v\n%s", err, out)
	}
	if !strings.Contains(warn, "1 of 3 workloads") {
		t.Errorf("missing evidence not reported: %q", warn)
	}
	out, _, err = complianceOut(t, "cis", "", "table")
	if err != nil || !strings.Contains(out, "failing") || !strings.Contains(out, "not assessed") {
		t.Fatalf("controls: %v\n%s", err, out)
	}
	out, _, err = complianceOut(t, "cis", "5.2.2", "table")
	if err != nil || !strings.Contains(out, "shop/Deployment/web") {
		t.Fatalf("workloads: %v\n%s", err, out)
	}
	for _, c := range []string{"5.3.2", "9.9"} {
		if _, _, err = complianceOut(t, "cis", c, "table"); err == nil {
			t.Errorf("control %s: want an error", c)
		}
	}
}

func TestComplianceCSV(t *testing.T) {
	out, _, err := complianceOut(t, "cis", "", "csv")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatalf("rows %d, %v\n%s", len(rows), err, out)
	}
	if rows[1][3] != "not assessed" || rows[2][1] != "5.2.2" || rows[3][1] != "5.6.4" {
		t.Errorf("rows: %v", rows)
	}
	if rows[2][9] != "'=cmd()" {
		t.Errorf("formula not neutralised: %q", rows[2][9])
	}
}

func TestComplianceOldBroker(t *testing.T) {
	startFakeBroker(t, map[string]string{})
	var out, errOut bytes.Buffer
	err := complianceReport("", "", "", "table", &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "upgrade") {
		t.Errorf("got %v", err)
	}
}

func TestComplianceExceptions(t *testing.T) {
	rep := strings.Replace(complianceJSON, `"futureField":1`, `"exceptionsError":null,"exceptions":[
{"namespace":"shop","kind":"Deployment","name":"web","checks":["privileged"],"reason":"r","owner":"platform","expires":"2026-01-01","status":"expired","accepted":0,"problem":null},
{"namespace":null,"checks":[],"status":"invalid","accepted":0,"problem":"exception 2: owner is empty"}]`, 1)
	res := strings.Replace(complianceResultsJSON, `"status":"fail","evidence":"=cmd()"`,
		`"status":"accepted","evidence":"container app","exception":{"reason":"host metrics","owner":"platform","expires":"2027-03-31"}`, 1)
	startFakeBroker(t, map[string]string{"/compliance": rep, "/compliance/results": res})
	var out, errOut bytes.Buffer
	if err := complianceReport("cis", "", "", "csv", &out, &errOut); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || strings.Join(rows[2][8:], "|") != "accepted|container app|2026-12-28T09:59:00Z|host metrics|platform|2027-03-31" {
		t.Errorf("%v %v", err, rows)
	}
	for _, want := range []string{"shop/Deployment/web owned by platform expired on 2026-01-01", "exception 2: owner is empty"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("no warning %q in %q", want, errOut.String())
		}
	}
	out.Reset()
	if err := complianceReport("cis", "5.2.2", "", "table", &out, &errOut); err != nil || !strings.Contains(out.String(), "accepted by platform until 2027-03-31: host metrics") {
		t.Errorf("%v\n%s", err, out.String())
	}
}
