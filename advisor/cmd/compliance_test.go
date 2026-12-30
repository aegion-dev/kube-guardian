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
{"namespace":null,"checks":[],"status":"invalid","accepted":0,"problem":"exception 2: owner is empty"},
{"namespace":null,"node":"n1","checks":["kubeletAnonymousAuth"],"reason":"r","owner":"infra","expires":"2026-02-01","status":"expired","accepted":0,"problem":null}]`, 1)
	res := strings.Replace(complianceResultsJSON, `"status":"fail","evidence":"=cmd()"`,
		`"status":"accepted","evidence":"container app","exception":{"reason":"host metrics","owner":"platform","expires":"2027-03-31","id":7,"approvedBy":"bob","treatment":"mitigated","mitigations":"runs on\nits own node"}`, 1)
	startFakeBroker(t, map[string]string{"/compliance": rep, "/compliance/results": res})
	var out, errOut bytes.Buffer
	if err := complianceReport("cis", "", "", "csv", &out, &errOut); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || strings.Join(rows[2][8:], "|") != "accepted|container app|2026-12-28T09:59:00Z|host metrics|platform|2027-03-31|mitigated|runs on its own node|bob" {
		t.Errorf("%v %v", err, rows)
	}
	for _, want := range []string{"shop/Deployment/web owned by platform expired on 2026-01-01", "exception 2: owner is empty", "node n1 owned by infra expired on 2026-02-01"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("no warning %q in %q", want, errOut.String())
		}
	}
	out.Reset()
	if err := complianceReport("cis", "5.2.2", "", "table", &out, &errOut); err != nil || !strings.Contains(out.String(), "accepted until 2027-03-31, owner platform, approved by bob: host metrics; instead: runs on its own node)") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

const complianceHistoryJSON = `{"name":"CIS","keptDays":400,"days":[
{"day":"2026-12-01","brokerVersion":"1.20.0","workloads":{"total":3,"evaluated":3},"summary":{"failing":2},"controls":{"5.2.3":{"status":"failing","pass":1,"fail":2,"accepted":0,"unknown":0},"5.2.2":{"status":"failing","fail":1}}},
{"day":"2026-12-28","brokerVersion":"1.21.0","workloads":{"total":3,"evaluated":3},"summary":{"passing":1,"failing":1},"controls":{"5.2.3":{"status":"passing","pass":3}}}],
"changes":[{"id":"5.2.3","title":"Process namespace","from":{"status":"failing","fail":2},"to":{"status":"passing","fail":0}},{"id":"5.2.2","title":"Gone","from":{"status":"failing","fail":1},"to":null}]}`

func TestComplianceHistory(t *testing.T) {
	startFakeBroker(t, map[string]string{"/compliance/history": complianceHistoryJSON})
	var out, errOut bytes.Buffer
	if err := complianceHistory("cis", "", 90, "table", &out, &errOut); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2026-12-01", "2 to 0", "1 to -"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	if !strings.Contains(errOut.String(), "1.20.0 to 1.21.0") {
		t.Errorf("upgrade not said: %q", errOut.String())
	}
	out.Reset()
	if err := complianceHistory("cis", "", 90, "csv", &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if rows, err := csv.NewReader(&out).ReadAll(); err != nil || len(rows) != 4 || rows[1][2] != "5.2.2" {
		t.Errorf("%v %v", err, rows)
	}
}

func TestComplianceHistoryEmptyAndOld(t *testing.T) {
	startFakeBroker(t, map[string]string{"/compliance/history": `{"name":"CIS","keptDays":0,"days":[],"changes":[]}`})
	var out, errOut bytes.Buffer
	if err := complianceHistory("cis", "", 90, "table", &out, &errOut); err != nil || !strings.Contains(errOut.String(), "history is off") {
		t.Errorf("%v %q", err, errOut.String())
	}
	startFakeBroker(t, map[string]string{})
	if err := complianceHistory("cis", "", 90, "table", &out, &errOut); err == nil || !strings.Contains(err.Error(), "upgrade") {
		t.Errorf("got %v", err)
	}
}

func TestComplianceNodes(t *testing.T) {
	report := strings.NewReplacer(`"id":"5.2.2"`, `"counts":"nodes","id":"4.2.1"`).Replace(complianceJSON)
	results := `{"items":[{"namespace":"","kind":"Node","name":"cp-1","computedAt":null,"results":[{"check":"privileged","status":"fail","evidence":"why"}]}],"nextAfter":null}`
	run := func(control string) string {
		startFakeBroker(t, map[string]string{"/compliance": report, "/compliance/results": results})
		var out, errOut bytes.Buffer
		if err := complianceReport("cis", control, "", "table", &out, &errOut); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if out := run(""); !strings.Contains(out, "nodes") || !strings.Contains(out, "workloads  Not in default") {
		t.Errorf("controls:\n%s", out)
	}
	if out := run("4.2.1"); !strings.Contains(out, "NODE") || !strings.Contains(out, "\ncp-1 ") {
		t.Errorf("nodes:\n%s", out)
	}
}
