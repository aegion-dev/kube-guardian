package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
)

func renderWithRBAC(t *testing.T, rbac string) string {
	t.Helper()
	var p api.Profile
	if err := json.Unmarshal([]byte(postureFixture(t, "profile_warn.json")), &p); err != nil {
		t.Fatal(err)
	}
	p.Dimensions["rbac"] = json.RawMessage(rbac)
	var b bytes.Buffer
	if err := renderProfileTable(&b, checkoutRef, &p); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestProfileGetPrintsRBAC(t *testing.T) {
	out := renderWithRBAC(t, `{"status":"risk","reasons":[],"analysis":{"serviceAccount":"checkout","boundRoleCount":2,"findings":[
		{"severity":"high","title":"Can read Secrets","role":"reader","binding":"reader-binding","clusterWide":true}]}}`)
	mustContain(t, out, "ServiceAccount checkout, 2 role(s) bound", "Can read Secrets", "reader-binding", "cluster\n")

	// Not reported: the reason is shown, and nothing that reads as clean.
	out = renderWithRBAC(t, `{"status":"unknown","reasons":[{"code":"rbac_not_reported","message":"RBAC has not been reported"}],"analysis":null}`)
	mustContain(t, out, "RBAC has not been reported")
	if strings.Contains(out, "role(s) bound") {
		t.Errorf("unreported RBAC printed as data:\n%s", out)
	}
}
