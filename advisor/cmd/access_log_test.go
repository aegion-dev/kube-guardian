package cmd

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAccessLog(t *testing.T) {
	startFakeBroker(t, map[string]string{"/access-log": `{"enabled":true,"keptDays":365,"lost":7,"nextBefore":null,"items":[
{"id":3,"firstAt":"2026-12-28T10:00:00Z","lastAt":"2026-12-28T10:04:00.123Z","count":12,"action":"view","method":"GET","route":"/compliance","target":"/compliance?namespace=shop","status":200,"credential":"read","reportedUser":"=ann\u001b[31m","client":"10.0.0.1"},
{"id":2,"firstAt":"2026-12-28T10:00:00Z","lastAt":"2026-12-28T10:00:00Z","count":2,"action":"refused","method":"GET","route":"/images/{digest}","target":"","status":401,"credential":"none","reportedUser":"","client":"10.0.0.9"},
{"id":1,"firstAt":"2026-12-28T10:00:00Z","lastAt":"2026-12-28T10:00:00Z","count":7,"action":"lost","method":"","route":"","target":"","status":0,"credential":"none","reportedUser":"","client":""}]}`})
	run := func(output string, limit int) (string, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		if err := accessLog(time.Now(), "", "", limit, output, &out, &errOut); err != nil {
			t.Fatal(err)
		}
		return out.String(), errOut.String()
	}
	out, errOut := run("table", 100)
	for _, want := range []string{"2026-12-28T10:04:00Z", "GET /compliance?namespace=shop", "GET /images/{digest}", "=ann?[31m"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if !strings.Contains(errOut, "7 requests") {
		t.Errorf("lost entries not said: %q", errOut)
	}
	out, _ = run("csv", 100)
	if rows, err := csv.NewReader(strings.NewReader(out)).ReadAll(); err != nil || len(rows) != 4 || !strings.HasPrefix(rows[1][8], "'=ann") {
		t.Errorf("%v %v", err, rows)
	}
	out, _ = run("json", 100)
	var got struct{ Items []map[string]any }
	if err := json.Unmarshal([]byte(out), &got); err != nil || len(got.Items) != 3 {
		t.Errorf("%v %s", err, out)
	}
}

func TestAccessLogOffMoreAndOld(t *testing.T) {
	startFakeBroker(t, map[string]string{"/access-log": `{"enabled":false,"keptDays":0,"items":[{"id":5,"action":"view"}],"nextBefore":5}`})
	var out, errOut bytes.Buffer
	if err := accessLog(time.Now(), "", "", 1, "table", &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if e := errOut.String(); !strings.Contains(e, "is off") || !strings.Contains(e, "may be more") {
		t.Errorf("%q", e)
	}
	startFakeBroker(t, map[string]string{})
	if err := accessLog(time.Now(), "", "", 1, "table", &out, &errOut); err == nil || !strings.Contains(err.Error(), "upgrade") {
		t.Errorf("got %v", err)
	}
}
