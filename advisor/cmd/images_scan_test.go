package cmd

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testdata/grype-python36.json is five matches of a real Grype 0.124.0
// report of python:3.6-alpine (an end-of-life Alpine).

func grypeFixture(t *testing.T, edit func(map[string]any)) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/grype-python36.json")
	require.NoError(t, err)
	var d map[string]any
	require.NoError(t, json.Unmarshal(raw, &d))
	if edit != nil {
		edit(d)
	}
	raw, err = json.Marshal(d)
	require.NoError(t, err)
	return string(raw)
}

func supported(d map[string]any) { delete(d, "alertsByPackage") }

func match(d map[string]any, i int) map[string]any {
	return d["matches"].([]any)[i].(map[string]any)["vulnerability"].(map[string]any)
}

// scan runs the command on a report and returns its exit code and output.
func scan(t *testing.T, report string, o scanOptions) (int, string, string) {
	t.Helper()
	o.input = "-"
	if o.output == "" {
		o.output = "table"
	}
	var out, errw bytes.Buffer
	err := asGateResult(imagesScan(context.Background(), nil, o, strings.NewReader(report), &out, &errw))
	if err == nil {
		return 0, out.String(), errw.String()
	}
	var ge *gateError
	require.ErrorAs(t, err, &ge)
	return ge.code, out.String(), errw.String() + ge.msg
}

func TestScanExitCodes(t *testing.T) {
	kev := func(d map[string]any) {
		supported(d)
		match(d, 3)["knownExploited"] = []any{map[string]any{"cve": "CVE-2024-11168"}}
	}
	unknown := func(d map[string]any) {
		supported(d)
		d["matches"] = d["matches"].([]any)[4:]
		match(d, 0)["severity"] = "Unknown"
	}
	negligible := func(d map[string]any) { supported(d); d["matches"] = d["matches"].([]any)[4:] }
	none := func(d map[string]any) { d["matches"] = []any{} }
	noDistro := func(d map[string]any) { supported(d); none(d); d["distro"] = map[string]any{"name": "", "version": ""} }
	for name, c := range map[string]struct {
		edit func(map[string]any)
		o    scanOptions
		want int
	}{
		"no gate":                       {supported, scanOptions{}, 0},
		"critical":                      {supported, scanOptions{failOn: "critical"}, 1},
		"negligible is below low":       {negligible, scanOptions{failOn: "low"}, 0},
		"unknown severity counts":       {unknown, scanOptions{failOn: "critical"}, 1},
		"kev":                           {kev, scanOptions{failOn: "kev"}, 1},
		"no kev":                        {supported, scanOptions{failOn: "KEV"}, 0},
		"end of life is not a pass":     {none, scanOptions{failOn: "low"}, 3},
		"end of life accepted":          {none, scanOptions{failOn: "low", allowEOL: true}, 0},
		"end of life, findings":         {nil, scanOptions{failOn: "high", allowEOL: true}, 1},
		"no distribution":               {noDistro, scanOptions{failOn: "low"}, 3},
		"no distribution, eol accepted": {noDistro, scanOptions{failOn: "low", allowEOL: true}, 3},
		"unsupported distribution":      {func(d map[string]any) { noDistro(d); d["distro"] = map[string]any{"name": "gentoo", "version": "2"} }, scanOptions{failOn: "low"}, 3},
		"another distribution's release": {func(d map[string]any) {
			noDistro(d)
			d["distro"] = map[string]any{"name": "alpine", "version": "stream"}
		}, scanOptions{failOn: "low"}, 3},
		"no distribution accepted":      {noDistro, scanOptions{failOn: "low", allowNoOS: true}, 0},
		"tiers need a running workload": {nil, scanOptions{failOn: "p0"}, 2},
		"bad output":                    {nil, scanOptions{output: "yaml"}, 2},
		"unwritable report":             {nil, scanOptions{sarif: "/nonexistent/x.sarif"}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			got, _, msg := scan(t, grypeFixture(t, c.edit), c.o)
			assert.Equal(t, c.want, got, msg)
		})
	}
}

func TestScanRefusesWhatIsNotACompleteImageReport(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"other tool":  func(d map[string]any) { d["descriptor"].(map[string]any)["name"] = "syft" },
		"no matches":  func(d map[string]any) { delete(d, "matches") },
		"no source":   func(d map[string]any) { delete(d, "source") },
		"a directory": func(d map[string]any) { d["source"].(map[string]any)["type"] = "directory" },
		"no database": func(d map[string]any) { delete(d["descriptor"].(map[string]any), "db") },
	} {
		t.Run(name, func(t *testing.T) {
			code, _, _ := scan(t, grypeFixture(t, edit), scanOptions{})
			assert.Equal(t, 2, code)
		})
	}
	for _, raw := range []string{"", "{}", "null", grypeFixture(t, nil)[:500]} {
		code, _, _ := scan(t, raw, scanOptions{})
		assert.Equal(t, 2, code, raw)
	}
}

func TestScanReport(t *testing.T) {
	rep, err := parseGrype([]byte(grypeFixture(t, func(d map[string]any) {
		// The same package found through a second file is one finding.
		m := d["matches"].([]any)
		raw, _ := json.Marshal(m[0])
		var again map[string]any
		_ = json.Unmarshal(raw, &again)
		again["artifact"].(map[string]any)["locations"] = []any{map[string]any{"path": "/usr/bin/python"}}
		d["matches"] = append(m, again)
		d["ignoredMatches"] = []any{map[string]any{}}
	})))
	require.NoError(t, err)
	require.Len(t, rep.Findings, 5)
	assert.Equal(t, "sha256:579978dec4602646fe1262f02b96371779bfb0294e92c91392707fa999c0c989", rep.Digest)
	assert.Equal(t, "linux/amd64", rep.Platform)
	assert.True(t, rep.DistroEOL)
	assert.Len(t, rep.notes(), 2)
	var ids []string
	for _, f := range rep.Findings {
		ids = append(ids, f.ID)
	}
	assert.Equal(t, []string{"CVE-2022-25236", "GHSA-qwmp-2cf2-g9g6", "CVE-2007-4559", "CVE-2024-11168", "CVE-2026-19552"}, ids)
	assert.Equal(t, []string{"CVE-2022-40898"}, rep.Findings[1].Aliases)
	assert.Contains(t, rep.Findings[2].Paths, "/usr/bin/python")
	assert.Equal(t, 9.8, *rep.Findings[2].Score, "CVSS 3 wins over 2")
}

func TestScanOnlyFixedSaysWhatItLeftOut(t *testing.T) {
	report := grypeFixture(t, func(d map[string]any) {
		supported(d)
		match(d, 2)["fix"] = map[string]any{"versions": []any{}, "state": "not-fixed"}
	})
	code, _, msg := scan(t, report, scanOptions{failOn: "critical", onlyFixed: true})
	assert.Equal(t, 0, code)
	assert.Contains(t, msg, "1 finding(s) without a fix left out")
	assert.Contains(t, msg, "does not say whether Grype had vulnerability data for alpine 3.15.0")
}

func TestScanSARIF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.sarif")
	scan(t, grypeFixture(t, nil), scanOptions{sarif: path})
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var d struct {
		Version string
		Runs    []struct {
			Tool    struct{ Driver struct{ Rules []sarifRule } }
			Results []struct {
				RuleID              string
				RuleIndex           int
				Level               string
				PartialFingerprints map[string]string
				Locations           []struct {
					PhysicalLocation struct{ ArtifactLocation struct{ URI string } }
				}
			}
		}
	}
	require.NoError(t, json.Unmarshal(raw, &d))
	assert.Equal(t, "2.1.0", d.Version)
	run := d.Runs[0]
	require.Len(t, run.Results, 5)
	for _, r := range run.Results {
		assert.Equal(t, r.RuleID, run.Tool.Driver.Rules[r.RuleIndex].ID)
		assert.NotEmpty(t, r.PartialFingerprints["primaryLocationLineHash"])
	}
	assert.Equal(t, "error", run.Results[0].Level)
	assert.Equal(t, "docker.io/library/python/lib/apk/db/installed", run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI)
	// Medium, though its score is 9.8: GitHub must show what the gate used.
	assert.Equal(t, "4.0", run.Tool.Driver.Rules[2].Properties["security-severity"])
}

func TestSARIFLocation(t *testing.T) {
	for in, want := range map[string]string{
		"python:3.6": "python", "ghcr.io/a/b:1@sha256:00": "ghcr.io/a/b", "localhost:5000/a": "localhost:5000/a",
		"registry:docker.io/a:1": "docker.io/a", "docker:a": "a",
	} {
		assert.Equal(t, want, sarifRepo(in), in)
	}
	assert.Equal(t, "localhost%3A5000/a/etc/x%20y", sarifURI("localhost:5000/a", "/../etc/x y"))
}

func TestScanJUnit(t *testing.T) {
	read := func(edit func(map[string]any), failOn string) junitSuites {
		path := filepath.Join(t.TempDir(), "r.xml")
		scan(t, grypeFixture(t, edit), scanOptions{junit: path, failOn: failOn})
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var s junitSuites
		require.NoError(t, xml.Unmarshal(raw, &s))
		assert.Equal(t, s.Tests, len(s.Suite.Cases))
		return s
	}
	s := read(func(d map[string]any) {
		supported(d)
		match(d, 0)["description"] = "a <b> & \x01 ]]>"
	}, "high")
	assert.Equal(t, [3]int{6, 2, 4}, [3]int{s.Tests, s.Failures, s.Suite.Skipped}, "the release was not checked")
	assert.Equal(t, 5, read(supported, "").Failures, "every finding fails without a gate")
	s = read(func(d map[string]any) { supported(d); d["matches"] = []any{} }, "high")
	assert.Equal(t, [2]int{2, 0}, [2]int{s.Tests, s.Failures})
	s = read(func(d map[string]any) { d["matches"] = []any{} }, "high")
	assert.Equal(t, 1, s.Suite.Skipped, "end of life shows")
}

// A stand-in grype that records how it was called.
func fakeGrype(t *testing.T, script string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "grype")
	require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o755))
	return p
}

func TestScanRunsGrypeAwayFromTheRepository(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(repo, ".grype.yaml"), []byte("ignore: []\n"), 0o600))
	log := filepath.Join(t.TempDir(), "log")
	fixture, err := filepath.Abs("testdata/grype-python36.json")
	require.NoError(t, err)
	bin := fakeGrype(t, `{ echo "$@"; ls -A; } > `+log+"\ncat "+fixture+"\n")
	t.Chdir(repo)
	o := scanOptions{output: "json", grype: bin, config: "my.yaml", platform: "linux/arm64"}
	var out, errw bytes.Buffer
	require.NoError(t, imagesScan(context.Background(), []string{"example/app:1"}, o, nil, &out, &errw))
	var rep scanReport
	require.NoError(t, json.Unmarshal(out.Bytes(), &rep))
	assert.Len(t, rep.Findings, 5)
	assert.False(t, rep.ReleaseUnverified)
	got, err := os.ReadFile(log)
	require.NoError(t, err)
	assert.Equal(t, "-o json -c "+filepath.Join(repo, "my.yaml")+" --platform=linux/arm64 -- example/app:1\n", string(got),
		"nothing of the repository in the working directory")
}

func TestScanFailuresAreNotResults(t *testing.T) {
	report, err := filepath.Abs("testdata/grype-python36.json")
	require.NoError(t, err)
	run := func(image, bin string) error {
		return asGateResult(imagesScan(context.Background(), []string{image}, scanOptions{output: "table", grype: bin}, nil, &bytes.Buffer{}, &bytes.Buffer{}))
	}
	for name, err := range map[string]error{
		"grype fails":        run("a", fakeGrype(t, "echo no such image >&2; exit 1")),
		"fails after output": run("a", fakeGrype(t, "cat "+report+"; exit 2")),
		"grype missing":      run("a", "/nonexistent/grype"),
		"an option as image": run("--config=x", fakeGrype(t, "cat "+report)),
	} {
		var ge *gateError
		require.True(t, errors.As(err, &ge), name)
		assert.Equal(t, 2, ge.code, name)
		if name == "grype fails" {
			assert.Contains(t, ge.msg, "no such image")
		}
	}
}

func TestScanDuplicateMatchesKeepTheWorst(t *testing.T) {
	for _, c := range [][3]string{
		{"Low", "Critical", "CRITICAL"}, {"Critical", "Low", "CRITICAL"},
		{"Unknown", "Low", "UNKNOWN"}, {"High", "Unknown", "UNKNOWN"}, {"Unknown", "Critical", "CRITICAL"},
	} {
		for _, exploited := range []int{0, 1} {
			rep, err := parseGrype([]byte(grypeFixture(t, func(d map[string]any) {
				var again map[string]any
				raw, _ := json.Marshal(d["matches"].([]any)[0])
				_ = json.Unmarshal(raw, &again)
				d["matches"] = []any{d["matches"].([]any)[0], again}
				match(d, 0)["severity"], match(d, 1)["severity"] = c[0], c[1]
				match(d, exploited)["knownExploited"] = []any{map[string]any{}}
			})))
			require.NoError(t, err)
			require.Len(t, rep.Findings, 1)
			assert.Equal(t, c[2], rep.Findings[0].Severity, c)
			assert.True(t, rep.Findings[0].KEV)
		}
	}
}

// Grype names a release it has no data for like any other; only its log says so.
func TestScanReadsThatGrypeHasNoData(t *testing.T) {
	report := filepath.Join(t.TempDir(), "r.json")
	require.NoError(t, os.WriteFile(report, []byte(grypeFixture(t, func(d map[string]any) {
		supported(d)
		d["matches"] = []any{}
	})), 0o600))
	for warning, want := range map[string]int{
		"": 0, "WARN something else": 0,
		"WARN no vulnerability data for this distro release distro=alpine@stream":           3,
		"WARN Unable to determine the OS distribution of some packages. This may result in": 3,
	} {
		o := scanOptions{output: "table", failOn: "low", grype: fakeGrype(t, "echo '"+warning+"' >&2; cat "+report)}
		err := asGateResult(imagesScan(context.Background(), []string{"a"}, o, nil, &bytes.Buffer{}, &bytes.Buffer{}))
		if want == 0 {
			assert.NoError(t, err, warning)
			continue
		}
		var ge *gateError
		require.ErrorAs(t, err, &ge, warning)
		assert.Equal(t, want, ge.code)
		assert.Contains(t, ge.msg, "no vulnerability data for alpine 3.15.0")
	}
}

func TestScanShowsGrypeWarnings(t *testing.T) {
	report, err := filepath.Abs("testdata/grype-python36.json")
	require.NoError(t, err)
	var errw bytes.Buffer
	o := scanOptions{output: "table", grype: fakeGrype(t, "echo 'WARN not checked' >&2; cat "+report)}
	require.NoError(t, imagesScan(context.Background(), []string{"a"}, o, nil, &bytes.Buffer{}, &errw))
	assert.Contains(t, errw.String(), "grype: WARN not checked\n")
}

func TestScanRecord(t *testing.T) {
	var got struct {
		SchemaVersion int
		Report        scanReport
		Gate          *ciGate
		Run           ciRun
	}
	status, posts := http.StatusCreated, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts++
		assert.Equal(t, "POST /ci/scans Bearer ci-token", r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		zr, err := gzip.NewReader(r.Body)
		if assert.NoError(t, err) {
			got.Gate = nil
			assert.NoError(t, json.NewDecoder(zr).Decode(&got))
		}
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(status)
	}))
	defer srv.Close()
	oldURL, oldToken := api.BrokerBaseURL, api.BrokerAuthToken
	defer func() { api.BrokerBaseURL, api.BrokerAuthToken = oldURL, oldToken }()
	for k, v := range map[string]string{
		brokerURLEnv: srv.URL, "KGUARDIAN_BROKER_TOKEN": "ci-token", "GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com",
		"GITHUB_REPOSITORY": "example/app", "GITHUB_RUN_ID": "7", "GITHUB_REF_NAME": "main", "GITHUB_SHA": "abc",
	} {
		t.Setenv(k, v)
	}
	record := func(o scanOptions) (int, string) {
		o.record = true
		code, _, msg := scan(t, grypeFixture(t, supported), o)
		return code, msg
	}

	code, msg := record(scanOptions{failOn: "high"})
	assert.Equal(t, 1, code)
	assert.Contains(t, msg, "recorded in kguardian")
	assert.Equal(t, 1, got.SchemaVersion)
	assert.Equal(t, &ciGate{FailOn: "high", Result: "fail"}, got.Gate)
	assert.Equal(t, ciRun{URL: "https://github.com/example/app/actions/runs/7", Ref: "main", Commit: "abc"}, got.Run)
	require.Len(t, got.Report.Findings, 5)
	assert.Empty(t, got.Report.Findings[0].Description)
	record(scanOptions{failOn: "kev"})
	assert.Equal(t, &ciGate{FailOn: "kev", Result: "pass"}, got.Gate)
	record(scanOptions{})
	assert.Nil(t, got.Gate)

	// A broker that refuses never changes the build's result.
	for _, status = range []int{503, 403, 404, 302} {
		posts = 0
		code, msg = record(scanOptions{failOn: "kev"})
		assert.Equal(t, 0, code, status)
		assert.Contains(t, msg, "was not recorded")
		assert.NotContains(t, msg, "ci-token")
		assert.Equal(t, 1, posts, "no redirect followed")
	}

	// Nowhere to record to is a mistake in the pipeline: found before scanning.
	t.Setenv("KGUARDIAN_BROKER_TOKEN", "")
	t.Setenv("BROKER_AUTH_TOKEN", "")
	code, _ = record(scanOptions{})
	assert.Equal(t, 2, code)
	t.Setenv(brokerURLEnv, "")
	code, _ = record(scanOptions{})
	assert.Equal(t, 2, code)
}
