package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
)

// scanReport is one image scan: the `-o json` output of `images scan`.
type scanReport struct {
	Image          string `json:"image"`
	Digest         string `json:"digest,omitempty"`
	ManifestDigest string `json:"manifestDigest,omitempty"`
	Platform       string `json:"platform,omitempty"`
	Distro         string `json:"distro,omitempty"`
	DistroEOL      bool   `json:"distroEndOfLife"`
	DistroUnknown  bool   `json:"distroUnknown"`
	// A report given with --input: whether Grype had data for the release
	// of the distribution is only in its log.
	ReleaseUnverified bool          `json:"releaseUnverified"`
	Scanner           string        `json:"scanner"`
	ScannerVersion    string        `json:"scannerVersion"`
	DatabaseBuilt     string        `json:"databaseBuilt,omitempty"`
	Ignored           int           `json:"ignored"`
	NotFixed          int           `json:"notFixedLeftOut"`
	Findings          []scanFinding `json:"findings"`
}

type scanFinding struct {
	ID            string   `json:"id"`
	Aliases       []string `json:"aliases,omitempty"`
	Severity      string   `json:"severity"`
	Score         *float64 `json:"score"`
	KEV           bool     `json:"kev"`
	EPSS          *float64 `json:"epss"`
	Package       string   `json:"package"`
	Version       string   `json:"version"`
	Type          string   `json:"type"`
	PURL          string   `json:"purl,omitempty"`
	FixedVersions []string `json:"fixedVersions"`
	Paths         []string `json:"paths,omitempty"`
	URL           string   `json:"url,omitempty"`
	Description   string   `json:"description,omitempty"`
}

// grypeDoc is the part of Grype's JSON report read here.
type grypeDoc struct {
	Matches []struct {
		Vulnerability grypeVuln   `json:"vulnerability"`
		Related       []grypeVuln `json:"relatedVulnerabilities"`
		Artifact      struct {
			Name      string `json:"name"`
			Version   string `json:"version"`
			Type      string `json:"type"`
			PURL      string `json:"purl"`
			Locations []struct {
				Path string `json:"path"`
			} `json:"locations"`
		} `json:"artifact"`
	} `json:"matches"`
	Ignored []json.RawMessage `json:"ignoredMatches"`
	Alerts  []struct {
		Alerts []struct {
			Type string `json:"type"`
		} `json:"alerts"`
	} `json:"alertsByPackage"`
	Source *struct {
		Type   string          `json:"type"`
		Target json.RawMessage `json:"target"`
	} `json:"source"`
	Distro struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"distro"`
	Descriptor struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		DB      struct {
			Status *struct {
				Built string `json:"built"`
				Valid *bool  `json:"valid"`
			} `json:"status"`
		} `json:"db"`
	} `json:"descriptor"`
}

type grypeVuln struct {
	ID          string `json:"id"`
	DataSource  string `json:"dataSource"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	CVSS        []struct {
		Version string `json:"version"`
		Metrics struct {
			BaseScore float64 `json:"baseScore"`
		} `json:"metrics"`
	} `json:"cvss"`
	EPSS []struct {
		EPSS float64 `json:"epss"`
	} `json:"epss"`
	KnownExploited []json.RawMessage `json:"knownExploited"`
	Fix            struct {
		Versions []string `json:"versions"`
	} `json:"fix"`
}

// grypeDistros are the distributions Grype's database has data for (0.124.0,
// database schema 6), by Grype's name for them. A report does not say when
// there is none, so another name counts as not checked.
var grypeDistros = []string{
	"almalinux", "alpine", "amazonlinux", "archlinux", "azurelinux", "centos", "chainguard", "debian", "dhi",
	"echo", "fedora", "hummingbird", "mariner", "minimos", "oraclelinux", "photon", "postmarketos", "raspbian",
	"redhat", "rockylinux", "scientific", "secureos", "sles", "ubuntu", "wolfi",
}

// parseGrype reads a Grype JSON report. Anything that is not a complete
// report of an image is an error: an empty or cut document must not read as
// an image without vulnerabilities.
func parseGrype(raw []byte) (*scanReport, error) {
	var d grypeDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("not a Grype JSON report: %w", err)
	}
	switch {
	case d.Descriptor.Name != "grype" || d.Source == nil || d.Matches == nil:
		return nil, fmt.Errorf("not a Grype JSON report: run grype with -o json")
	case d.Source.Type != "image":
		return nil, fmt.Errorf("the report is of a %q, not an image", d.Source.Type)
	case d.Descriptor.DB.Status == nil || (d.Descriptor.DB.Status.Valid != nil && !*d.Descriptor.DB.Status.Valid):
		return nil, fmt.Errorf("grype had no valid vulnerability database")
	}
	var t struct {
		UserInput      string   `json:"userInput"`
		ManifestDigest string   `json:"manifestDigest"`
		RepoDigests    []string `json:"repoDigests"`
		OS             string   `json:"os"`
		Architecture   string   `json:"architecture"`
	}
	if err := json.Unmarshal(d.Source.Target, &t); err != nil || t.UserInput == "" {
		return nil, fmt.Errorf("the Grype report does not name its image")
	}
	rep := &scanReport{
		Image: t.UserInput, ManifestDigest: t.ManifestDigest,
		Distro:  strings.TrimSpace(d.Distro.Name + " " + d.Distro.Version),
		Scanner: "grype", ScannerVersion: d.Descriptor.Version, DatabaseBuilt: d.Descriptor.DB.Status.Built,
		Ignored: len(d.Ignored), Findings: []scanFinding{},
	}
	if len(t.RepoDigests) > 0 {
		_, rep.Digest, _ = strings.Cut(t.RepoDigests[0], "@")
	}
	if t.OS != "" && t.Architecture != "" {
		rep.Platform = t.OS + "/" + t.Architecture
	}
	for _, p := range d.Alerts {
		for _, a := range p.Alerts {
			rep.DistroEOL = rep.DistroEOL || a.Type == "distro-eol"
		}
	}

	// A release that is not a number (alpine "stream") is another
	// distribution's under this one's name.
	rep.DistroUnknown = indexOf(grypeDistros, strings.ToLower(d.Distro.Name)) < 0 ||
		(d.Distro.Version != "" && (d.Distro.Version[0] < '0' || d.Distro.Version[0] > '9'))

	// One finding per vulnerability and package, whatever the number of
	// files that revealed it.
	index := map[[4]string]int{}
	for _, m := range d.Matches {
		v, a := m.Vulnerability, m.Artifact
		k := [4]string{v.ID, a.Name, a.Version, a.Type}
		i, seen := index[k]
		if !seen {
			i = len(rep.Findings)
			index[k] = i
			f := scanFinding{
				ID: v.ID, Severity: grypeSeverity(v.Severity), Package: a.Name, Version: a.Version, Type: a.Type,
				PURL: a.PURL, URL: v.DataSource, Description: v.Description, FixedVersions: []string{},
			}
			rep.Findings = append(rep.Findings, f)
		}
		// Every match counts, not only the first: records of one
		// vulnerability can disagree.
		f := &rep.Findings[i]
		f.Severity = worseSeverity(f.Severity, grypeSeverity(v.Severity))
		for _, r := range append([]grypeVuln{v}, m.Related...) {
			f.merge(r)
		}
		f.FixedVersions = addUnique(f.FixedVersions, v.Fix.Versions...)
		for _, l := range a.Locations {
			f.Paths = addUnique(f.Paths, l.Path)
		}
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if x, y := scanRank(a.Severity), scanRank(b.Severity); x != y {
			return x < y
		}
		if a.KEV != b.KEV {
			return a.KEV
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.ID < b.ID
	})
	return rep, nil
}

// merge takes what a record of the same vulnerability adds: a distribution's
// own record often has no score or description, the CVE it refers to does.
func (f *scanFinding) merge(v grypeVuln) {
	if v.ID != f.ID {
		f.Aliases = addUnique(f.Aliases, v.ID)
	}
	if f.Description == "" {
		f.Description = v.Description
	}
	f.KEV = f.KEV || len(v.KnownExploited) > 0
	for _, e := range v.EPSS {
		if f.EPSS == nil || e.EPSS > *f.EPSS {
			s := e.EPSS
			f.EPSS = &s
		}
	}
	// The highest CVSS 3 or later score; a version 2 one only when there is
	// no other (its scale differs).
	if f.Score != nil {
		return
	}
	for _, old := range []bool{false, true} {
		for _, c := range v.CVSS {
			if strings.HasPrefix(c.Version, "2") == old && (f.Score == nil || c.Metrics.BaseScore > *f.Score) {
				s := c.Metrics.BaseScore
				f.Score = &s
			}
		}
		if f.Score != nil {
			return
		}
	}
}

// worseSeverity is the one that fails more gates: UNKNOWN fails them all,
// so only CRITICAL, which does too, replaces it.
func worseSeverity(a, b string) string {
	order := []string{"CRITICAL", "UNKNOWN", "HIGH", "MEDIUM", "LOW", "NONE"}
	if indexOf(order, b) < indexOf(order, a) {
		return b
	}
	return a
}

func addUnique(xs []string, add ...string) []string {
	for _, a := range add {
		if a != "" && indexOf(xs, a) < 0 {
			xs = append(xs, a)
		}
	}
	return xs
}

func grypeSeverity(s string) string {
	u := strings.ToUpper(s)
	switch {
	case u == "NEGLIGIBLE":
		return "NONE"
	case indexOf(severityOrder, u) >= 0:
		return u
	default:
		return "UNKNOWN"
	}
}

// scanRank sorts UNKNOWN after HIGH: it may be serious.
func scanRank(s string) int {
	if s == "UNKNOWN" {
		return 3
	}
	return indexOf(severityOrder, s) * 2
}

func (r *scanReport) keepFixed() {
	kept := []scanFinding{}
	for _, f := range r.Findings {
		if len(f.FixedVersions) > 0 {
			kept = append(kept, f)
		}
	}
	r.NotFixed = len(r.Findings) - len(kept)
	r.Findings = kept
}

func (r *scanReport) summary() string {
	n := map[string]int{}
	for _, f := range r.Findings {
		n[f.Severity]++
	}
	var parts []string
	for _, s := range []string{"CRITICAL", "HIGH", "UNKNOWN", "MEDIUM", "LOW", "NONE"} {
		if n[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n[s], strings.ToLower(s)))
		}
	}
	return fmt.Sprintf("%d findings: %s", len(r.Findings), strings.Join(parts, ", "))
}

func (r *scanReport) distroUnknownNote() string {
	if r.Distro == "" {
		return "the image names no distribution Grype knows, so its operating system packages, if any, were not checked"
	}
	return "Grype has no vulnerability data for " + cell(r.Distro) + ", so its operating system packages were not checked"
}

// notes are what the finding list alone would hide.
func (r *scanReport) notes() []string {
	var out []string
	if r.DistroEOL {
		out = append(out, cell(r.Distro)+" is end of life: newer vulnerabilities in its packages are not reported")
	}
	if r.DistroUnknown {
		out = append(out, r.distroUnknownNote())
	}
	if r.ReleaseUnverified {
		out = append(out, "read from a report, which does not say whether Grype had vulnerability data for "+cell(r.Distro)+"; let this command run Grype to check it")
	}
	if r.Ignored > 0 {
		out = append(out, fmt.Sprintf("%d match(es) hidden by Grype's ignore rules", r.Ignored))
	}
	if r.NotFixed > 0 {
		out = append(out, fmt.Sprintf("%d finding(s) without a fix left out (--only-fixed)", r.NotFixed))
	}
	return out
}

// --- SARIF -----------------------------------------------------------------

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Help             sarifText      `json:"help"`
	Properties       map[string]any `json:"properties"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []map[string]any  `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

// writeSARIF writes SARIF 2.1.0 as GitHub code scanning reads it: one rule
// per vulnerability, one result per affected package.
func writeSARIF(w io.Writer, r *scanReport) error {
	rules, results := []sarifRule{}, []sarifResult{}
	index := map[string]int{}
	repo := sarifRepo(r.Image)
	for _, f := range r.Findings {
		i, ok := index[f.ID]
		if !ok {
			i = len(rules)
			index[f.ID] = i
			desc := f.Description
			if desc == "" {
				desc = f.ID
			}
			rule := sarifRule{
				ID: f.ID, Name: "VulnerablePackage", FullDescription: sarifText{clip(desc, 1000)},
				ShortDescription: sarifText{f.ID + " in " + f.Package}, Help: sarifText{clip(desc, 1000)},
				Properties: map[string]any{"tags": []string{"security", "vulnerability"}},
			}
			if u, err := url.Parse(f.URL); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
				rule.HelpURI = f.URL
			}
			// GitHub shows its own severity from this number.
			if s := securitySeverity(f); s != "" {
				rule.Properties["security-severity"] = s
			}
			rules = append(rules, rule)
		}
		path := ""
		if len(f.Paths) > 0 {
			path = f.Paths[0]
		}
		fix := "No fixed version is known."
		if len(f.FixedVersions) > 0 {
			fix = "Fixed in " + strings.Join(f.FixedVersions, " or ") + "."
		}
		msg := fmt.Sprintf("%s %s (%s) in %s has %s (%s). %s", f.Package, f.Version, f.Type, r.Image, f.ID, strings.ToLower(f.Severity), fix)
		if f.KEV {
			msg += " It is known to be exploited."
		}
		// The same finding keeps its fingerprint across tags and versions,
		// so GitHub tracks one alert instead of opening a new one per build.
		sum := sha256.Sum256([]byte(strings.Join([]string{repo, f.ID, f.Package, f.Type, path}, "\x00")))
		results = append(results, sarifResult{
			RuleID: f.ID, RuleIndex: i, Level: sarifLevel(f.Severity), Message: sarifText{msg},
			Locations: []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": sarifURI(repo, path)},
					"region":           map[string]any{"startLine": 1},
				},
			}},
			PartialFingerprints: map[string]string{"primaryLocationLineHash": hex.EncodeToString(sum[:16]) + ":1"},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "kguardian", "informationUri": "https://github.com/kguardian-dev/kguardian", "rules": rules,
			}},
			"results": results,
			"properties": map[string]any{
				"image": r.Image, "digest": r.Digest, "scanner": r.Scanner + " " + r.ScannerVersion,
				"databaseBuilt": r.DatabaseBuilt, "notes": append([]string{}, r.notes()...),
			},
		}},
	})
}

func sarifLevel(sev string) string {
	switch sev {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM", "UNKNOWN":
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity is the score, unless it would show another severity than
// the one the gate uses: then the severity's own lowest score.
func securitySeverity(f scanFinding) string {
	bands := map[string][2]float64{"CRITICAL": {9, 10}, "HIGH": {7, 8.9}, "MEDIUM": {4, 6.9}, "LOW": {0.1, 3.9}, "NONE": {0, 0}}
	b, ok := bands[f.Severity]
	if !ok {
		return ""
	}
	if f.Score != nil && *f.Score >= b[0] && *f.Score <= b[1] {
		return fmt.Sprintf("%.1f", *f.Score)
	}
	return fmt.Sprintf("%.1f", b[0])
}

// sarifRepo is the image without its scheme, tag and digest.
func sarifRepo(image string) string {
	if scheme, rest, ok := strings.Cut(image, ":"); ok && !strings.ContainsAny(scheme, "./") && indexOf(
		[]string{"registry", "docker", "podman", "containerd", "oci-registry"}, scheme) >= 0 {
		image = rest
	}
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	return image
}

// sarifURI is a relative path: GitHub refuses results without one.
func sarifURI(repo, path string) string {
	parts := []string{}
	for _, p := range strings.Split(repo+"/"+path, "/") {
		if p != "" && p != "." && p != ".." {
			parts = append(parts, url.PathEscape(p))
		}
	}
	// A colon in the first segment (a registry port) would read as a scheme.
	return strings.ReplaceAll(strings.Join(parts, "/"), ":", "%3A")
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

// --- JUnit -----------------------------------------------------------------

type junitSuites struct {
	XMLName  xml.Name   `xml:"testsuites"`
	Tests    int        `xml:"tests,attr"`
	Failures int        `xml:"failures,attr"`
	Suite    junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Class   string    `xml:"classname,attr"`
	Name    string    `xml:"name,attr"`
	Failure *junitMsg `xml:"failure"`
	Skipped *junitMsg `xml:"skipped"`
}

type junitMsg struct {
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

// writeJUnit writes one test case per finding: failed when it fails the
// gate, or always without one; skipped when it is below the gate.
func writeJUnit(w io.Writer, r *scanReport, gate *scanGate) error {
	s := junitSuite{Name: "kguardian image scan: " + r.Image}
	for _, f := range r.Findings {
		m := &junitMsg{
			Message: fmt.Sprintf("%s %s: installed %s, fixed in %s", f.Severity, f.Package, f.Version, fmtFixed(f.FixedVersions)),
			Text:    strings.TrimSpace(clip(f.Description, 1000) + "\n" + f.URL),
		}
		c := junitCase{Class: r.Image, Name: fmt.Sprintf("%s in %s %s", f.ID, f.Package, f.Version)}
		if gate == nil || gate.hits(f) {
			c.Failure = m
			s.Failures++
		} else {
			m.Message += " (does not fail the gate)"
			c.Skipped = m
			s.Skipped++
		}
		s.Cases = append(s.Cases, c)
	}
	if len(s.Cases) == 0 {
		// Some CI systems fail a report without test cases.
		s.Cases = []junitCase{{Class: r.Image, Name: "no vulnerabilities found"}}
	}
	if r.DistroEOL || r.DistroUnknown {
		s.Cases = append(s.Cases, junitCase{Class: r.Image, Name: "operating system packages can be checked",
			Skipped: &junitMsg{Message: r.notes()[0]}})
		s.Skipped++
	} else if r.ReleaseUnverified {
		s.Cases = append(s.Cases, junitCase{Class: r.Image, Name: "vulnerability data for the release",
			Skipped: &junitMsg{Message: r.notes()[0]}})
		s.Skipped++
	}
	s.Tests = len(s.Cases)
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(junitSuites{Tests: s.Tests, Failures: s.Failures, Suite: s}); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
