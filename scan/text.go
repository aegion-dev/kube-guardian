package main

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// severityOrder ranks severities, most severe first.
var severityOrder = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}

func indexOf(xs []string, s string) int {
	for i, x := range xs {
		if x == s {
			return i
		}
	}
	return -1
}

func orDashStr(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func fmtFloat(v *float64) string {
	if v == nil {
		return "-"
	}
	return strconv.FormatFloat(*v, 'f', 1, 64)
}

// fmtFixed renders every fixed version the sources give, as the broker
// lists them (source order). None is picked: text order is not version
// order. "-" when no source has a fix.
func fmtFixed(v []string) string {
	if len(v) == 0 {
		return "-"
	}
	return strings.Join(v, " or ")
}

// parseOutput normalises -o and checks it against the allowed formats.
func parseOutput(raw string, allowed ...string) (string, error) {
	o := strings.ToLower(strings.TrimSpace(raw))
	for _, a := range allowed {
		if o == a {
			return o, nil
		}
	}
	return "", fmt.Errorf("invalid --output %q: must be one of %s", raw, strings.Join(allowed, ", "))
}

// cell makes free text safe for a tabwriter column.
func cell(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n':
			return ' '
		// Other control characters and invisible format characters (bidi
		// overrides, zero-width marks, line separators) in cluster data
		// never reach the terminal.
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029':
			return '?'
		}
		return r
	}, s)
}
