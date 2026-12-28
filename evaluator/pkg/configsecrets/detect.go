// Package configsecrets finds passwords, keys and tokens in the ConfigMaps
// running pods use, and reports to the broker where they are.
//
// The values are only looked at here. What leaves this package is the name of
// the ConfigMap, its key and the setting: never the value or a part of it.
package configsecrets

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxNamed is how many settings are named per ConfigMap. With more, the
	// last entry says how many.
	maxNamed = 5
	maxName  = 48
	maxKey   = 64
)

type format struct {
	re   *regexp.Regexp
	what string
	// Every match contains one of these, which is much faster to look for.
	hints []string
}

// The same formats as controller/src/plain_secrets.rs. Both are tested against
// test/fixtures/contracts/plain-secrets.json.
var formats = []format{
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY`), "private key", []string{"PRIVATE KEY"}},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), "AWS access key", []string{"AKIA", "ASIA"}},
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})`), "GitHub token", []string{"gh"}},
	{regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`), "GitLab token", []string{"glpat-"}},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), "Slack token", []string{"xox"}},
	{regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+`), "Slack webhook", []string{"hooks.slack.com"}},
	{regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{16,}`), "Stripe key", []string{"k_live_"}},
	{regexp.MustCompile(`\bAIza[A-Za-z0-9_-]{35}`), "Google API key", []string{"AIza"}},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}`), "signed token", []string{"eyJ"}},
}

var (
	// The password in scheme://user:password@host.
	urlPassword = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@]*:([^\s/@]+)@`)
	uuid        = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	// What a Kubernetes object, a host or a mode is called.
	aName = regexp.MustCompile(`^[a-z]+([-./][a-z0-9]+)*$`)

	// `name: value`, `name = value`, `export NAME=value`, `- name: value`.
	setting = regexp.MustCompile(`^[\s-]*(?:export\s+|set\s+)?["']?([A-Za-z_][A-Za-z0-9_.-]*)["']?\s*(?::=|=>|:|=)\s*(.*)$`)
	// `"name": "value"` anywhere in a line: JSON is often on a single one.
	jsonSetting = regexp.MustCompile(`"([A-Za-z_][A-Za-z0-9_.-]*)"\s*:\s*"((?:[^"\\]|\\.)*)"`)
	xmlSetting  = regexp.MustCompile(`<([A-Za-z_][A-Za-z0-9_.-]*)>([^<>]+)</`)
	// Redis has no separator.
	redisSetting = regexp.MustCompile(`^\s*(requirepass|masterauth)\s+(\S+)`)
	// `token = request.auth_token`: code, not a value.
	expression = regexp.MustCompile(`^[A-Za-z_]\w*(\.[A-Za-z_]\w*)+$`)
	camel      = regexp.MustCompile(`([a-z0-9])([A-Z])`)
)

func isReference(v string) bool {
	return strings.HasPrefix(v, "$") || strings.HasPrefix(v, "{{") || strings.HasPrefix(v, "<")
}

// inFormats returns the formats whose hints occur in text.
func inFormats(text string) []format {
	var out []format
	for _, f := range formats {
		if slices.ContainsFunc(f.hints, func(h string) bool { return strings.Contains(text, h) }) {
			out = append(out, f)
		}
	}
	return out
}

func knownFormat(v string, among []format) string {
	for _, f := range among {
		if f.re.MatchString(v) {
			return f.what
		}
	}
	if !strings.Contains(v, "://") {
		return ""
	}
	for _, m := range urlPassword.FindAllStringSubmatch(v, -1) {
		p := m[1]
		if !isReference(p) && !strings.HasPrefix(p, "{") && !strings.HasPrefix(p, "%") && strings.Trim(p, "*") != "" {
			return "password in a URL"
		}
	}
	return ""
}

func endsWith(name string, ends ...string) bool {
	return slices.ContainsFunc(ends, func(e string) bool { return strings.HasSuffix(name, e) })
}

// namedSecret reports whether a setting called name with this value holds a
// secret.
func namedSecret(name, value string) bool {
	v := strings.TrimSpace(value)
	if v == "" || isReference(v) || strings.HasPrefix(v, "/") || strings.Contains(v, "://") {
		return false
	}
	switch strings.ToLower(v) {
	case "true", "false", "yes", "no", "none", "null":
		return false
	}
	name = strings.ToUpper(camel.ReplaceAllString(name, "${1}_${2}"))
	name = strings.NewReplacer("-", "_", ".", "_").Replace(name)
	if endsWith(name, "PASSWORD", "PASSWD", "PASSPHRASE", "_PASS", "_PWD") {
		return name != "OLD_PWD" && name != "PROXY_PASS"
	}
	// These are also what a reference to a secret is called, or a limit.
	return endsWith(name, "SECRET", "TOKEN", "SECRET_KEY", "API_KEY", "APIKEY", "ACCESS_KEY",
		"PRIVATE_KEY", "ENCRYPTION_KEY", "MASTER_KEY", "AUTH_KEY", "CREDENTIALS") &&
		len(v) >= 8 &&
		strings.Trim(v, "0123456789") != "" &&
		(uuid.MatchString(v) || !aName.MatchString(v))
}

func short(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// judge returns what to call a setting that holds a secret, or "".
func judge(name, value string, among []format) string {
	if what := knownFormat(value, among); what != "" {
		return fmt.Sprintf("%s (%s)", short(name, maxName), what)
	}
	if namedSecret(name, value) {
		return short(name, maxName)
	}
	return ""
}

// literal takes the value out of what follows a separator. ok is false for
// what is not one: code, a nested block, a reference.
func literal(raw string) (v string, ok bool) {
	v = strings.TrimSpace(raw)
	if v == "" {
		return "", false
	}
	if q := v[0]; q == '"' || q == '\'' {
		end := strings.IndexByte(v[1:], q)
		if end < 0 {
			return "", false
		}
		v = v[1 : 1+end]
	} else {
		if i := strings.Index(v, " #"); i >= 0 {
			v = v[:i]
		}
		v = strings.TrimRight(strings.TrimSpace(v), ",;")
		if v == "" || strings.ContainsFunc(v, unicode.IsSpace) || strings.ContainsAny(v, "()[]{}\"'`") ||
			strings.ContainsAny(v[:1], "!&*|>%@") || expression.MatchString(v) {
			return "", false
		}
	}
	// A template fills it in.
	for _, r := range []string{"${", "$(", "{{", "%("} {
		if strings.Contains(v, r) {
			return "", false
		}
	}
	if v == "" || strings.ContainsAny(v[:1], "$<{[%") || strings.Trim(v, "*") == "" {
		return "", false
	}
	// The type of a setting, in a schema.
	return v, v != "string" && v != "str"
}

func isComment(line string) bool {
	l := strings.TrimSpace(line)
	return strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") || strings.HasPrefix(l, ";") ||
		strings.HasPrefix(l, "<!--") || strings.HasPrefix(l, "/*")
}

// Find names the settings of a ConfigMap's data that hold a secret, sorted.
func Find(data map[string]string) []string {
	seen := map[string]bool{}
	for key, text := range data {
		for _, hit := range inValue(key, text) {
			seen[hit] = true
		}
	}
	out := make([]string, 0, len(seen))
	for hit := range seen {
		out = append(out, hit)
	}
	slices.Sort(out)
	if n := len(out); n > maxNamed {
		out = append(out[:maxNamed-1:maxNamed-1], fmt.Sprintf("%d more", n-maxNamed+1))
	}
	return out
}

func inValue(key, text string) []string {
	among := inFormats(text)
	shown := short(key, maxKey)
	if !strings.Contains(strings.TrimSpace(text), "\n") {
		if hit := judge(key, text, among); hit != "" {
			return []string{hit}
		}
	}
	var out []string
	add := func(name, value string) {
		// Checked again: a name must not itself be the credential.
		if knownFormat(name, formats) != "" {
			return
		}
		if namedSecret(name, value) {
			out = append(out, fmt.Sprintf("%s in %s", short(name, maxName), shown))
		}
	}
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		if isComment(line) {
			continue
		}
		if what := knownFormat(line, among); what != "" {
			out = append(out, fmt.Sprintf("%s (%s)", shown, what))
			continue
		}
		if m := setting.FindStringSubmatch(line); m != nil {
			if v, ok := literal(m[2]); ok {
				add(m[1], v)
			}
		}
		if strings.Contains(line, `":`) || strings.Contains(line, `" :`) {
			for _, m := range jsonSetting.FindAllStringSubmatch(line, -1) {
				if v, ok := literal(`"` + m[2] + `"`); ok {
					add(m[1], v)
				}
			}
		}
		if strings.Contains(line, "</") {
			for _, m := range xmlSetting.FindAllStringSubmatch(line, -1) {
				if v, ok := literal(m[2]); ok {
					add(m[1], v)
				}
			}
		}
		if m := redisSetting.FindStringSubmatch(line); m != nil {
			if _, ok := literal(m[2]); ok {
				out = append(out, fmt.Sprintf("%s in %s", m[1], shown))
			}
		}
	}
	return out
}
