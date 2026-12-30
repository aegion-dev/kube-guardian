// Package secrets finds keys, tokens and passwords that were built into an
// image. It reports the file and what kind of secret it holds, never the
// secret or a part of it.
//
// Images are full of sample keys and test data, so this is stricter than the
// check of a workload's settings: a credential in a known format counts in any
// text file outside the package directories, a setting called a password only
// in the files that exist to hold credentials.
package secrets

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	// MaxFileSize is the largest file that is read.
	MaxFileSize = 1 << 20
	minFileSize = 16
)

type format struct {
	re   *regexp.Regexp
	what string
	// Every match contains one of these, which is much faster to look for.
	hints []string
}

// The formats of controller/src/plain_secrets.rs, tested against the same
// test/fixtures/contracts/plain-secrets.json. Private keys and passwords in
// URLs are handled below.
var formats = []format{
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), "AWS access key", []string{"AKIA", "ASIA"}},
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})`), "GitHub token", []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}},
	{regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`), "GitLab token", []string{"glpat-"}},
	{regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), "npm token", []string{"npm_"}},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), "Slack token", []string{"xox"}},
	{regexp.MustCompile(`/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{16,}`), "Slack webhook", []string{"hooks.slack.com"}},
	{regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{16,}`), "Stripe key", []string{"k_live_"}},
	{regexp.MustCompile(`\bAIza[A-Za-z0-9_-]{35}`), "Google API key", []string{"AIza"}},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}`), tokenKind, []string{"eyJ"}},
}

// Kinds are all the answers In gives.
func Kinds() []string {
	out := []string{keyKind, urlKind, settingKind, registryKind}
	for _, f := range formats {
		out = append(out, f.what)
	}
	return out
}

const (
	keyKind      = "private key"
	urlKind      = "password in a URL"
	settingKind  = "password or token"
	registryKind = "registry login"
	tokenKind    = "signed token"
)

var (
	// A key is a header followed by its data, on lines of their own or with
	// the line ends escaped, as in JSON. Code that only knows the header does
	// not match, and an encrypted key is not usable by itself.
	keyHeader = regexp.MustCompile(`^\s*-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----\s*$`)
	keyData   = regexp.MustCompile(`^\s*(?:[A-Za-z0-9+/=]{40,}|(?:Version|Comment): .*)\s*$`)
	keyInline = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:\\+[rn]|\s)*[A-Za-z0-9+/=]{40,}`)

	urlPassword = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://([^\s/:@]*):([^\s/@]+)@`)
	setting     = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[:=]\s*["']?([^"'\s#]+)`)
	npmAuth     = regexp.MustCompile(`:_(?:authToken|auth|password)\s*=\s*["']?([^"'\s]+)`)
	netrc       = regexp.MustCompile(`\bpassword\s+(\S+)`)
	dockerAuth  = regexp.MustCompile(`"(?:auth|identitytoken)"\s*:\s*"([A-Za-z0-9+/=._-]{8,})"`)
	secretName  = regexp.MustCompile(`(?i)(?:password|passwd|passphrase|_pass|_pwd|secret|token|secret_key|api_?key|access_key|private_key|encryption_key|master_key|auth_key)$`)
	aName       = regexp.MustCompile(`^[a-z]+([-./][a-z0-9]+)*$`)
)

// What packages install: their documentation, examples and tests hold keys that
// protect nothing.
var skippedTrees = []string{
	"/usr/share/", "/usr/lib/", "/usr/lib64/", "/usr/include/", "/usr/src/", "/lib/", "/lib64/",
	"/usr/local/go/", "/usr/local/share/", "/usr/local/include/",
	"/var/lib/dpkg/", "/var/lib/apt/", "/var/lib/rpm/", "/lib/apk/", "/var/cache/",
	"/etc/ssl/certs/", "/etc/pki/ca-trust/", "/nix/store/",
}

var skippedDirs = map[string]bool{
	"node_modules": true, "site-packages": true, "dist-packages": true, "gems": true, "vendor": true,
	"test": true, "tests": true, "selftest": true, "__tests__": true, "testdata": true, "fixtures": true, "spec": true,
	"example": true, "examples": true, "sample": true, "samples": true,
	"doc": true, "docs": true, "documentation": true, "locale": true, "locales": true,
}

// Wanted reports whether the file at p (absolute) is worth reading.
func Wanted(p string, size int64, mime string) bool {
	if size < minFileSize || size > MaxFileSize {
		return false
	}
	if mime != "" && !strings.HasPrefix(mime, "text/") && !strings.Contains(mime, "json") && !strings.Contains(mime, "xml") && !strings.Contains(mime, "javascript") {
		return false
	}
	for _, t := range skippedTrees {
		if strings.HasPrefix(p, t) {
			return false
		}
	}
	for d := range strings.SplitSeq(path.Dir(p), "/") {
		d = strings.ToLower(d)
		if skippedDirs[d] || strings.HasSuffix(d, ".dist-info") || strings.HasSuffix(d, ".egg-info") {
			return false
		}
	}
	base := strings.ToLower(path.Base(p))
	// Debian's placeholder for a self-signed certificate. Many images have it
	// and nothing uses it until someone says so.
	if base == "ssl-cert-snakeoil.key" {
		return false
	}
	// A template, by its name.
	for _, s := range []string{".example", ".sample", ".template", ".dist", ".md", ".map"} {
		if strings.HasSuffix(base, s) {
			return false
		}
	}
	return !strings.Contains(base, ".example.") && !strings.Contains(base, ".sample.")
}

// holdsCredentials reports whether a file is there to hold them, so that the
// name of a setting is enough.
func holdsCredentials(p string) bool {
	base := path.Base(p)
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return true
	}
	if base == ".pypirc" || base == ".s3cfg" || base == ".boto" {
		return true
	}
	return strings.HasSuffix(p, "/.aws/credentials")
}

func isReference(v string) bool {
	return v == "" || strings.ContainsAny(v[:1], "$<{%[") || strings.Contains(v, "${") || strings.Trim(v, "*xX.") == ""
}

func namedSecret(name, v string) bool {
	if isReference(v) || v[0] == '/' || strings.Contains(v, "://") {
		return false
	}
	switch strings.ToLower(v) {
	case "true", "false", "yes", "no", "none", "null":
		return false
	}
	n := strings.NewReplacer("-", "_", ".", "_").Replace(name)
	if !secretName.MatchString(n) {
		return false
	}
	l := strings.ToLower(n)
	if strings.HasSuffix(l, "password") || strings.HasSuffix(l, "passwd") || strings.HasSuffix(l, "passphrase") ||
		strings.HasSuffix(l, "_pass") || strings.HasSuffix(l, "_pwd") {
		return true
	}
	// These are also what a reference to a secret is called, or a limit.
	return len(v) >= 8 && strings.Trim(v, "0123456789") != "" && !aName.MatchString(v)
}

// What documentation writes in place of a login: "https://user:password@host".
var (
	sampleUsers     = map[string]bool{"user": true, "username": true, "usr": true, "name": true, "login": true}
	samplePasswords = map[string]bool{"password": true, "passwd": true, "pass": true, "pwd": true, "secret": true, "token": true}
)

// issued reports whether a signed token was made to be used: it is still valid,
// or never expires and says who issued it. The examples in the code of
// libraries are neither.
func issued(token string) bool {
	_, rest, _ := strings.Cut(token, ".")
	payload, _, _ := strings.Cut(rest, ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return false
	}
	var claims struct {
		Exp *float64 `json:"exp"`
		Iss any      `json:"iss"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return false
	}
	if claims.Exp != nil {
		return *claims.Exp > float64(time.Now().Unix())
	}
	return claims.Iss != nil
}

// isCode reports whether a file is the text of a program.
func isCode(base string) bool {
	switch strings.ToLower(path.Ext(base)) {
	case ".py", ".pyi", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".php", ".rb", ".go", ".rs", ".java", ".cs", ".pl", ".pm", ".lua":
		return true
	}
	return false
}

// known returns every kind of known credential in a line.
func known(line string, among []format, code, credentials bool) []string {
	var out []string
	for _, f := range among {
		if slices.ContainsFunc(f.re.FindAllString(line, -1), func(m string) bool {
			return !strings.HasSuffix(m, "EXAMPLE") && (f.what != tokenKind || !code || issued(m))
		}) {
			out = append(out, f.what)
		}
	}
	if strings.Contains(line, "://") {
		for _, m := range urlPassword.FindAllStringSubmatch(line, -1) {
			sample := !credentials && sampleUsers[strings.ToLower(m[1])] && samplePasswords[strings.ToLower(m[2])]
			if !isReference(m[2]) && !sample {
				return append(out, urlKind)
			}
		}
	}
	return out
}

func isComment(line string) bool {
	l := strings.TrimSpace(line)
	return strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") || strings.HasPrefix(l, ";") ||
		strings.HasPrefix(l, "*") || strings.HasPrefix(l, "/*") || strings.HasPrefix(l, "<!--")
}

// In returns the kinds of secret in the file at p, sorted. It reads at most
// MaxFileSize of it.
func In(p string, r io.Reader) ([]string, error) {
	text, err := io.ReadAll(io.LimitReader(r, MaxFileSize))
	if err != nil {
		return nil, err
	}
	// Binary after all.
	if bytes.IndexByte(text[:min(len(text), 8000)], 0) >= 0 {
		return nil, nil
	}
	var among []format
	for _, f := range formats {
		if slices.ContainsFunc(f.hints, func(h string) bool { return bytes.Contains(text, []byte(h)) }) {
			among = append(among, f)
		}
	}
	keys := bytes.Contains(text, []byte("PRIVATE KEY"))
	urls := bytes.Contains(text, []byte("://"))
	credentials := holdsCredentials(p)
	base := path.Base(p)
	code := isCode(base)
	special := base == ".npmrc" || base == ".netrc" || base == "_netrc" ||
		strings.HasSuffix(p, "/.docker/config.json") || base == ".dockerconfigjson"
	if len(among) == 0 && !keys && !urls && !credentials && !special {
		return nil, nil
	}
	found := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(text))
	sc.Buffer(nil, MaxFileSize+1)
	afterHeader := false
	for sc.Scan() {
		line := sc.Text()
		if keys {
			if afterHeader && keyData.MatchString(line) || slices.ContainsFunc(keyInline.FindAllString(line, -1), usable) {
				found[keyKind] = true
			}
			if strings.TrimSpace(line) != "" {
				afterHeader = keyHeader.MatchString(line) && usable(line)
			}
		}
		if base == ".npmrc" {
			// Its lines start with "//", so before comments are left out.
			if m := npmAuth.FindStringSubmatch(line); m != nil && !isReference(m[1]) {
				found["npm token"] = true
			}
		}
		if isComment(line) {
			continue
		}
		// A URL with a password is common in the text of programs, so there it
		// has to be a file of settings.
		for _, what := range known(line, among, code, credentials || base == ".git-credentials") {
			if what != urlKind || credentials || base == ".git-credentials" || isConfig(base) {
				found[what] = true
			}
		}
		if credentials {
			if m := setting.FindStringSubmatch(line); m != nil && namedSecret(m[1], m[2]) {
				found[settingKind] = true
			}
		}
		if base == ".netrc" || base == "_netrc" {
			if m := netrc.FindStringSubmatch(line); m != nil && !isReference(m[1]) {
				found[settingKind] = true
			}
		}
		if special && strings.HasSuffix(strings.ToLower(base), "json") {
			if dockerAuth.MatchString(line) {
				found[registryKind] = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(found))
	for f := range found {
		out = append(out, f)
	}
	slices.Sort(out)
	return out, nil
}

func usable(key string) bool { return !strings.Contains(key, "ENCRYPTED") }

func isConfig(base string) bool {
	switch strings.ToLower(path.Ext(base)) {
	case ".yaml", ".yml", ".json", ".toml", ".ini", ".conf", ".cfg", ".properties", ".config":
		return true
	}
	return false
}
