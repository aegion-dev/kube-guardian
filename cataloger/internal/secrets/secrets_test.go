package secrets

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var repeated = regexp.MustCompile(`\{([^{}:]+):(\d+)\}`)

// expand writes {text:n} out as n characters of text, repeated: a credential
// spelled out in a file would set off secret scanners.
func expand(s string) string {
	return repeated.ReplaceAllStringFunc(s, func(m string) string {
		p := repeated.FindStringSubmatch(m)
		n, _ := strconv.Atoi(p[2])
		return strings.Repeat(p[1], n/len(p[1])+1)[:n]
	})
}

func in(t *testing.T, p, text string) []string {
	t.Helper()
	got, err := In(p, strings.NewReader(expand(text)))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// The controller and the evaluator read this same file.
func TestSharedFormats(t *testing.T) {
	raw, err := os.ReadFile("../../../test/fixtures/contracts/plain-secrets.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Name, Value, Want string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range cases {
		_, what, ok := strings.Cut(strings.TrimSuffix(c.Want, ")"), " (")
		if !ok || what == "private key" {
			continue
		}
		n++
		if got := in(t, "/app/config.yaml", "x: "+c.Value+"\n"); !slices.Equal(got, []string{what}) {
			t.Errorf("%s: got %q", what, got)
		}
	}
	if n < 7 {
		t.Fatalf("only %d formats tested", n)
	}
}

const pem = "-----BEGIN RSA {PRIVATE KEY:11}-----\n{MIIabc12:64}\n{MIIabc12:64}\n-----END-----\n"

func TestFound(t *testing.T) {
	for _, c := range []struct{ p, text, want string }{
		{"/etc/ssh/ssh_host_rsa_key", pem, "private key"},
		{"/app/server.pem", "junk\n" + strings.Replace(pem, "RSA ", "", 1), "private key"},
		{"/app/key", "-----BEGIN RSA {PRIVATE KEY:11}-----\nVersion: GnuPG v2\n\nabc", "private key"},
		{"/app/key", "-----BEGIN PGP {PRIVATE KEY:11} BLOCK-----\n\n{lQVYBG12:64}\n", "private key"},
		{"/app/account.json", `{"type":"service_account","private_key":"-----BEGIN {PRIVATE KEY:11}-----\n{MIIabc12:64}\n"}`, "private key"},
		{"/app/session.json", `{"value": "eyJ{hbGciOiJ:12}.eyJ{hIjoiYiJ9:12}.{jiMyrsmD:24}"}`, "signed token"},
		{"/app/keys.txt", "AKIAIOSFODNN7EXAMPLE AKIA{A1B2C3D4:16}\n", "AWS access key"},
		{"/app/bundle.json", `{"a":"` + strings.Repeat("x ", 100_000) + `","k":"AKIA{A1B2C3D4:16}"}`, "AWS access key"},
		{"/app/.env", "A=1\nexport DB_PASSWORD='abc'\n", "password or token"},
		{"/app/prod.env", "API_KEY=Zk3qPz81mmA\n", "password or token"},
		{"/root/.aws/credentials", "[default]\naws_secret_access_key = {Ab1/:40}\n", "password or token"},
		{"/root/.npmrc", "//registry.npmjs.org/:_authToken={Ab1-:36}\n", "npm token"},
		{"/root/.netrc", "machine example.com login me password abc12345\n", "password or token"},
		{"/root/.docker/config.json", `{"auths":{"ghcr.io":{"auth":"{QWxh:24}"}}}`, "registry login"},
		{"/root/.git-credentials", "https://me:abcdefg1@github.com\n", "password in a URL"},
		{"/app/settings.yaml", "db: postgres://a:abcdefg1@db/x\n", "password in a URL"},
	} {
		if got := in(t, c.p, c.text); !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: got %q, want %q", c.p, got, c.want)
		}
	}
}

func TestEveryKindOnALineIsFound(t *testing.T) {
	got := in(t, "/app/a.json", `{"a":"AKIA{A1B2C3D4:16}","b":"ghp_{A1b2C3d4:36}"}`)
	if !slices.Equal(got, []string{"AWS access key", "GitHub token"}) {
		t.Errorf("got %q", got)
	}
}

func TestATokenInCodeCountsWhenItWasIssued(t *testing.T) {
	for claims, want := range map[string]bool{
		`{"iss":"supabase","role":"service_role","exp":4102444800}`: true,
		`{"iss":"kubernetes/serviceaccount","sub":"system:x"}`:      true,
		`{"role":"admin","exp":4102444800}`:                         true,
		`{"iss":"joe","exp":1300819380}`:                            false,
		`{"sub":"1234567890","name":"John Doe","iat":1516239022}`:   false,
	} {
		token := "eyJhbGciOiJIUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + "." + strings.Repeat("Ab3_", 8)
		if got := in(t, "/app/client.js", "const key = '"+token+"'\n"); (len(got) == 1) != want {
			t.Errorf("%s: got %q", claims, got)
		}
	}
}

func TestAnOrdinaryWordCanBeAPassword(t *testing.T) {
	for p, text := range map[string]string{
		"/app/config.yaml":       "db: postgres://shop:password@db/x\n",
		"/app/.env":              "DB=postgres://user:password@db/x\n",
		"/root/.git-credentials": "https://user:password@git.internal\n",
	} {
		if got := in(t, p, text); !slices.Contains(got, "password in a URL") {
			t.Errorf("%s: got %q", p, got)
		}
	}
}

func TestNotFound(t *testing.T) {
	for _, c := range []struct{ p, text string }{
		{"/app/pem.js", "const h = '-----BEGIN {PRIVATE KEY:11}-----';\nconst b = '{MIIabc12:64}'\n"},
		{"/app/a.txt", "-----BEGIN {PRIVATE KEY:11}-----\nyour key here\n"},
		{"/app/enc.pem", "-----BEGIN ENCRYPTED {PRIVATE KEY:11}-----\n{MIIabc12:64}\n"},
		{"/app/enc2.pem", "-----BEGIN RSA {PRIVATE KEY:11}-----\nProc-Type: 4,ENCRYPTED\n\n{MIIabc12:64}\n"},
		{"/app/aws.txt", "key: AKIAIOSFODNN7EXAMPLE and more text\n"},
		{"/app/main.py", "url = 'postgres://user:abcdefg1@localhost/x'\n"},
		{"/app/config.yaml", "password: abcdefg1 and more text\n"},
		{"/app/config.yaml", "db: postgres://a:${DB_PASSWORD}@db/x\n"},
		{"/app/config.yaml", "# db: postgres://a:abcdefg1@db/x\n"},
		{"/app/.env", "DB_PASSWORD=\nDB_PASSWORD=${X}\nTOKEN_TTL=Abcdefg12\nTLS_SECRET=web-tls\n"},
		{"/app/.env", "API_KEY=xxxxxxxxxxxx\nDB_PASSWORD=<yours>\n"},
		{"/root/.npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"},
		// From the images of a real cluster.
		{"/app/api.json", `{"description": "Open https://username:password@endpoint/ in a browser."}` + "\n"},
		{"/app/libs/jose/jwt.py", "    >>> token = 'eyJ{hbGciOiJ:12}.eyJ{hIjoiYiJ9:12}.{jiMyrsmD:24}'\n"},
	} {
		if got := in(t, c.p, c.text); len(got) != 0 {
			t.Errorf("%s %q: got %q", c.p, c.text, got)
		}
	}
}

func TestWanted(t *testing.T) {
	for p, want := range map[string]bool{
		"/app/.env": true, "/root/.npmrc": true, "/etc/ssh/ssh_host_rsa_key": true, "/srv/key.pem": true,
		"/etc/ssl/private/server.key": true, "/usr/local/lib/app/settings.json": true,
		"/usr/share/doc/x/key.pem": false, "/app/node_modules/a/key.pem": false,
		"/cache/Crypto/SelfTest/test_pss.py": false, "/app/libs/jose-3.5.0.dist-info/METADATA": false, "/app/tests/key.pem": false,
		"/app/.env.example": false, "/app/config.sample.yaml": false, "/app/README.md": false,
		"/etc/ssl/certs/ca.pem": false, "/etc/ssl/private/ssl-cert-snakeoil.key": false,
	} {
		if got := Wanted(p, 100, "text/plain"); got != want {
			t.Errorf("%s: got %v", p, got)
		}
	}
	if Wanted("/a", 3, "text/plain") || Wanted("/a", MaxFileSize+1, "text/plain") || Wanted("/a", 100, "application/x-executable") {
		t.Error("size and type are not checked")
	}
}
