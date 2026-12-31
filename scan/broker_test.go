package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestResolveBrokerToken(t *testing.T) {
	env := map[string]string{}
	getenv := func(k string) string { return env[k] }
	files := map[string]string{"/tok": "  file-token\n", "/empty": "\n"}
	readFile := func(p string) ([]byte, error) {
		if v, ok := files[p]; ok {
			return []byte(v), nil
		}
		return nil, errors.New("no such file")
	}

	if got, err := resolveBrokerToken("", getenv, readFile); err != nil || got != "" {
		t.Fatalf("no config: got %q, %v; want empty", got, err)
	}

	env["BROKER_AUTH_TOKEN"] = "legacy"
	if got, _ := resolveBrokerToken("", getenv, readFile); got != "legacy" {
		t.Errorf("BROKER_AUTH_TOKEN fallback: got %q", got)
	}

	env["KGUARDIAN_BROKER_TOKEN"] = " preferred "
	if got, _ := resolveBrokerToken("", getenv, readFile); got != "preferred" {
		t.Errorf("KGUARDIAN_BROKER_TOKEN must win over BROKER_AUTH_TOKEN: got %q", got)
	}

	if got, _ := resolveBrokerToken("/tok", getenv, readFile); got != "file-token" {
		t.Errorf("--broker-token-file must win over env: got %q", got)
	}

	if _, err := resolveBrokerToken("/empty", getenv, readFile); err == nil {
		t.Error("an empty token file must be an error, not a silent no-auth")
	}
	if _, err := resolveBrokerToken("/missing", getenv, readFile); err == nil {
		t.Error("a missing token file must be an error")
	}
}

func TestDirectBrokerURL(t *testing.T) {
	for in, want := range map[string]string{"": "", " http://127.0.0.1:56310/ ": "http://127.0.0.1:56310", "https://broker.example.com/kg": "https://broker.example.com/kg"} {
		if got, err := directBrokerURL(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"127.0.0.1:9090", "ftp://x", "http://", "http://u:p@host", "http://h/?a=1", "http://h/#x"} {
		if _, err := directBrokerURL(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestPlainHTTPTokenWarning(t *testing.T) {
	for _, c := range []struct {
		url, token string
		warn       bool
	}{
		{"http://127.0.0.1:9090", "t", false},
		{"http://localhost:9090", "t", false},
		{"http://[::1]:9090", "t", false},
		{"https://broker.example.com", "t", false},
		{"http://broker.example.com", "", false},
		{"http://broker.example.com", "t", true},
		{"http://10.0.0.5:9090", "t", true},
	} {
		if got := plainHTTPTokenWarning(c.url, c.token) != ""; got != c.warn {
			t.Errorf("%s token=%q: warn=%v, want %v", c.url, c.token, got, c.warn)
		}
	}
}

func TestCellBlanksControlAndFormatCharacters(t *testing.T) {
	if got := cell("a\tb\nc\x1b[31m\u202ed\u200be"); got != "a b c?[31m?d?e" {
		t.Errorf("cell = %q", got)
	}
	// Line and paragraph separators and NEL break table rows too.
	if got := cell("x\u2028y\u2029z\u0085w"); got != "x?y?z?w" {
		t.Errorf("cell = %q", got)
	}
}

func TestCommandLine(t *testing.T) {
	const report = "testdata/grype-python36.json"
	for _, c := range []struct {
		args string
		code int
		out  string
		err  string
	}{
		{"--help", 0, "Exit codes:", ""},
		{"--version", 0, "kguardian-scan development", ""},
		{"", 2, "", "give an image to scan"},
		{"a b", 2, "", "give one image"},
		{"a --no-such-flag", 2, "", "unknown flag"},
		{"a --grype /no/such/program", 2, "", "grype is needed"},
		// Flags count after the image too.
		{"a --input " + report, 2, "", "not both"},
		{"--input " + report, 0, "SEVERITY", ""},
		{"--input " + report + " --fail-on high", 1, "SEVERITY", "gate: "},
		{"--input " + report + " --fail-on kev", 3, "SEVERITY", "end of life"},
	} {
		var out, errw bytes.Buffer
		code := command(context.Background(), strings.Fields(c.args), nil, &out, &errw)
		if code != c.code || !strings.Contains(out.String(), c.out) || !strings.Contains(errw.String(), c.err) {
			t.Errorf("%q: %d\n%s\n%s", c.args, code, out.String(), errw.String())
		}
	}
}
