package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kguardian-dev/kguardian/cataloger/internal/protocol"
)

func write(t *testing.T, root, p, text string) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755))
	must(t, os.WriteFile(filepath.Join(root, p), []byte(text), 0o644))
}

func TestSecretsOfTheImageAreFound(t *testing.T) {
	root := apkRoot(t, []apkPkg{{"busybox", "1", map[string]os.FileMode{"bin/busybox": 0o755}}})
	key := "-----BEGIN " + "PRIVATE KEY-----\n" + strings.Repeat("MIIabc12", 8) + "\n"
	write(t, root, "app/.env", "DB_PASSWORD=Hunter2Hunter2\n")
	write(t, root, "app/tls.key", key)
	write(t, root, "usr/share/doc/x/tls.key", key)
	must(t, os.Symlink("tls.key", filepath.Join(root, "app/link.key")))
	r := runDir(t, root, opts())
	want := &protocol.Secrets{Complete: true, Found: []protocol.Secret{
		{Path: "/app/.env", What: "password or token"}, {Path: "/app/tls.key", What: "private key"}}}
	if !reflect.DeepEqual(r.Secrets, want) {
		t.Errorf("got %+v", r.Secrets)
	}
	if b, _ := json.Marshal(r); strings.Contains(string(b), "Hunter2") || strings.Contains(string(b), "MIIabc12") {
		t.Error("a value is in the response")
	}
	// The package list is what it was.
	if r.Completeness != protocol.CompletenessFull || len(r.PartialReasons) != 0 {
		t.Errorf("completeness %s %v", r.Completeness, r.PartialReasons)
	}
}

func TestSecretsWrittenAtRuntimeAreNotTheImages(t *testing.T) {
	root := apkRoot(t, []apkPkg{{"busybox", "1", map[string]os.FileMode{"bin/busybox": 0o755}}})
	o := opts()
	o.ContainerStartNanos = time.Now().UnixNano()
	time.Sleep(20 * time.Millisecond)
	write(t, root, "app/.env", "DB_PASSWORD=Hunter2Hunter2\n")
	if r := runDir(t, root, o); r.Secrets == nil || len(r.Secrets.Found) != 0 || !r.Secrets.Complete {
		t.Errorf("got %+v", r.Secrets)
	}
}

func TestSecretsAreBoundedAndAnOSOnlyScanIsNotComplete(t *testing.T) {
	root := apkRoot(t, []apkPkg{{"busybox", "1", map[string]os.FileMode{"bin/busybox": 0o755}}})
	for i := range protocol.MaxSecrets + 7 {
		write(t, root, filepath.Join("app", strings.Repeat("a", i+1), ".env"), "DB_PASSWORD=Hunter2Hunter2\n")
	}
	o := opts()
	o.Profile = protocol.ProfileOSOnly
	r := runDir(t, root, o)
	if s := r.Secrets; s == nil || s.Complete || s.More != 7 || len(s.Found) != protocol.MaxSecrets {
		t.Errorf("got %+v", s)
	}
}

// The package list is worth more than the search: with no time left it is
// sent without one.
func TestSecretSearchStopsBeforeTheScanIsKilled(t *testing.T) {
	root := apkRoot(t, []apkPkg{{"busybox", "1", map[string]os.FileMode{"bin/busybox": 0o755}}})
	write(t, root, "app/.env", "DB_PASSWORD=Hunter2Hunter2\n")
	o := opts()
	o.Budgets.ScanTimeoutMS = 1
	r := runDir(t, root, o)
	if s := r.Secrets; r.Status != protocol.StatusOK || s == nil || s.Complete || len(s.Found) != 0 {
		t.Errorf("%s: got %+v", r.Status, s)
	}
}
