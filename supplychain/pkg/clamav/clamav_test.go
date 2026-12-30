package clamav

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// database writes one as ClamAV does: a header, then an archive.
func database(t *testing.T, path string, version, made int, zipped bool, files map[string]string) {
	t.Helper()
	var out bytes.Buffer
	h := fmt.Sprintf("ClamAV-VDB:13 Dec 2026 06-26 +0000:%d:1:90:md5:sig:builder:%d", version, made)
	out.WriteString(h + strings.Repeat(" ", headerSize-len(h)))
	var w io.Writer = &out
	var z *gzip.Writer
	if zipped {
		z = gzip.NewWriter(&out)
		w = z
	}
	a := tar.NewWriter(w)
	for name, body := range files {
		if err := a.WriteHeader(&tar.Header{Name: name, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = a.Write([]byte(body))
	}
	_ = a.Close()
	if z != nil {
		_ = z.Close()
	}
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func text(t *testing.T, s *Set) string {
	t.Helper()
	z, err := gzip.NewReader(bytes.NewReader(s.GZ))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOnlyWhatIsAboutLinux(t *testing.T) {
	dir := t.TempDir()
	if _, err := Build(dir); !errors.Is(err, ErrNone) {
		t.Fatalf("an empty directory: %v", err)
	}
	database(t, filepath.Join(dir, "main.cvd"), 63, 1_700_000_000, true, map[string]string{
		"COPYING":  "text",
		"main.hsb": "aa:10:Unix.Trojan.A-1:73\nbb:10:Win.Trojan.B-1:73\ncc:10:Py.Malware.C-1\nshort\n",
		"main.hdb": "dd:68:Eicar-Test-Signature\nee:9:Unix.Tool.Gone-1\n",
		"main.mdb": "10:ff:Unix.Trojan.Section-1\n",
		"main.ndb": "Unix.Worm.D-1:6:*:aabbccdd\nWin.D-1:1:*:aabbccdd\nUnix.Mac-1:9:*:aabbccdd\nPhp.E-1:7:*:aabbccdd\n",
	})
	if _, err := Build(dir); !errors.Is(err, ErrNone) {
		t.Fatalf("without daily: %v", err)
	}
	daily := map[string]string{
		"daily.ldb":  "Unix.Trojan.F-1;Engine:51-255,Target:6;0&1;aabbccdd;eeff0011\r\nUnix.Mac-2;Engine:51-255,Target:9;0;aabbccdd\nUnix.Bad-1;Engine:51-255,Target:0;0;aabbccdd\n",
		"daily.ign2": "Unix.Tool.Gone-1\nUnix.Bad-1:d41d8cd98f00b204e9800998ecf8427e\n",
		"daily.fp":   "99:100:Unix.Good\n",
	}
	database(t, filepath.Join(dir, "daily.cvd"), 1, 1_600_000_000, true, nil)
	// After an incremental update it is not compressed.
	database(t, filepath.Join(dir, "daily.cld"), 28210, 1_797_000_000, false, daily)
	s, err := Build(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"format":1,"version":"daily 28210, main 63","made":"2026-12-11T14:40:00Z"}
fp 99:100:Unix.Good
hsb aa:10:Unix.Trojan.A-1:73
hsb cc:10:Py.Malware.C-1
hsb dd:68:Eicar-Test-Signature
ldb Unix.Trojan.F-1;Engine:51-255,Target:6;0&1;aabbccdd;eeff0011
ndb Unix.Worm.D-1:6:*:aabbccdd
`
	if got := text(t, s); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if s.Version != "daily 28210, main 63" || s.Lines != 5 {
		t.Errorf("%q %d", s.Version, s.Lines)
	}
	again, err := Build(dir)
	if err != nil || !bytes.Equal(again.GZ, s.GZ) {
		t.Errorf("not the same bytes: %v", err)
	}
}

func TestABrokenDatabaseIsAnError(t *testing.T) {
	dir := t.TempDir()
	good := map[string]string{"x.hsb": "aa:10:Unix.A-1\n"}
	database(t, filepath.Join(dir, "main.cvd"), 1, 1, true, good)
	database(t, filepath.Join(dir, "daily.cvd"), 1, 1, true, good)
	p := filepath.Join(dir, "daily.cvd")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range []int{0, 100, headerSize + 20} {
		if err := os.WriteFile(p, b[:cut], 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := Build(dir); err == nil {
			t.Errorf("cut at %d: %+v", cut, s)
		}
	}
	database(t, p, 1, 1, true, map[string]string{"x.hsb": "aa:10:Win.A-1\n"})
	database(t, filepath.Join(dir, "main.cvd"), 1, 1, true, nil)
	if _, err := Build(dir); err == nil {
		t.Error("nothing for Linux is not a set")
	}
}

// KG_CLAMAV_DIR: the databases of a real ClamAV; KG_SET: where to write.
func TestRealDatabases(t *testing.T) {
	dir := os.Getenv("KG_CLAMAV_DIR")
	if dir == "" {
		t.Skip("KG_CLAMAV_DIR is not set")
	}
	s, err := Build(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s, %s: %d signatures, %d KiB", s.Version, s.Made, s.Lines, len(s.GZ)>>10)
	if out := os.Getenv("KG_SET"); out != "" {
		if err := os.WriteFile(out, []byte(text(t, s)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
