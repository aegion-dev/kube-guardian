package rootfs

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func walkRoot(t *testing.T, dir string, o Options, visit func(File) error) *Root {
	t.Helper()
	r, err := OpenPath(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err := r.Walk(visit); err != nil {
		t.Fatal(err)
	}
	return r
}

// A file that moves out of the way while its directory is read is found under
// its new name.
func TestWalkFindsAFileThatIsRenamedMeanwhile(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"b", "c", "d"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	r := walkRoot(t, dir, Options{}, func(f File) error {
		got = append(got, f.Path)
		if f.Path == "/b" {
			return os.Rename(filepath.Join(dir, "c"), filepath.Join(dir, "a"))
		}
		return nil
	})
	if !slices.Equal(got, []string{"/b", "/d", "/a"}) || r.Stats.Swapped.Load() != 0 {
		t.Errorf("got %v, swapped %d", got, r.Stats.Swapped.Load())
	}
}

// Another file takes the name of one that was seen already.
func TestWalkFindsAFileUnderANameItKnows(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []int64
	walkRoot(t, dir, Options{}, func(f File) error {
		got = append(got, int64(f.Path[1]))
		if f.Path == "/b" && len(got) == 2 {
			return os.Rename(filepath.Join(dir, "c"), filepath.Join(dir, "a"))
		}
		return nil
	})
	if !slices.Equal(got, []int64{'a', 'b', 'a'}) {
		t.Errorf("got %c", got)
	}
}

// One that keeps moving is said to be missing.
func TestWalkGivesUpOnAFileThatKeepsMoving(t *testing.T) {
	dir := t.TempDir()
	at := filepath.Join(dir, "m0")
	if err := os.WriteFile(at, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	n := 0
	r := walkRoot(t, dir, Options{}, func(f File) error {
		n++
		next := filepath.Join(dir, fmt.Sprintf("m%d", n))
		if err := os.Rename(at, next); err != nil {
			return err
		}
		at = next
		if _, err := f.Open(); err == nil {
			t.Error("opened a file that is gone")
		}
		return nil
	})
	if n != maxRounds || r.Stats.Swapped.Load() == 0 {
		t.Errorf("%d rounds, swapped %d", n, r.Stats.Swapped.Load())
	}
}

func TestWalkStaysInside(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a/b/c"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"a/x", "a/b/y", "a/b/c/z"} {
		if err := os.WriteFile(filepath.Join(dir, p), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc", filepath.Join(dir, "etc")); err != nil {
		t.Fatal(err)
	}
	var got []string
	see := func(f File) error { got = append(got, f.Path); return nil }
	r := walkRoot(t, dir, Options{Submounts: []string{"/a/b"}}, see)
	if !slices.Equal(got, []string{"/a/x"}) || r.Stats.MountSkipped.Load() != 1 {
		t.Errorf("submount: %v", got)
	}
	got = nil
	r = walkRoot(t, dir, Options{MaxDepth: 2}, see)
	if !slices.Equal(got, []string{"/a/x", "/a/b/y"}) || r.Stats.DepthLimited.Load() != 1 {
		t.Errorf("depth: %v", got)
	}
}
