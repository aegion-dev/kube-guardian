// Package clamav makes the set of malware signatures the node catalogers use
// from the databases that freshclam, ClamAV's own updater, keeps in a
// directory.
//
// ClamAV knows millions of signatures, almost all for Windows. What is about
// Linux is about one in a hundred, which every node can hold. The lines stay
// as ClamAV wrote them; cataloger/internal/malware reads them.
package clamav

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	headerSize = 512
	// The databases are signed, and freshclam checks that. These bound what a
	// broken one can cost.
	maxDatabase = 2 << 30
	maxLine     = 4 << 20
	maxSetLines = 500_000
)

// ErrNone is returned while there are no databases yet.
var ErrNone = errors.New("no ClamAV database yet")

// databases that hold signatures of malware. The third, bytecode, is programs
// for ClamAV's own engine.
var databases = []string{"main", "daily"}

// Set is a gzip-compressed set of signatures.
type Set struct {
	// Version names the databases it is from: "daily 28210, main 63".
	Version string
	// Made is when ClamAV made the newest of them.
	Made  time.Time
	Lines int
	GZ    []byte
}

type header struct {
	version int
	made    time.Time
}

// File is the database's file, as freshclam has it: .cvd as downloaded, .cld
// after an incremental update. The one with the higher version counts.
func find(dir, name string) (path string, h header, err error) {
	for _, ext := range []string{".cld", ".cvd"} {
		p := filepath.Join(dir, name+ext)
		f, e := os.Open(p)
		if e != nil {
			if !errors.Is(e, os.ErrNotExist) {
				err = e
			}
			continue
		}
		got, e := readHeader(f)
		_ = f.Close()
		if e != nil {
			err = fmt.Errorf("%s: %w", p, e)
			continue
		}
		if path == "" || got.version > h.version {
			path, h = p, got
		}
	}
	if path == "" && err == nil {
		err = ErrNone
	}
	if path != "" {
		err = nil
	}
	return path, h, err
}

// readHeader reads "ClamAV-VDB:time:version:signatures:level:md5:sig:builder:unix time".
func readHeader(r io.Reader) (header, error) {
	buf := make([]byte, headerSize)
	if _, err := io.ReadFull(r, buf); err != nil {
		return header{}, err
	}
	f := strings.Split(strings.TrimRight(string(buf), " \x00\n"), ":")
	if len(f) < 9 || f[0] != "ClamAV-VDB" {
		return header{}, errors.New("not a ClamAV database")
	}
	v, err := strconv.Atoi(f[2])
	if err != nil {
		return header{}, fmt.Errorf("version: %w", err)
	}
	at, err := strconv.ParseInt(f[len(f)-1], 10, 64)
	if err != nil {
		return header{}, fmt.Errorf("time: %w", err)
	}
	return header{v, time.Unix(at, 0).UTC()}, nil
}

// Version names the databases in dir without reading them.
func Version(dir string) (string, time.Time, error) {
	var names []string
	var made time.Time
	for _, name := range databases {
		_, h, err := find(dir, name)
		if err != nil {
			return "", made, err
		}
		names = append(names, fmt.Sprintf("%s %d", name, h.version))
		if h.made.After(made) {
			made = h.made
		}
	}
	slices.Sort(names)
	return strings.Join(names, ", "), made, nil
}

// Build reads the databases in dir. The same databases give the same bytes.
func Build(dir string) (*Set, error) {
	version, made, err := Version(dir)
	if err != nil {
		return nil, err
	}
	b := builder{ignored: map[string]bool{}}
	for _, name := range databases {
		path, _, err := find(dir, name)
		if err != nil {
			return nil, err
		}
		if err := b.read(path); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	// freshclam put a new one in place meanwhile: the next round has it.
	if now, _, err := Version(dir); err != nil || now != version {
		return nil, fmt.Errorf("the databases changed while they were read (%w)", errors.Join(err, ErrNone))
	}
	return b.set(version, made)
}

type builder struct {
	lines []string
	// Names ClamAV took back.
	ignored map[string]bool
}

func (b *builder) read(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(headerSize, io.SeekStart); err != nil {
		return err
	}
	br := bufio.NewReaderSize(f, 1<<16)
	var r io.Reader = br
	if magic, _ := br.Peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		if r, err = gzip.NewReader(br); err != nil {
			return err
		}
	}
	limited := &io.LimitedReader{R: r, N: maxDatabase}
	t := tar.NewReader(limited)
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if err := b.file(filepath.Ext(h.Name), t); err != nil {
			return fmt.Errorf("%s: %w", h.Name, err)
		}
	}
}

func (b *builder) file(ext string, r io.Reader) error {
	pick := map[string]func(string){
		".hdb": b.hash, ".hsb": b.hash, ".ldb": b.logical, ".ndb": b.pattern,
		".fp": b.good, ".sfp": b.good, ".ign": b.ignore, ".ign2": b.ignore,
	}[ext]
	if pick == nil {
		return nil
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	for sc.Scan() {
		if l := strings.TrimRight(sc.Text(), "\r"); l != "" && l[0] != '#' {
			pick(l)
		}
		if len(b.lines) > maxSetLines {
			return fmt.Errorf("more than %d signatures for Linux", maxSetLines)
		}
	}
	return sc.Err()
}

// Kinds of malware that a Linux container can run. Multios is for more than one
// system. Eicar is the file every scanner finds, to try it out with.
var linux = []string{"Unix.", "Linux.", "Multios.", "Eicar-Test-Signature"}

// The hash of a script says it exactly. A pattern for one is written for text
// as ClamAV rewrites it, which the cataloger does not do.
var scripts = []string{"Php.", "Py.", "Perl."}

func startsWith(s string, with []string) bool {
	return slices.ContainsFunc(with, func(w string) bool { return strings.HasPrefix(s, w) })
}

// hash:size:name[:level]
func (b *builder) hash(l string) {
	f := strings.SplitN(l, ":", 4)
	if len(f) >= 3 && (startsWith(f[2], linux) || startsWith(f[2], scripts)) {
		b.lines = append(b.lines, "hsb "+l)
	}
}

// Files that are known to be good, whatever is found in them.
func (b *builder) good(l string) {
	if f := strings.SplitN(l, ":", 4); len(f) >= 3 {
		b.lines = append(b.lines, "fp "+l)
	}
}

// name;conditions;expression;parts
func (b *builder) logical(l string) {
	f := strings.SplitN(l, ";", 3)
	if len(f) < 3 || !startsWith(f[0], linux) {
		return
	}
	for c := range strings.SplitSeq(f[1], ",") {
		if t, ok := strings.CutPrefix(c, "Target:"); ok && forLinux(t) {
			b.lines = append(b.lines, "ldb "+l)
		}
	}
}

// name:target:offset:pattern[:level]
func (b *builder) pattern(l string) {
	if f := strings.SplitN(l, ":", 4); len(f) == 4 && startsWith(f[0], linux) && forLinux(f[1]) {
		b.lines = append(b.lines, "ndb "+l)
	}
}

// Any file, or ELF.
func forLinux(target string) bool { return target == "0" || target == "6" }

// name[:md5], or database:line:name
func (b *builder) ignore(l string) {
	f := strings.Split(l, ":")
	name := f[0]
	if len(f) == 3 {
		name = f[2]
	}
	b.ignored[name] = true
}

func nameOf(line string) string {
	kind, l, _ := strings.Cut(line, " ")
	switch kind {
	case "ldb":
		l, _, _ = strings.Cut(l, ";")
	case "ndb":
		l, _, _ = strings.Cut(l, ":")
	default:
		l = strings.Split(l, ":")[2]
	}
	return l
}

func (b *builder) set(version string, made time.Time) (*Set, error) {
	lines := slices.DeleteFunc(b.lines, func(l string) bool {
		return !strings.HasPrefix(l, "fp ") && b.ignored[nameOf(l)]
	})
	slices.Sort(lines)
	lines = slices.Compact(lines)
	n := 0
	for _, l := range lines {
		if !strings.HasPrefix(l, "fp ") {
			n++
		}
	}
	if n == 0 {
		return nil, errors.New("no signature for Linux in the databases")
	}
	head, err := json.Marshal(struct {
		Format  int    `json:"format"`
		Version string `json:"version"`
		Made    string `json:"made"`
	}{1, version, made.Format(time.RFC3339)})
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	z, err := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	w := bufio.NewWriter(z)
	_, _ = w.Write(append(head, '\n'))
	for _, l := range lines {
		_, _ = w.WriteString(l + "\n")
	}
	if err := errors.Join(w.Flush(), z.Close()); err != nil {
		return nil, err
	}
	return &Set{Version: version, Made: made, Lines: n, GZ: out.Bytes()}, nil
}
