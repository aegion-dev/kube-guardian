package rootfs

import (
	"errors"
	"os"
	"path"
	"slices"
	"sort"

	"golang.org/x/sys/unix"
)

// ErrMoved means a file is no longer the one that was seen in its directory.
var ErrMoved = errors.New("the file was replaced")

// File is a regular file that Walk came by.
type File struct {
	Path string
	Size int64
	// The permission bits.
	Mode uint32
	// Changed after Options.CtimeCutoffNanos.
	Late bool
	// Open opens it, while Walk waits.
	Open func() (*os.File, error)
}

// Walk calls visit for each regular file of the root, those that changed since
// the container started included, and stops when visit fails. It follows no
// link and stays on the root's mount. Stats counts what it left out.
func (r *Root) Walk(visit func(File) error) error {
	fd, err := openat2(r.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY, resolveFlags)
	if err != nil {
		if isAccessErr(err) {
			return ErrLSMDenied
		}
		return err
	}
	w := walker{r: r, visit: visit}
	err = w.dir(fd, "/", 0)
	if errors.Is(err, errStop) {
		return nil
	}
	return err
}

// maxRounds is how often a directory is read when files in it disappear.
const maxRounds = 4

type walker struct {
	r     *Root
	visit func(File) error
	count int
}

// dir walks the directory open at fd, and closes it.
func (w *walker) dir(fd int, at string, depth int) error {
	defer func() { _ = unix.Close(fd) }()
	r := w.r
	r.Stats.Dirs.Add(1)
	names, err := w.names(fd)
	if err != nil {
		if isAccessErr(err) && depth == 0 {
			return ErrLSMDenied
		}
		r.Stats.EACCES.Add(1)
		return nil
	}
	var subs []string
	var seen map[string]bool
	gone, rounds := false, 1
	for i := 0; ; i++ {
		if i == len(names) {
			if !gone {
				break
			}
			// A file that is gone may only have another name now. One that is
			// moved to another directory meanwhile can be missed.
			if rounds++; rounds > maxRounds {
				r.Stats.Swapped.Add(1)
				break
			}
			if seen == nil {
				seen = map[string]bool{}
			}
			for _, n := range names {
				seen[n] = true
			}
			now, err := w.names(fd)
			if err != nil {
				r.Stats.EACCES.Add(1)
				break
			}
			names = slices.DeleteFunc(now, func(n string) bool { return seen[n] })
			gone, i = false, -1
			continue
		}
		name := names[i]
		if w.count++; r.opts.MaxFiles > 0 && w.count > r.opts.MaxFiles {
			r.Stats.FileBudget.Store(true)
			return errStop
		}
		p := path.Join(at, name)
		if r.excluded(p) {
			r.Stats.MountSkipped.Add(1)
			continue
		}
		st, err := statx(fd, name)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				gone = true
			} else {
				r.Stats.EACCES.Add(1)
			}
			continue
		}
		if st.Mnt_id != r.mntID {
			r.Stats.MountSkipped.Add(1)
			continue
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if r.opts.MaxDepth > 0 && depth+1 > r.opts.MaxDepth {
				r.Stats.DepthLimited.Add(1)
				continue
			}
			subs = append(subs, name)
		case unix.S_IFREG:
			r.Stats.Files.Add(1)
			err := w.visit(File{
				Path: p, Size: int64(st.Size), Mode: uint32(st.Mode) & 0o7777, Late: r.late(&st),
				Open: func() (*os.File, error) {
					f, err := openSame(fd, name, p, &st)
					gone = gone || errors.Is(err, unix.ENOENT)
					return f, err
				},
			})
			if err != nil {
				return err
			}
		default:
			r.Stats.Special.Add(1)
		}
	}
	for _, name := range subs {
		sub, err := openat2(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, resolveFlags)
		if err != nil {
			switch {
			case errors.Is(err, unix.EXDEV):
				r.Stats.MountSkipped.Add(1)
			case errors.Is(err, unix.EMFILE), errors.Is(err, unix.ENFILE):
				r.Stats.DepthLimited.Add(1)
			case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
				r.Stats.Swapped.Add(1)
			default:
				r.Stats.EACCES.Add(1)
			}
			continue
		}
		if err := w.dir(sub, path.Join(at, name), depth+1); err != nil {
			return err
		}
	}
	return nil
}

// names reads the directory open at fd from its start.
func (w *walker) names(fd int) ([]string, error) {
	if _, err := unix.Seek(fd, 0, unix.SEEK_SET); err != nil {
		return nil, err
	}
	names, truncated, err := readDirNames(fd, maxNamesPerDir)
	if truncated {
		w.r.Stats.FileBudget.Store(true)
	}
	sort.Strings(names)
	return names, err
}

// openSame opens the file that was stat'ed as st, or fails.
func openSame(dirfd int, name, p string, st *unix.Statx_t) (*os.File, error) {
	fd, err := openat2(dirfd, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_NOCTTY, resolveFlags)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	now, err := statx(fd, "")
	if err == nil && (now.Mode&unix.S_IFMT != unix.S_IFREG || now.Ino != st.Ino || now.Mnt_id != st.Mnt_id) {
		err = ErrMoved
	}
	if err == nil {
		err = unix.SetNonblock(fd, false)
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return os.NewFile(uintptr(fd), p), nil
}
