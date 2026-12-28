package scan

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"slices"
	"time"

	"github.com/anchore/syft/syft/file"

	"github.com/kguardian-dev/kguardian/cataloger/internal/protocol"
	"github.com/kguardian-dev/kguardian/cataloger/internal/rootfs"
	"github.com/kguardian-dev/kguardian/cataloger/internal/secrets"
)

// The search is an addition to the package list and must not cost it: it stops
// here and says that it did.
const (
	maxSecretBytes = 256 << 20
	maxSecretTime  = 60 * time.Second
)

// findSecrets searches the image's own files. It runs after the drift of the
// package list was judged, and only on a scan that succeeded. At killed the
// parent ends the process, so half of what is left stays for the answer.
func findSecrets(ctx context.Context, res *rootfs.Resolver, resp *protocol.Response, killed time.Time) *protocol.Secrets {
	if res == nil {
		return nil
	}
	st := &resp.Stats
	out := &protocol.Secrets{
		Found: []protocol.Secret{},
		// Files the index does not have were not searched.
		Complete: resp.Completeness != protocol.CompletenessOSOnly && st.EACCES == 0 && st.DepthLimited == 0 &&
			!slices.Contains(resp.PartialReasons, protocol.PartialFileBudget),
	}
	deadline := time.Now().Add(min(maxSecretTime, time.Until(killed)/2))
	left := int64(maxSecretBytes)
	res.EachFile(func(p string, md file.Metadata) bool {
		if md.FileInfo == nil || !secrets.Wanted(p, md.Size(), md.MIMEType) {
			return true
		}
		left -= md.Size()
		if left < 0 || ctx.Err() != nil || time.Now().After(deadline) {
			out.Complete = false
			return false
		}
		f, err := res.Open(p)
		if err != nil {
			// Gone or rewritten since the index: no longer the image's.
			if errors.Is(err, fs.ErrPermission) {
				out.Complete = false
			}
			return true
		}
		found, err := secrets.In(p, f)
		_ = f.Close()
		if err != nil {
			out.Complete = false
			return true
		}
		if len(found) == 0 {
			return true
		}
		shown, ok := SamplePath(p)
		if !ok {
			shown = "/?"
		}
		for _, w := range found {
			out.Found = append(out.Found, protocol.Secret{Path: shown, What: w})
		}
		return true
	})
	slices.SortFunc(out.Found, func(a, b protocol.Secret) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.What, b.What))
	})
	if n := len(out.Found); n > protocol.MaxSecrets {
		out.More = n - protocol.MaxSecrets
		out.Found = out.Found[:protocol.MaxSecrets]
	}
	return out
}
