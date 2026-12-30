// Package admissionimages keeps the ConfigMap in which the API server looks up
// images for the chart's image admission policies.
//
// The API server judges a workload by itself, with what this ConfigMap says at
// that moment. When the evaluator or the broker is down the last list stays, so
// nothing here can hold up a deployment.
//
// The keys are images and the values what is wrong with them, a check per line:
//
//	sha256.<hex>                       exploitedVulnerabilities: 2, such as CVE-1, CVE-2
//	docker.io..library..nginx_.1.27    imageSecrets: private key
//
// An image nothing was found in has "ok", and one that was not scanned
// "unscanned". Anyone who can read the ConfigMap learns which images are
// vulnerable, but not where in an image a secret is.
package admissionimages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// maxData bounds keys and values together, under the 1 MiB of a ConfigMap.
	maxData = 900 << 10
	maxBody = 16 << 20
	// maxValue bounds what is said about one image: it ends up in a warning.
	maxValue = 1 << 10
	retryMin = 15 * time.Second

	// CompleteKey is set when every image kguardian knows is in the list. Only
	// then does an image's absence mean something.
	CompleteKey = "complete"
	clean       = "ok"
	unscanned   = "unscanned"
)

type vulnerabilities struct {
	Count int64    `json:"count"`
	IDs   []string `json:"ids"`
}

type image struct {
	Digest    string          `json:"digest"`
	Refs      []string        `json:"refs"`
	Scanned   bool            `json:"scanned"`
	Exploited vulnerabilities `json:"exploited"`
	Urgent    vulnerabilities `json:"urgent"`
	Secrets   []string        `json:"secrets"`
}

type answer struct {
	Items     []image `json:"items"`
	Truncated bool    `json:"truncated"`
	// CI is what CI scans said. Whoever holds the CI token can post any result
	// for any digest, so it only adds to Items and gets only the room they leave.
	CI []image `json:"ci"`
}

// Runner copies the broker's answer into the ConfigMap once per Interval. The
// chart creates the ConfigMap, so the evaluator needs no permission to create
// one, only to change this one.
type Runner struct {
	Client    kubernetes.Interface
	Namespace string
	Name      string
	BrokerURL string
	// Token is the broker's read token.
	Token string
	// CIScans also uses what CI pipelines reported.
	CIScans  bool
	Interval time.Duration
	Log      *logrus.Logger
	HTTP     *http.Client
}

// Run makes a pass at once and then every Interval until ctx is done. A failed
// pass is retried sooner.
func (r *Runner) Run(ctx context.Context) {
	backoff := retryMin
	for {
		wait := r.Interval
		if n, err := r.Pass(ctx); err != nil {
			wait = min(backoff, r.Interval)
			backoff = min(backoff*2, r.Interval)
			if ctx.Err() == nil {
				r.Log.WithError(err).WithField("retry_in", wait.String()).Warn("admission image list not updated; the last one stays in use")
			}
		} else {
			backoff = retryMin
			r.Log.WithField("images", n).Debug("admission image list up to date")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Pass brings the ConfigMap up to date and returns how many images it covers.
func (r *Runner) Pass(ctx context.Context) (int, error) {
	a, err := r.fetch(ctx)
	if err != nil {
		return 0, err
	}
	data, n, skipped := build(a, maxData)
	if skipped > 0 {
		r.Log.WithField("skipped", skipped).Warn("not every CI scan fits the admission image list")
	}
	if n < len(a.Items) || a.Truncated {
		r.Log.WithFields(logrus.Fields{"listed": n, "known": len(a.Items), "more": a.Truncated}).
			Warn("not every image fits the admission image list; the ones not seen for longest are left out")
	}
	client := r.Client.CoreV1().ConfigMaps(r.Namespace)
	cm, err := client.Get(ctx, r.Name, metav1.GetOptions{})
	if err != nil {
		return n, fmt.Errorf("reading ConfigMap %s/%s: %w", r.Namespace, r.Name, err)
	}
	if same(cm.Data, data) {
		return n, nil
	}
	cm.Data = data
	if _, err := client.Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
		return n, fmt.Errorf("writing ConfigMap %s/%s: %w", r.Namespace, r.Name, err)
	}
	return n, nil
}

func same(a, b map[string]string) bool { return maps.Equal(a, b) }

func (r *Runner) fetch(ctx context.Context) (*answer, error) {
	u := strings.TrimRight(r.BrokerURL, "/") + "/admission/images"
	if r.CIScans {
		u += "?ci_scans=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Kguardian-Component", "evaluator")
	if r.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.Token)
	}
	c := r.HTTP
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("broker returned %d for /admission/images: check the read key of the broker auth Secret", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("broker returned %d for /admission/images", resp.StatusCode)
	case len(body) > maxBody:
		return nil, errors.New("the broker's image list is too large")
	}
	var a answer
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, fmt.Errorf("the broker's image list: %w", err)
	}
	if a.Items == nil {
		// Not an answer to this question: it would empty the list.
		return nil, errors.New("the broker's answer has no image list")
	}
	return &a, nil
}

// Key is the ConfigMap key of a digest or of an image name spelled in full,
// which must match what templates/admission-images.yaml computes. A key may
// hold only letters, digits, '-', '_' and '.', and no image name has ".." or
// "_." in it. A host is the same in upper case and with the default port.
func Key(ref string) string {
	if strings.HasPrefix(ref, "sha256:") || strings.HasPrefix(ref, "sha512:") {
		return strings.Replace(ref, ":", ".", 1)
	}
	if host, rest, ok := strings.Cut(ref, "/"); ok {
		host = strings.TrimSuffix(strings.ToLower(host), ":443")
		if host == "index.docker.io" || host == "registry-1.docker.io" {
			host = "docker.io"
		}
		ref = host + "/" + rest
	}
	return strings.ReplaceAll(strings.ReplaceAll(ref, "/", ".."), ":", "_.")
}

var validKey = regexp.MustCompile(`^[A-Za-z0-9][-._A-Za-z0-9]{0,252}$`)

// plain removes what could break a line of the list or a terminal.
func plain(s string) string {
	return strings.Map(func(c rune) rune {
		if c < ' ' || c > '~' {
			return -1
		}
		return c
	}, s)
}

func such(v vulnerabilities) string {
	s := fmt.Sprint(v.Count)
	if len(v.IDs) > 0 {
		ids := make([]string, len(v.IDs))
		for i, id := range v.IDs {
			ids[i] = plain(id)
		}
		if int64(len(ids)) < v.Count {
			s += ", such as " + strings.Join(ids, ", ")
		} else {
			s = strings.Join(ids, ", ")
		}
	}
	return s
}

func describe(i image) string {
	var lines []string
	if i.Exploited.Count > 0 {
		lines = append(lines, "exploitedVulnerabilities: "+such(i.Exploited))
	}
	if i.Urgent.Count > 0 {
		lines = append(lines, "urgentVulnerabilities: "+such(i.Urgent))
	}
	if len(i.Secrets) > 0 {
		lines = append(lines, "imageSecrets: "+plain(strings.Join(i.Secrets, ", ")))
	}
	if !i.Scanned {
		lines = append(lines, unscanned)
	}
	if len(lines) == 0 {
		return clean
	}
	s := strings.Join(lines, "\n")
	return s[:min(len(s), maxValue)]
}

// add takes over what is worse in a CI scan of the same image.
func (i image) add(ci image) image {
	if ci.Exploited.Count > i.Exploited.Count {
		i.Exploited = ci.Exploited
	}
	if ci.Urgent.Count > i.Urgent.Count {
		i.Urgent = ci.Urgent
	}
	return i
}

// build returns the ConfigMap's data, how many of a.Items are in it, and how
// many CI scans found no room. Images that do not fit are left out from the
// end, where the ones not seen for longest are.
func build(a *answer, limit int) (data map[string]string, n, skipped int) {
	data = map[string]string{}
	type entry struct {
		image
		keys []string
	}
	known := map[string]entry{}
	size := len(CompleteKey) + 4
	// put lists an image, under the keys it has when it is listed already.
	put := func(i image) bool {
		v, more, keys := describe(i), 0, known[i.Digest].keys
		if keys != nil {
			more = len(keys) * (len(v) - len(data[keys[0]]))
		} else {
			keys = []string{}
			for _, ref := range append([]string{i.Digest}, i.Refs...) {
				k := Key(ref)
				if _, taken := data[k]; taken || k == CompleteKey || !validKey.MatchString(k) {
					continue
				}
				keys = append(keys, k)
				more += len(k) + len(v)
			}
		}
		if size+more > limit {
			return false
		}
		for _, k := range keys {
			data[k] = v
		}
		if len(keys) > 0 {
			known[i.Digest] = entry{i, keys}
		}
		size += more
		return true
	}
	for _, i := range a.Items {
		if !put(i) {
			break
		}
		n++
	}
	if n == len(a.Items) && !a.Truncated {
		data[CompleteKey] = "true"
	}
	for _, ci := range a.CI {
		i := image{Digest: ci.Digest}
		if e, ok := known[ci.Digest]; ok {
			i = e.image
		}
		if !put(i.add(ci)) {
			skipped++
		}
	}
	return data, n, skipped
}
