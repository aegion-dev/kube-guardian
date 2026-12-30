package configsecrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// maxBody bounds one post, under the broker's 2 MiB request limit.
	maxBody = 1 << 20
	// maxFound is how many entries a group of pods has, over all its
	// ConfigMaps. The broker keeps no more.
	maxFound = 20
	// MaxInterval keeps rows well inside the hour after which the broker
	// stops trusting them.
	MaxInterval = 15 * time.Minute
	retryMin    = 15 * time.Second
)

// Every namespace has these, and they hold nothing but certificates.
var ignored = []string{"kube-root-ca.crt", "openshift-service-ca.crt"}

// Group is the pods of a namespace for which the same was found.
type Group struct {
	Pods []string `json:"pods"`
	// Found is empty when their ConfigMaps hold no secret.
	Found []string `json:"found"`
}

// Post is the body of POST /config/secrets.
type Post struct {
	Namespace string  `json:"namespace"`
	Groups    []Group `json:"groups"`
}

type cached struct {
	version string
	found   []string
}

// Runner reads the ConfigMaps running pods use, one by one and by name, and
// posts what was found once per Interval. It needs no permission to list them.
type Runner struct {
	Client    kubernetes.Interface
	Pods      func() []*corev1.Pod
	BrokerURL string
	// Token is the broker's rbac-scope token.
	Token    string
	Interval time.Duration
	Log      *logrus.Logger
	HTTP     *http.Client

	// By namespace/name: an unchanged ConfigMap is not searched again.
	cache map[string]cached
}

// Run makes a pass at once and then every Interval until ctx is done. A failed
// pass is retried sooner.
func (r *Runner) Run(ctx context.Context) {
	backoff := retryMin
	for {
		wait := r.Interval
		if sent, err := r.Pass(ctx); err != nil {
			wait = min(backoff, r.Interval)
			backoff = min(backoff*2, r.Interval)
			if ctx.Err() == nil {
				r.Log.WithError(err).WithFields(logrus.Fields{"sent": sent, "retry_in": wait.String()}).Warn("ConfigMap check failed; retrying")
			}
		} else {
			backoff = retryMin
			r.Log.WithField("namespaces", sent).Debug("ConfigMap check done")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// used returns the names of the ConfigMaps a pod's spec refers to.
func used(pod *corev1.Pod) []string {
	var out []string
	add := func(name string) {
		if name != "" && !slices.Contains(ignored, name) {
			out = append(out, name)
		}
	}
	for _, v := range pod.Spec.Volumes {
		if v.ConfigMap != nil {
			add(v.ConfigMap.Name)
		}
		if v.Projected != nil {
			for _, s := range v.Projected.Sources {
				if s.ConfigMap != nil {
					add(s.ConfigMap.Name)
				}
			}
		}
	}
	env := func(from []corev1.EnvFromSource, vars []corev1.EnvVar) {
		for _, f := range from {
			if f.ConfigMapRef != nil {
				add(f.ConfigMapRef.Name)
			}
		}
		for _, e := range vars {
			if e.ValueFrom != nil && e.ValueFrom.ConfigMapKeyRef != nil {
				add(e.ValueFrom.ConfigMapKeyRef.Name)
			}
		}
	}
	for _, c := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
		env(c.EnvFrom, c.Env)
	}
	for _, c := range pod.Spec.EphemeralContainers {
		env(c.EnvFrom, c.Env)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Pass searches the ConfigMaps and posts every namespace. It returns how many
// namespaces were accepted. A pod with a ConfigMap that could not be read is
// left out, which the broker reports as unknown.
func (r *Runner) Pass(ctx context.Context) (int, error) {
	pods := r.Pods()
	sort.Slice(pods, func(i, j int) bool {
		if pods[i].Namespace != pods[j].Namespace {
			return pods[i].Namespace < pods[j].Namespace
		}
		return pods[i].Name < pods[j].Name
	})
	next := map[string]cached{}
	unread := map[string]bool{}
	var failed error
	read := func(ns, name string) (cached, bool) {
		id := ns + "/" + name
		if c, ok := next[id]; ok {
			return c, true
		}
		if unread[id] {
			return cached{}, false
		}
		c, err := r.search(ctx, ns, name)
		if err != nil {
			unread[id] = true
			if failed == nil {
				failed = fmt.Errorf("reading ConfigMap %s: %w", id, err)
			}
			return c, false
		}
		next[id] = c
		return c, true
	}

	var posts []Post
	var index map[string]int
	for _, pod := range pods {
		if len(posts) == 0 || posts[len(posts)-1].Namespace != pod.Namespace {
			posts = append(posts, Post{Namespace: pod.Namespace, Groups: []Group{}})
			index = map[string]int{}
		}
		p := &posts[len(posts)-1]
		found := []string{}
		complete := true
		for _, name := range used(pod) {
			c, ok := read(pod.Namespace, name)
			complete = complete && ok
			for _, f := range c.found {
				found = append(found, fmt.Sprintf("ConfigMap %s: %s", name, f))
			}
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if !complete {
			continue
		}
		if n := len(found); n > maxFound {
			found = append(found[:maxFound-1:maxFound-1], fmt.Sprintf("%d more", n-maxFound+1))
		}
		key := strings.Join(found, "\n")
		i, ok := index[key]
		if !ok {
			i = len(p.Groups)
			index[key] = i
			p.Groups = append(p.Groups, Group{Found: found})
		}
		p.Groups[i].Pods = append(p.Groups[i].Pods, pod.Name)
	}
	r.cache = next

	sent := 0
	for _, p := range posts {
		body, err := encode(p, maxBody)
		if err != nil {
			return sent, err
		}
		err = r.post(ctx, body)
		if errors.Is(err, errRefused) {
			// One namespace's trouble does not hold up the rest.
			failed = fmt.Errorf("namespace %s: %w", p.Namespace, err)
			continue
		}
		if err != nil {
			return sent, err
		}
		sent++
	}
	return sent, failed
}

// search reads one ConfigMap. One that does not exist holds nothing.
func (r *Runner) search(ctx context.Context, ns, name string) (cached, error) {
	cm, err := r.Client.CoreV1().ConfigMaps(ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return cached{}, nil
	}
	if err != nil {
		return cached{}, err
	}
	version := string(cm.UID) + "/" + cm.ResourceVersion
	if c, ok := r.cache[ns+"/"+name]; ok && c.version == version && cm.ResourceVersion != "" {
		return c, nil
	}
	return cached{version: version, found: Find(cm.Data)}, nil
}

// encode marshals p. Groups that do not fit are left out: the broker reports a
// pod it was told nothing about as unknown.
func encode(p Post, limit int) ([]byte, error) {
	for {
		body, err := json.Marshal(p)
		if err != nil || len(body) <= limit || len(p.Groups) == 0 {
			return body, err
		}
		last := &p.Groups[len(p.Groups)-1]
		if n := len(last.Pods); n > 1 {
			kept := *last
			kept.Pods = last.Pods[:n/2]
			p.Groups = append(append([]Group{}, p.Groups[:len(p.Groups)-1]...), kept)
			continue
		}
		p.Groups = p.Groups[:len(p.Groups)-1]
	}
}

func (r *Runner) post(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(r.BrokerURL, "/")+"/config/secrets", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if r.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.Token)
	}
	c := r.HTTP
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("broker returned %d for /config/secrets: check the rbac key of the broker auth Secret", resp.StatusCode)
	}
	return fmt.Errorf("%w with %d: %s", errRefused, resp.StatusCode, answer)
}

// errRefused is an answer about one post, not about the broker as a whole.
var errRefused = errors.New("broker refused the post")
