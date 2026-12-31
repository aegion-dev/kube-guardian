// Package store provides an in-memory cache of pods, namespaces, and
// AuditNetworkPolicies, backed by client-go informers. It implements
// matcher.Lookup so the matcher can be unit-tested with a fake store.
//
// AuditNetworkPolicies are watched via the dynamic client to avoid
// generating typed client code for our CRD — Unstructured -> typed
// conversion happens lazily on read.
package store

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	v1alpha1 "github.com/kguardian-dev/kguardian/evaluator/pkg/v1alpha1"
	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	networkinglisters "k8s.io/client-go/listers/networking/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

// Store is the running cache.
type Store struct {
	log *logrus.Logger

	podInformer  cache.SharedIndexInformer
	nsInformer   cache.SharedIndexInformer
	anpInformer  cache.SharedIndexInformer
	acnpInformer cache.SharedIndexInformer
	stopCh       chan struct{}

	// Real networking.k8s.io NetworkPolicies, used to answer whether a
	// policy could have caused a reported drop. A typed lister rather
	// than the hand-maintained map the AuditNetworkPolicy informers
	// need: those are dynamic/unstructured and must be converted on
	// insert, whereas this one gives namespace-scoped listing for free
	// and cannot drift from the informer's cache.
	netpolInformer cache.SharedIndexInformer
	netpolLister   networkinglisters.NetworkPolicyLister

	policyMu sync.RWMutex
	// policiesByNamespace caches the typed projection of the dynamic
	// AuditNetworkPolicy informer for fast namespace-scoped lookup.
	policiesByNamespace map[string][]*v1alpha1.AuditNetworkPolicy
	// clusterPolicies caches typed AuditClusterNetworkPolicy items —
	// always evaluated against every flow regardless of namespace.
	clusterPolicies []*v1alpha1.AuditClusterNetworkPolicy

	// onChange is called after pods, namespaces or audit policies changed.
	onChange func()
}

// OnChange has f called after every change of a pod or a namespace that can
// matter to a policy, and of every audit policy. f must not wait. Call before Start.
func (s *Store) OnChange(f func()) error {
	s.onChange = f
	handler := cache.ResourceEventHandlerFuncs{
		AddFunc: func(interface{}) { f() },
		UpdateFunc: func(before, after interface{}) {
			if !alike(before, after) {
				f()
			}
		},
		DeleteFunc: func(interface{}) { f() },
	}
	for _, i := range []cache.SharedIndexInformer{s.podInformer, s.nsInformer} {
		if _, err := i.AddEventHandler(handler); err != nil {
			return err
		}
	}
	return nil
}

// alike says that a policy means the same before and after a change. Most
// changes of a pod are about its conditions.
func alike(before, after interface{}) bool {
	if a, ok := before.(*corev1.Namespace); ok {
		b, ok := after.(*corev1.Namespace)
		return ok && maps.Equal(a.Labels, b.Labels)
	}
	a, ok := before.(*corev1.Pod)
	b, ok2 := after.(*corev1.Pod)
	return ok && ok2 && a.UID == b.UID && maps.Equal(a.Labels, b.Labels) && a.Spec.NodeName == b.Spec.NodeName &&
		a.Status.Phase == b.Status.Phase && a.Status.PodIP == b.Status.PodIP && a.Status.HostIP == b.Status.HostIP &&
		slices.Equal(a.Status.PodIPs, b.Status.PodIPs) && slices.Equal(a.Status.HostIPs, b.Status.HostIPs)
}

func (s *Store) changed() {
	if s.onChange != nil {
		s.onChange()
	}
}

// Policies returns every AuditNetworkPolicy.
func (s *Store) Policies() []*v1alpha1.AuditNetworkPolicy {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	var out []*v1alpha1.AuditNetworkPolicy
	for _, list := range s.policiesByNamespace {
		out = append(out, list...)
	}
	return out
}

// AuditNetworkPolicyGVR is the GroupVersionResource the dynamic informer
// watches.
var AuditNetworkPolicyGVR = schema.GroupVersionResource{
	Group:    v1alpha1.GroupName,
	Version:  v1alpha1.Version,
	Resource: "auditnetworkpolicies",
}

// AuditClusterNetworkPolicyGVR — cluster-scoped sibling.
var AuditClusterNetworkPolicyGVR = schema.GroupVersionResource{
	Group:    v1alpha1.GroupName,
	Version:  v1alpha1.Version,
	Resource: "auditclusternetworkpolicies",
}

// New constructs a Store ready to start.
func New(cfg *rest.Config, log *logrus.Logger) (*Store, error) {
	kc, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}

	factory := informers.NewSharedInformerFactory(kc, 30*time.Minute)
	dynFactory := dynamicinformer.NewDynamicSharedInformerFactory(dc, 30*time.Minute)

	netpols := factory.Networking().V1().NetworkPolicies()
	s := &Store{
		log:                 log,
		podInformer:         factory.Core().V1().Pods().Informer(),
		nsInformer:          factory.Core().V1().Namespaces().Informer(),
		netpolInformer:      netpols.Informer(),
		netpolLister:        netpols.Lister(),
		anpInformer:         dynFactory.ForResource(AuditNetworkPolicyGVR).Informer(),
		acnpInformer:        dynFactory.ForResource(AuditClusterNetworkPolicyGVR).Informer(),
		stopCh:              make(chan struct{}),
		policiesByNamespace: map[string][]*v1alpha1.AuditNetworkPolicy{},
	}

	// Wire AuditNetworkPolicy lifecycle handlers — convert Unstructured
	// to typed once on insert/update, store under the namespace key.
	_, _ = s.anpInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    s.onPolicyAddOrUpdate,
		UpdateFunc: func(_, obj interface{}) { s.onPolicyAddOrUpdate(obj) },
		DeleteFunc: s.onPolicyDelete,
	})
	// Cluster-scoped sibling — same lifecycle, different storage.
	_, _ = s.acnpInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    s.onClusterPolicyAddOrUpdate,
		UpdateFunc: func(_, obj interface{}) { s.onClusterPolicyAddOrUpdate(obj) },
		DeleteFunc: s.onClusterPolicyDelete,
	})

	return s, nil
}

// Start launches the informers and blocks on cache sync.
func (s *Store) Start(ctx context.Context) error {
	// Wire stopCh to ctx before starting informers so the goroutines
	// shut down even if WaitForCacheSync fails — otherwise a sync
	// failure leaves four informer goroutines running until process
	// exit.
	go func() {
		<-ctx.Done()
		close(s.stopCh)
	}()

	go s.podInformer.Run(s.stopCh)
	go s.nsInformer.Run(s.stopCh)
	go s.anpInformer.Run(s.stopCh)
	go s.acnpInformer.Run(s.stopCh)
	go s.netpolInformer.Run(s.stopCh)

	// The NetworkPolicy informer is started but deliberately EXCLUDED
	// from the blocking sync set. It only enriches the drop signal, and
	// the chart and image version independently, so an evaluator that
	// rolled out ahead of the ClusterRole rule granting
	// networkpolicies would never sync and would otherwise fail to
	// start — taking audit evaluation down with it for the sake of a
	// classification hint. Instead it never syncs, PolicyCoverageKnown
	// stays false, and coverage reports "unknown", which is the honest
	// answer.
	if !cache.WaitForCacheSync(ctx.Done(),
		s.podInformer.HasSynced,
		s.nsInformer.HasSynced,
		s.anpInformer.HasSynced,
		s.acnpInformer.HasSynced,
	) {
		return context.Canceled
	}
	s.log.Info("informer caches synced (pods, namespaces, auditnetworkpolicies, auditclusternetworkpolicies)")
	if !s.netpolInformer.HasSynced() {
		s.log.Warn("networkpolicy cache not synced yet; drop causes report as unknown until it is " +
			"(missing RBAC on an older chart would keep it that way)")
	}
	return nil
}

func (s *Store) onPolicyAddOrUpdate(obj interface{}) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return
	}
	policy, err := unstructuredToPolicy(u)
	if err != nil {
		s.log.WithError(err).Warn("could not convert AuditNetworkPolicy from Unstructured")
		return
	}
	// After the lock is given back.
	defer s.changed()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	// Replace the namespace's slice with a fresh one to handle updates
	// without dup tracking.
	list := s.policiesByNamespace[policy.Namespace]
	updated := list[:0:0]
	for _, p := range list {
		if p.Name == policy.Name {
			continue // dropped — replaced below
		}
		updated = append(updated, p)
	}
	updated = append(updated, policy)
	s.policiesByNamespace[policy.Namespace] = updated
}

func (s *Store) onPolicyDelete(obj interface{}) {
	u := unwrapTombstone(obj)
	if u == nil {
		return
	}
	ns := u.GetNamespace()
	name := u.GetName()
	// After the lock is given back.
	defer s.changed()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	list := s.policiesByNamespace[ns]
	out := list[:0]
	for _, p := range list {
		if p.Name != name {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		delete(s.policiesByNamespace, ns)
	} else {
		s.policiesByNamespace[ns] = out
	}
}

// unstructuredToPolicy converts an Unstructured to a typed
// AuditNetworkPolicy via JSON round-trip. Cheap relative to per-flow
// evaluation; runs once per add/update.
// unwrapTombstone returns the *unstructured.Unstructured payload for a
// delete event, transparently unwrapping the cache.DeletedFinalStateUnknown
// tombstone that client-go sends when its list-watch reconnects after a
// disconnect. Without this, a delete that arrives via tombstone is
// silently dropped and the policy stays in our in-memory cache forever.
func unwrapTombstone(obj interface{}) *unstructured.Unstructured {
	if u, ok := obj.(*unstructured.Unstructured); ok {
		return u
	}
	if t, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		if u, ok := t.Obj.(*unstructured.Unstructured); ok {
			return u
		}
	}
	return nil
}

func unstructuredToPolicy(u *unstructured.Unstructured) (*v1alpha1.AuditNetworkPolicy, error) {
	raw, err := u.MarshalJSON()
	if err != nil {
		return nil, err
	}
	out := &v1alpha1.AuditNetworkPolicy{}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, err
	}
	return out, nil
}

// PoliciesInNamespace returns a snapshot of policies in the given
// namespace. Safe for concurrent callers.
func (s *Store) PoliciesInNamespace(ns string) []*v1alpha1.AuditNetworkPolicy {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	src := s.policiesByNamespace[ns]
	if len(src) == 0 {
		return nil
	}
	out := make([]*v1alpha1.AuditNetworkPolicy, len(src))
	copy(out, src)
	return out
}

// ClusterPolicies returns a snapshot of every AuditClusterNetworkPolicy.
// Safe for concurrent callers.
func (s *Store) ClusterPolicies() []*v1alpha1.AuditClusterNetworkPolicy {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	if len(s.clusterPolicies) == 0 {
		return nil
	}
	out := make([]*v1alpha1.AuditClusterNetworkPolicy, len(s.clusterPolicies))
	copy(out, s.clusterPolicies)
	return out
}

func (s *Store) onClusterPolicyAddOrUpdate(obj interface{}) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return
	}
	policy, err := unstructuredToClusterPolicy(u)
	if err != nil {
		s.log.WithError(err).Warn("could not convert AuditClusterNetworkPolicy from Unstructured")
		return
	}
	// After the lock is given back.
	defer s.changed()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	updated := s.clusterPolicies[:0:0]
	for _, p := range s.clusterPolicies {
		if p.Name != policy.Name {
			updated = append(updated, p)
		}
	}
	s.clusterPolicies = append(updated, policy)
}

func (s *Store) onClusterPolicyDelete(obj interface{}) {
	u := unwrapTombstone(obj)
	if u == nil {
		return
	}
	name := u.GetName()
	// After the lock is given back.
	defer s.changed()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	out := s.clusterPolicies[:0]
	for _, p := range s.clusterPolicies {
		if p.Name != name {
			out = append(out, p)
		}
	}
	s.clusterPolicies = out
}

func unstructuredToClusterPolicy(u *unstructured.Unstructured) (*v1alpha1.AuditClusterNetworkPolicy, error) {
	raw, err := u.MarshalJSON()
	if err != nil {
		return nil, err
	}
	out := &v1alpha1.AuditClusterNetworkPolicy{}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetPod implements matcher.PodLookup.
func (s *Store) GetPod(namespace, name string) *corev1.Pod {
	if namespace == "" || name == "" {
		return nil
	}
	key := namespace + "/" + name
	obj, exists, err := s.podInformer.GetStore().GetByKey(key)
	if err != nil || !exists {
		return nil
	}
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return nil
	}
	return pod
}

// PodServiceAccounts returns the distinct namespace/name of every
// ServiceAccount a known pod runs as, sorted.
func (s *Store) PodServiceAccounts() []types.NamespacedName {
	seen := map[types.NamespacedName]bool{}
	for _, obj := range s.podInformer.GetStore().List() {
		pod, ok := obj.(*corev1.Pod)
		// The API server fills serviceAccountName in on admission; only a
		// static (mirror) pod is without one, and it has no API access.
		if ok && pod.Spec.ServiceAccountName != "" {
			seen[types.NamespacedName{Namespace: pod.Namespace, Name: pod.Spec.ServiceAccountName}] = true
		}
	}
	out := make([]types.NamespacedName, 0, len(seen))
	for sa := range seen {
		out = append(out, sa)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// RunningPods returns every known pod that has not finished.
func (s *Store) RunningPods() []*corev1.Pod {
	var out []*corev1.Pod
	for _, obj := range s.podInformer.GetStore().List() {
		if pod, ok := obj.(*corev1.Pod); ok && pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed {
			out = append(out, pod)
		}
	}
	return out
}

// PodsSelected implements matcher.Lookup.
func (s *Store) PodsSelected(namespace string, selector map[string]string) []*corev1.Pod {
	sel := labels.SelectorFromSet(selector)
	var out []*corev1.Pod
	_ = cache.ListAllByNamespace(s.podInformer.GetIndexer(), namespace, sel, func(obj interface{}) {
		if pod, ok := obj.(*corev1.Pod); ok && pod.Status.Phase == corev1.PodRunning && pod.DeletionTimestamp == nil {
			out = append(out, pod)
		}
	})
	return out
}

// GetNamespaceLabels implements matcher.NamespaceLookup.
//
// Contract:
//   - nil  → namespace UNKNOWN to the cache (informer hasn't seen it)
//   - {}   → namespace exists but has no labels
//   - {…}  → namespace exists with the given labels
//
// Distinguishing the two non-nil cases matters: the matcher reads nil
// as "can't evaluate" (returns NotApplicable), but a namespace that
// genuinely has no labels must still be matchable by an empty
// namespaceSelector ({}, "match all"). A nil-vs-empty conflation here
// silently breaks AuditClusterNetworkPolicies with `namespaceSelector: {}`
// against any default-labelled namespace — many production namespaces
// fall into that bucket.
func (s *Store) GetNamespaceLabels(name string) map[string]string {
	if name == "" {
		return nil
	}
	obj, exists, err := s.nsInformer.GetStore().GetByKey(name)
	if err != nil || !exists {
		return nil
	}
	ns, ok := obj.(*corev1.Namespace)
	if !ok {
		return nil
	}
	if ns.Labels == nil {
		// Known but unlabelled — return an empty (not nil) map so the
		// matcher distinguishes "exists with no labels" from "unknown".
		return map[string]string{}
	}
	return ns.Labels
}

// NamespaceLabels returns the labels of every known namespace.
func (s *Store) NamespaceLabels() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, obj := range s.nsInformer.GetStore().List() {
		if ns, ok := obj.(*corev1.Namespace); ok {
			out[ns.Name] = ns.Labels
		}
	}
	return out
}

// PolicyCoverageKnown reports whether the NetworkPolicy cache has
// synced, and therefore whether a "no policy governs this pod" answer
// can be trusted.
//
// Load-bearing: without it, an evaluator that cannot list
// networkpolicies would report an empty policy set and every drop would
// be classified as definitively not policy-caused. That is the same
// false-confidence failure the drop signal already had, arriving by a
// new route.
func (s *Store) PolicyCoverageKnown() bool {
	return s.netpolInformer.HasSynced()
}

// NetworkPoliciesInNamespace returns the real NetworkPolicies scoped to
// one namespace. A NetworkPolicy only ever selects pods in its own
// namespace, so callers must not widen this.
func (s *Store) NetworkPoliciesInNamespace(ns string) []*networkingv1.NetworkPolicy {
	if ns == "" {
		return nil
	}
	list, err := s.netpolLister.NetworkPolicies(ns).List(labels.Everything())
	if err != nil {
		s.log.WithError(err).Debug("listing networkpolicies failed; drop cause will be unknown")
		return nil
	}
	return list
}
