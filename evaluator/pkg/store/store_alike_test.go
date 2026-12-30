package store

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestAlike(t *testing.T) {
	pod := func(change func(*corev1.Pod)) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"a": "b"}}, Status: corev1.PodStatus{PodIP: "10.0.0.1", PodIPs: []corev1.PodIP{{IP: "10.0.0.1"}}}}
		change(p)
		return p
	}
	before := pod(func(*corev1.Pod) {})
	if !alike(before, pod(func(p *corev1.Pod) { p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady}} })) {
		t.Error("a condition is not about policies")
	}
	for name, change := range map[string]func(*corev1.Pod){
		"label":   func(p *corev1.Pod) { p.Labels = nil },
		"address": func(p *corev1.Pod) { p.Status.PodIP = "10.0.0.2" },
		"second":  func(p *corev1.Pod) { p.Status.PodIPs = append(p.Status.PodIPs, corev1.PodIP{IP: "fd00::1"}) },
		"node":    func(p *corev1.Pod) { p.Status.HostIP = "192.168.0.1" },
		"end":     func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded },
		"another": func(p *corev1.Pod) { p.UID = "x" },
	} {
		if alike(before, pod(change)) {
			t.Error(name)
		}
	}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"a": "b"}}}
	if !alike(ns, ns.DeepCopy()) || alike(ns, &corev1.Namespace{}) || alike(ns, before) {
		t.Error("namespaces")
	}
}
