package store

import (
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	fakeclient "k8s.io/client-go/kubernetes/fake"
)

func TestPodServiceAccounts(t *testing.T) {
	inf := informers.NewSharedInformerFactory(fakeclient.NewClientset(), 0).Core().V1().Pods().Informer()
	for _, p := range [][3]string{
		{"b", "p1", "web"}, {"a", "p2", "web"}, {"a", "p3", "web"}, {"a", "p4", "default"}, {"a", "mirror", ""},
	} {
		if err := inf.GetStore().Add(&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: p[0], Name: p[1]},
			Spec:       corev1.PodSpec{ServiceAccountName: p[2]},
		}); err != nil {
			t.Fatal(err)
		}
	}
	s := &Store{podInformer: inf}
	if got, want := fmt.Sprint(s.PodServiceAccounts()), "[a/default a/web b/web]"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
