package connectionrules

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// Services follows the Services of the cluster and what is behind them.
type Services struct {
	services, slices cache.SharedIndexInformer
}

// WatchServices calls changed after every change. It does not wait for the
// first answer; [Services.Fill] fails until then.
func WatchServices(ctx context.Context, client kubernetes.Interface, changed func()) (*Services, error) {
	factory := informers.NewSharedInformerFactory(client, 30*time.Minute)
	s := &Services{
		services: factory.Core().V1().Services().Informer(),
		slices:   factory.Discovery().V1().EndpointSlices().Informer(),
	}
	for _, i := range []cache.SharedIndexInformer{s.services, s.slices} {
		if err := i.SetTransform(withoutManagedFields); err != nil {
			return nil, err
		}
		if _, err := i.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc:    func(interface{}) { changed() },
			UpdateFunc: func(_, _ interface{}) { changed() },
			DeleteFunc: func(interface{}) { changed() },
		}); err != nil {
			return nil, err
		}
	}
	factory.Start(ctx.Done())
	go func() {
		if cache.WaitForCacheSync(ctx.Done(), s.services.HasSynced, s.slices.HasSynced) {
			changed()
		}
	}()
	return s, nil
}

func withoutManagedFields(obj interface{}) (interface{}, error) {
	switch o := obj.(type) {
	case *corev1.Service:
		o.ManagedFields = nil
	case *discoveryv1.EndpointSlice:
		o.ManagedFields = nil
	}
	return obj, nil
}

// Fill puts them into c. Without them a policy would refuse Services it allows.
func (s *Services) Fill(c *Cluster) error {
	if !s.services.HasSynced() || !s.slices.HasSynced() {
		return fmt.Errorf("Services and EndpointSlices are not read yet") //nolint:staticcheck // names of kinds
	}
	for _, o := range s.services.GetStore().List() {
		if svc, ok := o.(*corev1.Service); ok {
			c.Services = append(c.Services, svc)
		}
	}
	for _, o := range s.slices.GetStore().List() {
		if es, ok := o.(*discoveryv1.EndpointSlice); ok {
			c.EndpointSlices = append(c.EndpointSlices, es)
		}
	}
	return nil
}
