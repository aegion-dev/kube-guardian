package k8s

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	log "github.com/rs/zerolog/log"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"
)

// IsPodReady returns true only when the pod's status carries a
// Ready condition with status=True. The previous implementation
// defaulted to true and flipped false on an explicit Ready=False —
// so a freshly-created pod whose conditions slice hadn't yet been
// populated (no scheduler ack) was treated as ready, and the
// port-forwarder would attempt to connect, producing a confusing
// connection-refused error rather than a clear "wait for the pod"
// message.
func IsPodReady(pod *corev1.Pod) bool {
	if pod == nil {
		return false
	}
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// Defaults for the broker port-forward when the caller doesn't
// override. The PortForward function itself takes brokerNamespace +
// brokerService arguments and falls back to these only when both the
// flag is empty AND the KUBE_GUARDIAN_NAMESPACE env var is unset.
var (
	serviceNamespace = "kguardian"
	ports            = []string{"9090:9090"}
	// The chart's name for the Service, then the one of installs made without
	// the chart.
	serviceNames = []string{"kguardian-broker", "broker"}
)

// findBrokerService gets the Service called name, or without a name the first
// of serviceNames that exists.
func findBrokerService(ctx context.Context, clientset kubernetes.Interface, namespace, name string) (*corev1.Service, error) {
	names := serviceNames
	if name != "" {
		names = []string{name}
	}
	var err error
	for _, n := range names {
		var service *corev1.Service
		if service, err = clientset.CoreV1().Services(namespace).Get(ctx, n, metav1.GetOptions{}); err == nil {
			return service, nil
		}
		if !apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("failed to read the kguardian broker service %s/%s: %w", namespace, n, err)
		}
	}
	return nil, fmt.Errorf("no kguardian broker service %s in namespace %s (set --broker-namespace or --broker-service): %w", strings.Join(names, " or "), namespace, err)
}

// readToken returns the read token of a broker with auth on, from the Secret its
// pod names, or "" when there is none or the user may not read that Secret: the
// broker then says that it needs one.
func readToken(ctx context.Context, clientset kubernetes.Interface, namespace string, spec corev1.PodSpec) string {
	for _, c := range spec.Containers {
		for _, e := range c.Env {
			if (e.Name != "BROKER_TOKEN_READ" && e.Name != "BROKER_AUTH_TOKEN") || e.ValueFrom == nil || e.ValueFrom.SecretKeyRef == nil {
				continue
			}
			ref := e.ValueFrom.SecretKeyRef
			secret, err := clientset.CoreV1().Secrets(namespace).Get(ctx, ref.Name, metav1.GetOptions{})
			if err != nil {
				log.Debug().Err(err).Msgf("No broker token from Secret %s/%s", namespace, ref.Name)
				return ""
			}
			return strings.TrimSpace(string(secret.Data[ref.Key]))
		}
	}
	return ""
}

// Forward opens the port-forward of PortForward and waits until it is ready.
// The caller calls the function it returns to close it.
func Forward(ctx context.Context, config *Config, brokerNamespace, brokerService string) (func(), error) {
	stopChan, errChan, done := PortForward(config, brokerNamespace, brokerService)
	fail := func(err error) (func(), error) {
		close(stopChan)
		return nil, err
	}
	select {
	case <-done:
	case <-ctx.Done():
		return fail(fmt.Errorf("timeout waiting for the port-forward to the broker"))
	}
	// PortForward is done as well when it failed, and says why first.
	select {
	case err := <-errChan:
		return fail(err)
	default:
		return func() { close(stopChan) }, nil
	}
}

// PortForward sets up a port-forwarding from the local machine to the given pod.
// It runs the port-forwarding operation in a Goroutine and returns a channel to stop the port-forwarding.
// brokerNamespace and brokerService override the defaults when non-empty.
// Priority: flag (parameter) > env var (KUBE_GUARDIAN_NAMESPACE) > hardcoded default.
func PortForward(config *Config, brokerNamespace, brokerService string) (chan struct{}, chan error, chan bool) {
	stopChan := make(chan struct{}, 1)
	errChan := make(chan error, 1)
	done := make(chan bool)

	// Basic validation
	if config == nil {
		errChan <- fmt.Errorf("nil Kubernetes configuration")
		close(done) // Signal completion to avoid blocking
		return stopChan, errChan, done
	}

	if config.Clientset == nil {
		errChan <- fmt.Errorf("nil Kubernetes clientset")
		close(done) // Signal completion to avoid blocking
		return stopChan, errChan, done
	}

	if config.Config == nil {
		errChan <- fmt.Errorf("nil REST configuration")
		close(done) // Signal completion to avoid blocking
		return stopChan, errChan, done
	}

	log.Debug().Msg("Configuring port-forwarding")

	go func() {
		var err error

		// Resolve namespace: flag > env > default
		actualNamespace := brokerNamespace
		if actualNamespace == "" {
			// Trim — same defense as POD_NAMESPACE in config.go and the
			// env-trim sweep across the rest of the codebase.
			actualNamespace = strings.TrimSpace(os.Getenv("KUBE_GUARDIAN_NAMESPACE"))
		}
		if actualNamespace == "" {
			actualNamespace = serviceNamespace
		}

		// Use a context with timeout for all operations
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		log.Debug().Msgf("Looking for the broker service in namespace %s", actualNamespace)
		service, err := findBrokerService(ctx, config.Clientset, actualNamespace, brokerService)
		if err != nil {
			errChan <- err
			close(done)
			return
		}

		if len(service.Spec.Selector) == 0 {
			err := fmt.Errorf("service %s/%s has no selectors", actualNamespace, service.Name)
			log.Error().Msg(err.Error())
			errChan <- err
			close(done)
			return
		}

		// Convert the service's selector map to a label selector string
		selectors := make([]string, 0)
		for key, val := range service.Spec.Selector {
			selectors = append(selectors, fmt.Sprintf("%s=%s", key, val))
		}
		labelSelectorString := strings.Join(selectors, ",")

		log.Debug().Msgf("Using port-forwarding pod with selector: %s", labelSelectorString)

		// List pods matching the service selector
		pods, err := config.Clientset.CoreV1().Pods(actualNamespace).List(ctx, metav1.ListOptions{LabelSelector: labelSelectorString})
		if err != nil {
			log.Error().Err(err).Msg("Error collecting broker pods")
			errChan <- fmt.Errorf("failed to list kguardian broker pods: %w", err)
			close(done) // Signal completion to avoid blocking
			return
		}

		if len(pods.Items) == 0 {
			err := fmt.Errorf("no pods found for service %s/%s with selector %s",
				actualNamespace, service.Name, labelSelectorString)
			log.Error().Msg(err.Error())
			errChan <- err
			close(done)
			return
		}

		podNames := []string{}
		for _, pod := range pods.Items {
			podNames = append(podNames, pod.Name)
		}
		log.Debug().Msgf("Available port-forwarding pods: %s", strings.Join(podNames, ", "))

		// Find a ready pod to use — IsPodReady requires the Ready
		// condition to be present AND True. The previous inline check
		// treated "no Ready condition yet" as ready.
		var readyPod metav1.ObjectMeta
		var readySpec corev1.PodSpec
		foundReadyPod := false

		for i := range pods.Items {
			if IsPodReady(&pods.Items[i]) {
				readyPod = pods.Items[i].ObjectMeta
				readySpec = pods.Items[i].Spec
				foundReadyPod = true
				break
			}
		}

		if !foundReadyPod {
			err := fmt.Errorf("no ready pods found for service %s/%s", actualNamespace, service.Name)
			log.Error().Msg(err.Error())
			errChan <- err
			close(done)
			return
		}

		// Use the first ready pod
		log.Debug().Msgf("Using port-forwarding pod: %s", readyPod.Name)

		// Set up Port Forwarding
		url := config.Clientset.CoreV1().RESTClient().Post().
			Resource("pods").
			Namespace(readyPod.Namespace).
			Name(readyPod.Name).
			SubResource("portforward").URL()

		log.Debug().Msgf("Configuring port-forwarding url: %s", url.String())
		transport, upgrader, err := spdy.RoundTripperFor(config.Config)
		if err != nil {
			log.Error().Err(err).Msg("Error creating round tripper for port forwarding")
			errChan <- fmt.Errorf("port forwarding setup failed: %w", err)
			close(done) // Signal completion to avoid blocking
			return
		}

		dialer := spdy.NewDialer(upgrader, &http.Client{Transport: transport}, "POST", url)

		// Create channels for port forwarding
		readyChan := make(chan struct{}, 1)
		pfErrChan := make(chan error, 1)

		out := io.Discard
		errOut := io.Writer(os.Stderr)

		// If debug logging is enabled, create a writer that logs debug messages
		if log.Debug().Enabled() {
			errOut = writerFunc(func(p []byte) (n int, err error) {
				log.Debug().Msgf("Port forward stderr: %s", string(p))
				return len(p), nil
			})
		}

		// "localhost" is two addresses, and one of them being free would be
		// enough: whatever holds the other would get the requests.
		pf, err := portforward.NewOnAddresses(dialer, []string{"127.0.0.1"}, ports, stopChan, readyChan, out, errOut)
		if err != nil {
			log.Error().Err(err).Msg("Error creating port forwarder")
			errChan <- fmt.Errorf("port forwarder creation failed: %w", err)
			close(done) // Signal completion to avoid blocking
			return
		}

		// Start port forwarding in another goroutine
		go func() {
			err := pf.ForwardPorts()
			if err != nil {
				log.Error().Err(err).Msg("Error during port forwarding")
				pfErrChan <- err
			} else {
				log.Debug().Msg("Port forwarding stopped normally")
			}
		}()

		// Wait for port forwarding to be ready
		select {
		case <-readyChan:
			log.Info().Msgf("Port forwarding ready for broker at %s:%s", "localhost", "9090")
			// Not before: the port could be another program's.
			if config.UseToken != nil {
				if token := readToken(ctx, config.Clientset, actualNamespace, readySpec); token != "" {
					config.UseToken(token)
				}
			}
			close(done) // Signal that port forwarding is ready
		case err := <-pfErrChan:
			errChan <- fmt.Errorf("port forwarding failed: %w", err)
			close(done)
		case <-time.After(10 * time.Second):
			errChan <- fmt.Errorf("timeout waiting for port forwarding to be ready")
			close(done)
		}
	}()

	return stopChan, errChan, done
}

// writerFunc implements io.Writer for custom writers
type writerFunc func(p []byte) (n int, err error)

// Write implements the io.Writer interface
func (f writerFunc) Write(p []byte) (n int, err error) {
	return f(p)
}
