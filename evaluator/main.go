// kguardian-evaluator: a sidecar service that watches AuditNetworkPolicy
// CRDs and evaluates observed flows (POSTed by the broker on /evaluate)
// against them, emitting "would deny" verdicts as logs and Prometheus
// metrics.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kguardian-dev/kguardian/evaluator/pkg/admissionimages"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/appprofile"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/configsecrets"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/connectionrules"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/imagetrust"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/inventory"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/managedcluster"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/netpolicyinventory"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/outsideaccess"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/podlocations"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/promote"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/rbacinventory"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/server"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/status"
	"github.com/kguardian-dev/kguardian/evaluator/pkg/store"
	"github.com/sirupsen/logrus"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	log := logrus.New()
	// Trim before ParseLevel; an operator-pasted "info\n" (trailing
	// newline) or "  info" (leading space) would otherwise silently
	// fail-and-fallback to the default level, no signal in logs that
	// LOG_LEVEL was misconfigured. Same defensive-trim pattern
	// applied to the controllers env reads.
	if lvl := strings.TrimSpace(os.Getenv("LOG_LEVEL")); lvl != "" {
		parsed, err := logrus.ParseLevel(lvl)
		if err == nil {
			log.SetLevel(parsed)
		} else {
			log.Warnf("LOG_LEVEL=%q is not a valid logrus level; using default", lvl)
		}
	}
	log.SetFormatter(&logrus.JSONFormatter{})

	// Same trim defence for LISTEN_ADDR. An untrimmed ":8082 "
	// (trailing space) crashes net.Listen with a parse error far
	// from the env-var read site.
	addr := strings.TrimSpace(os.Getenv("LISTEN_ADDR"))
	if addr == "" {
		addr = ":8082"
	}

	cfg, err := loadKubeConfig()
	if err != nil {
		return fmt.Errorf("loading kubeconfig: %w", err)
	}

	st, err := store.New(cfg, log)
	if err != nil {
		return fmt.Errorf("constructing store: %w", err)
	}

	ctx, cancel := signalContext()
	defer cancel()

	var rules *connectionrules.Server
	if envBool("CONNECTION_GUARD_ENABLED") {
		if rules, err = connectionRules(ctx, cfg, st, log); err != nil {
			return err
		}
	}

	if err := st.Start(ctx); err != nil {
		return fmt.Errorf("starting informers: %w", err)
	}

	dynClient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("constructing dynamic client: %w", err)
	}
	agg := status.New(dynClient, log)
	go agg.Run(ctx)

	if err := startAppProfiles(ctx, dynClient, log); err != nil {
		return err
	}

	if err := startRBACInventory(ctx, cfg, st, log); err != nil {
		return err
	}

	if err := startNetworkPolicyInventory(ctx, cfg, dynClient, st, log); err != nil {
		return err
	}
	if err := startOutsideAccess(ctx, cfg, dynClient, st, log); err != nil {
		return err
	}

	if err := startConfigMapSecrets(ctx, cfg, st, log); err != nil {
		return err
	}

	if err := startPodLocations(ctx, st, log); err != nil {
		return err
	}

	if err := startManagedCluster(ctx, log); err != nil {
		return err
	}

	if err := startAdmissionImages(ctx, cfg, log); err != nil {
		return err
	}

	srv := server.New(addr, st, agg, log)
	// BROKER_AUTH_TOKEN is the token the Broker shows here as well.
	srv.Handle("/audit-policies", promote.Handler(st, os.Getenv("BROKER_AUTH_TOKEN")))

	if rules != nil {
		srv.Handle("/connection-rules", rules.Handler(os.Getenv("BROKER_AUTH_TOKEN")))
		go rules.Run(ctx)
		log.Info("rules for the connection guard enabled")
	}

	// ImageTrustPolicy evaluation (#1533 P2-2): off unless enabled; reads
	// running images and their verified signers from the broker.
	itc, err := loadImageTrustConfig(os.Getenv)
	if err != nil {
		return err
	}
	if itc.Enabled {
		itr := &imagetrust.Runner{
			Dynamic:    dynClient,
			Feed:       &imagetrust.BrokerFeed{BaseURL: itc.BrokerURL, Token: itc.BrokerToken},
			Namespaces: st.GetNamespaceLabels,
			Log:        log,
			Interval:   itc.Interval,
		}
		srv.Handle("/image-trust", itr.Handler(itc.BrokerToken))
		go itr.Run(ctx)
		log.WithFields(logrus.Fields{"interval": itc.Interval.String(), "broker": itc.BrokerURL}).Info("image trust policy evaluation enabled")
	}
	srv.SetReady() // caches are synced before we get here
	if err := srv.Start(ctx); err != nil {
		return fmt.Errorf("server: %w", err)
	}
	return nil
}

// connectionRules works out what the pods of each node may connect to, for the
// Controller's connection guard, when CONNECTION_GUARD_ENABLED=true (set by the
// chart's controller.connectionGuard.mode). Call before the store is started.
func connectionRules(ctx context.Context, cfg *rest.Config, st *store.Store, log *logrus.Logger) (*connectionrules.Server, error) {
	kc, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("constructing kubernetes client: %w", err)
	}
	s := &connectionrules.Server{Log: log}
	services, err := connectionrules.WatchServices(ctx, kc, s.Changed)
	if err != nil {
		return nil, fmt.Errorf("watching Services: %w", err)
	}
	s.Cluster = func() (*connectionrules.Cluster, error) {
		c := &connectionrules.Cluster{
			Pods:            st.RunningPods(),
			NamespaceLabels: st.GetNamespaceLabels,
			Policies:        st.Policies(),
			ClusterPolicies: st.ClusterPolicies(),
		}
		return c, services.Fill(c)
	}
	return s, st.OnChange(s.Changed)
}

// startAppProfiles runs the ApplicationSecurityProfile status controller
// when ASP_ENABLED=true (set by the chart's
// evaluator.applicationSecurityProfiles.enabled). Off by default: the CRD
// is only installed when the flag is on, and an informer on a missing CRD
// would just log list errors forever.
func startAppProfiles(ctx context.Context, dyn dynamic.Interface, log *logrus.Logger) error {
	if !envBool("ASP_ENABLED") {
		return nil
	}
	brokerURL := strings.TrimSpace(os.Getenv("BROKER_URL"))
	if brokerURL == "" {
		return fmt.Errorf("ASP_ENABLED=true requires BROKER_URL")
	}
	resync, err := envDuration("ASP_RESYNC_INTERVAL", 5*time.Minute, 30*time.Second)
	if err != nil {
		return err
	}
	// BROKER_AUTH_TOKEN is the broker's READ-scope token (empty when broker
	// auth is off). The profile routes are all GET, READ scope.
	client, err := appprofile.NewBrokerClient(brokerURL, os.Getenv("BROKER_AUTH_TOKEN"), 30*time.Second)
	if err != nil {
		return err
	}
	// ASP_STALE_AFTER: how long the last profile is still shown while the
	// broker cannot be read. Unset = 3x resync; clamped up to resync.
	staleAfter, err := envDuration("ASP_STALE_AFTER", 0, 0)
	if err != nil {
		return err
	}
	staleAfter = appprofile.StaleAfter(staleAfter, resync)
	ctrl := appprofile.New(dyn, client, resync, staleAfter, log)
	go ctrl.Run(ctx)
	log.WithField("resync", resync.String()).WithField("staleAfter", staleAfter.String()).WithField("broker", brokerURL).
		Info("applicationsecurityprofile status reporting enabled")
	return nil
}

// startRBACInventory reports the RBAC of the ServiceAccounts pods run as to
// the broker when RBAC_INVENTORY_ENABLED=true (set by the chart's
// evaluator.rbacInventory.enabled, which also grants the list permissions).
func startRBACInventory(ctx context.Context, cfg *rest.Config, st *store.Store, log *logrus.Logger) error {
	if !envBool("RBAC_INVENTORY_ENABLED") {
		return nil
	}
	brokerURL := strings.TrimSpace(os.Getenv("BROKER_URL"))
	if brokerURL == "" {
		return fmt.Errorf("RBAC_INVENTORY_ENABLED=true requires BROKER_URL")
	}
	interval, err := envDuration("RBAC_INVENTORY_INTERVAL", 5*time.Minute, 30*time.Second)
	if err != nil {
		return err
	}
	if interval > rbacinventory.MaxInterval {
		return fmt.Errorf("RBAC_INVENTORY_INTERVAL=%s is over the %s maximum: the broker treats older data as stale",
			interval, rbacinventory.MaxInterval)
	}
	kc, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("constructing kubernetes client: %w", err)
	}
	r := &rbacinventory.Runner{
		Client: kc,
		ServiceAccounts: func() []rbacinventory.ServiceAccount {
			var out []rbacinventory.ServiceAccount
			for _, n := range st.PodServiceAccounts() {
				out = append(out, rbacinventory.ServiceAccount{Namespace: n.Namespace, Name: n.Name})
			}
			return out
		},
		BrokerURL: brokerURL,
		// Not BROKER_AUTH_TOKEN: that one is read scope, this one can only
		// post RBAC.
		Token:    strings.TrimSpace(os.Getenv("BROKER_RBAC_TOKEN")),
		Interval: interval,
		Log:      log,
		HTTP:     &http.Client{Timeout: 30 * time.Second},
	}
	go r.Run(ctx)
	log.WithField("interval", interval.String()).WithField("broker", brokerURL).Info("rbac inventory enabled")
	return nil
}

// startNetworkPolicyInventory reports which running pods an applied network
// policy restricts, when NETWORK_POLICY_INVENTORY_ENABLED=true (set by the
// chart's evaluator.networkPolicyInventory.enabled).
func startNetworkPolicyInventory(ctx context.Context, cfg *rest.Config, dyn dynamic.Interface, st *store.Store, log *logrus.Logger) error {
	if !envBool("NETWORK_POLICY_INVENTORY_ENABLED") {
		return nil
	}
	brokerURL := strings.TrimSpace(os.Getenv("BROKER_URL"))
	if brokerURL == "" {
		return fmt.Errorf("NETWORK_POLICY_INVENTORY_ENABLED=true requires BROKER_URL")
	}
	interval, err := envDuration("NETWORK_POLICY_INVENTORY_INTERVAL", 5*time.Minute, 30*time.Second)
	if err != nil {
		return err
	}
	if interval > inventory.MaxInterval {
		return fmt.Errorf("NETWORK_POLICY_INVENTORY_INTERVAL=%s is over the %s maximum: the broker treats older data as stale",
			interval, inventory.MaxInterval)
	}
	kc, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("constructing kubernetes client: %w", err)
	}
	r := &netpolicyinventory.Runner{
		Client:          kc,
		Dynamic:         dyn,
		Pods:            st.RunningPods,
		NamespaceLabels: st.GetNamespaceLabels,
		BrokerURL:       brokerURL,
		Token:           strings.TrimSpace(os.Getenv("BROKER_RBAC_TOKEN")),
		Interval:        interval,
		Log:             log,
		HTTP:            &http.Client{Timeout: 30 * time.Second},
	}
	go r.Run(ctx)
	log.WithField("interval", interval.String()).WithField("broker", brokerURL).Info("network policy inventory enabled")
	return nil
}

// startOutsideAccess reports how the running pods can be reached from outside
// the cluster, when OUTSIDE_ACCESS_ENABLED=true (set by the chart's
// evaluator.outsideAccess.enabled).
func startOutsideAccess(ctx context.Context, cfg *rest.Config, dyn dynamic.Interface, st *store.Store, log *logrus.Logger) error {
	if !envBool("OUTSIDE_ACCESS_ENABLED") {
		return nil
	}
	brokerURL := strings.TrimSpace(os.Getenv("BROKER_URL"))
	if brokerURL == "" {
		return fmt.Errorf("OUTSIDE_ACCESS_ENABLED=true requires BROKER_URL")
	}
	interval, err := envDuration("OUTSIDE_ACCESS_INTERVAL", 5*time.Minute, 30*time.Second)
	if err != nil {
		return err
	}
	if interval > inventory.MaxInterval {
		return fmt.Errorf("OUTSIDE_ACCESS_INTERVAL=%s is over the %s maximum: the broker treats older data as stale", interval, inventory.MaxInterval)
	}
	kc, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("constructing kubernetes client: %w", err)
	}
	r := &outsideaccess.Runner{
		Client:    kc,
		Dynamic:   dyn,
		Pods:      st.RunningPods,
		BrokerURL: brokerURL,
		Token:     strings.TrimSpace(os.Getenv("BROKER_RBAC_TOKEN")),
		Interval:  interval,
		Log:       log,
		HTTP:      &http.Client{Timeout: 30 * time.Second},
	}
	go r.Run(ctx)
	log.WithField("interval", interval.String()).WithField("broker", brokerURL).Info("outside access enabled")
	return nil
}

// startConfigMapSecrets reports where the ConfigMaps of running pods hold
// secrets, when CONFIGMAP_SECRETS_ENABLED=true (set by the chart's
// evaluator.configMapSecrets.enabled, which also grants get on ConfigMaps).
func startConfigMapSecrets(ctx context.Context, cfg *rest.Config, st *store.Store, log *logrus.Logger) error {
	if !envBool("CONFIGMAP_SECRETS_ENABLED") {
		return nil
	}
	brokerURL := strings.TrimSpace(os.Getenv("BROKER_URL"))
	if brokerURL == "" {
		return fmt.Errorf("CONFIGMAP_SECRETS_ENABLED=true requires BROKER_URL")
	}
	interval, err := envDuration("CONFIGMAP_SECRETS_INTERVAL", 10*time.Minute, 30*time.Second)
	if err != nil {
		return err
	}
	if interval > configsecrets.MaxInterval {
		return fmt.Errorf("CONFIGMAP_SECRETS_INTERVAL=%s is over the %s maximum: the broker treats older data as stale",
			interval, configsecrets.MaxInterval)
	}
	// They are read one by one, which the default limit of 5 a second makes slow.
	cfg = rest.CopyConfig(cfg)
	cfg.QPS, cfg.Burst = 20, 40
	kc, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("constructing kubernetes client: %w", err)
	}
	r := &configsecrets.Runner{
		Client:    kc,
		Pods:      st.RunningPods,
		BrokerURL: brokerURL,
		Token:     strings.TrimSpace(os.Getenv("BROKER_RBAC_TOKEN")),
		Interval:  interval,
		Log:       log,
		HTTP:      &http.Client{Timeout: 30 * time.Second},
	}
	go r.Run(ctx)
	log.WithField("interval", interval.String()).WithField("broker", brokerURL).Info("ConfigMap secrets check enabled")
	return nil
}

// startPodLocations tells the broker which node every pod runs on, when
// POD_LOCATIONS_ENABLED=true (set by the chart's broker.auth.nodeIdentity).
func startPodLocations(ctx context.Context, st *store.Store, log *logrus.Logger) error {
	if !envBool("POD_LOCATIONS_ENABLED") {
		return nil
	}
	brokerURL := strings.TrimSpace(os.Getenv("BROKER_URL"))
	if brokerURL == "" {
		return fmt.Errorf("POD_LOCATIONS_ENABLED=true requires BROKER_URL")
	}
	r := &podlocations.Runner{
		Pods:      st.RunningPods,
		BrokerURL: brokerURL,
		Token:     strings.TrimSpace(os.Getenv("BROKER_RBAC_TOKEN")),
		Log:       log,
		HTTP:      &http.Client{Timeout: 20 * time.Second},
	}
	go r.Run(ctx)
	log.WithField("broker", brokerURL).Info("pod locations enabled")
	return nil
}

// startManagedCluster asks the cloud provider how it runs the control plane, when
// MANAGED_CLUSTER_PROVIDER is set (by the chart's evaluator.managedCluster).
func startManagedCluster(ctx context.Context, log *logrus.Logger) error {
	if strings.TrimSpace(os.Getenv("MANAGED_CLUSTER_PROVIDER")) == "" {
		return nil
	}
	brokerURL := strings.TrimSpace(os.Getenv("BROKER_URL"))
	if brokerURL == "" {
		return fmt.Errorf("MANAGED_CLUSTER_PROVIDER requires BROKER_URL")
	}
	source, err := managedcluster.NewSource(os.Getenv)
	if err != nil {
		return err
	}
	interval, err := envDuration("MANAGED_CLUSTER_INTERVAL", 30*time.Minute, time.Minute)
	if err != nil {
		return err
	}
	if interval > managedcluster.MaxInterval {
		return fmt.Errorf("MANAGED_CLUSTER_INTERVAL=%s is over the %s maximum: the broker treats older data as stale",
			interval, managedcluster.MaxInterval)
	}
	r := &managedcluster.Runner{
		Source:    source,
		BrokerURL: brokerURL,
		Token:     strings.TrimSpace(os.Getenv("BROKER_RBAC_TOKEN")),
		Interval:  interval,
		Log:       log,
		HTTP:      &http.Client{Timeout: 30 * time.Second},
	}
	go r.Run(ctx)
	log.WithField("interval", interval.String()).WithField("provider", source.Provider()).WithField("cluster", source.Cluster()).
		Info("managed cluster check enabled")
	return nil
}

// startAdmissionImages keeps the list of images the API server warns about, when
// ADMISSION_IMAGES_CONFIGMAP names its ConfigMap (set by the chart's
// admissionPolicies.images.enabled).
func startAdmissionImages(ctx context.Context, cfg *rest.Config, log *logrus.Logger) error {
	name := strings.TrimSpace(os.Getenv("ADMISSION_IMAGES_CONFIGMAP"))
	if name == "" {
		return nil
	}
	brokerURL := strings.TrimSpace(os.Getenv("BROKER_URL"))
	namespace := strings.TrimSpace(os.Getenv("ADMISSION_IMAGES_NAMESPACE"))
	if brokerURL == "" || namespace == "" {
		return fmt.Errorf("ADMISSION_IMAGES_CONFIGMAP requires BROKER_URL and ADMISSION_IMAGES_NAMESPACE")
	}
	interval, err := envDuration("ADMISSION_IMAGES_INTERVAL", 5*time.Minute, 30*time.Second)
	if err != nil {
		return err
	}
	kc, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("constructing kubernetes client: %w", err)
	}
	r := &admissionimages.Runner{
		Client:    kc,
		Namespace: namespace,
		Name:      name,
		BrokerURL: brokerURL,
		Token:     strings.TrimSpace(os.Getenv("BROKER_AUTH_TOKEN")),
		CIScans:   envBool("ADMISSION_IMAGES_CI_SCANS"),
		Interval:  interval,
		Log:       log,
		HTTP:      &http.Client{Timeout: 60 * time.Second},
	}
	go r.Run(ctx)
	log.WithField("interval", interval.String()).WithField("configmap", namespace+"/"+name).Info("admission image list enabled")
	return nil
}

func envBool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// envDuration parses a Go duration ("5m"), clamped up to floor.
func envDuration(name string, def, floor time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s=%q is not a duration (e.g. 5m): %w", name, v, err)
	}
	if d < floor {
		d = floor
	}
	return d, nil
}

// loadKubeConfig prefers in-cluster config and falls back to the local
// KUBECONFIG / ~/.kube/config for development.
func loadKubeConfig() (*rest.Config, error) {
	if cfg, err := rest.InClusterConfig(); err == nil {
		return cfg, nil
	}
	loader := clientcmd.NewDefaultClientConfigLoadingRules()
	overrides := &clientcmd.ConfigOverrides{}
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loader, overrides).ClientConfig()
}

func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
		<-c
		cancel()
	}()
	return ctx, cancel
}

// imageTrustConfig is the ImageTrustPolicy evaluation configuration.
type imageTrustConfig struct {
	Enabled     bool
	Interval    time.Duration
	BrokerURL   string
	BrokerToken string
}

func loadImageTrustConfig(getenv func(string) string) (imageTrustConfig, error) {
	var c imageTrustConfig
	env := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	var err error
	if c.Enabled, err = strconv.ParseBool(env("IMAGE_TRUST_ENABLED", "false")); err != nil {
		return c, fmt.Errorf("IMAGE_TRUST_ENABLED: %w", err)
	}
	if c.Interval, err = time.ParseDuration(env("IMAGE_TRUST_INTERVAL", "5m")); err != nil || c.Interval < 30*time.Second {
		return c, fmt.Errorf("IMAGE_TRUST_INTERVAL must be a duration of at least 30s")
	}
	c.BrokerURL = env("BROKER_URL", "http://kguardian-broker:9090")
	c.BrokerToken = strings.TrimSpace(getenv("BROKER_AUTH_TOKEN"))
	return c, nil
}
