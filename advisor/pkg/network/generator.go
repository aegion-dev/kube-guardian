package network

import (
	"fmt"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	"github.com/kguardian-dev/kguardian/advisor/pkg/common"
	log "github.com/rs/zerolog/log"
	"k8s.io/apimachinery/pkg/types"
)

// PolicyService handles network policy generation and management
type PolicyService struct {
	config      ConfigProvider
	generators  map[PolicyType]PolicyGenerator
	defaultType PolicyType
	data        BrokerData
	// names are the DNS names Cilium policies may have, see UseNames.
	names []string
	// known are the names of the workloads asked about so far: pods of one
	// workload share them.
	known map[string]*KnownNames
}

// NewPolicyService creates a new PolicyService backed by the default
// (api-backed) broker data source. Inject a different source with UseBrokerData.
func NewPolicyService(config ConfigProvider, defaultType PolicyType) *PolicyService {
	return &PolicyService{
		config:      config,
		generators:  make(map[PolicyType]PolicyGenerator),
		defaultType: defaultType,
		data:        DefaultBrokerData(),
	}
}

// UseBrokerData swaps the broker data source and propagates it to every
// already-registered generator, so the whole synthesis path reads from one
// injected source. Call it before or after RegisterGenerator.
func (s *PolicyService) UseBrokerData(data BrokerData) {
	if data == nil {
		return
	}
	s.data = data
	for _, g := range s.generators {
		if aware, ok := g.(brokerDataAware); ok {
			aware.setBrokerData(data)
		}
	}
}

// RegisterGenerator registers a policy generator for a specific policy type,
// injecting the service's broker data source so peer resolution uses it, and
// turning on its selector notes: a policy the CLI writes out says what its
// selectors are built from (selector_labels.go).
func (s *PolicyService) RegisterGenerator(generator PolicyGenerator) {
	if aware, ok := generator.(brokerDataAware); ok {
		aware.setBrokerData(s.data)
	}
	if aware, ok := generator.(selectorNotesAware); ok {
		aware.setSelectorNotes(true)
	}
	s.generators[generator.GetType()] = generator
}

// GeneratePolicy generates a network policy for a pod
func (s *PolicyService) GeneratePolicy(namespace, podName string, policyType PolicyType) (*PolicyOutput, error) {
	// Get the pod traffic data
	podTraffic, err := s.data.PodTraffic(namespace, podName)
	if err != nil {
		log.Debug().Err(err).Msgf("Error retrieving %s pod traffic", podName)
		return nil, err
	}

	if len(podTraffic) == 0 {
		return nil, fmt.Errorf("no traffic data found for pod %s", podName)
	}

	podDetail, err := s.target(namespace, podName, podTraffic)
	if err != nil {
		log.Error().Err(err).Msgf("Error retrieving the record of pod %s", podName)
		return nil, err
	}

	// Select the appropriate generator
	generator, exists := s.generators[policyType]
	if !exists {
		// Fall back to the default generator
		generator, exists = s.generators[s.defaultType]
		if !exists {
			return nil, fmt.Errorf("no generator available for policy type %s", policyType)
		}
		log.Warn().Msgf("No generator found for policy type %s, using default type %s", policyType, s.defaultType)
	}

	// Generate the policy — with its explanatory comments when the
	// generator can provide them (host-network peers / target).
	var (
		policy   interface{}
		comments *PolicyComments
	)
	if cg, ok := generator.(CommentedPolicyGenerator); ok {
		policy, comments, err = cg.GenerateWithComments(podName, podTraffic, podDetail)
	} else {
		policy, err = generator.Generate(podName, podTraffic, podDetail)
	}
	if err != nil {
		log.Error().Err(err).Msgf("Error generating %s policy for pod %s", policyType, podName)
		return nil, err
	}

	if cilium, ok := policy.(*CiliumNetworkPolicy); ok {
		s.applyNames(cilium, comments, podDetail)
	}

	// Convert to YAML (comments spliced in; byte-identical to yaml.Marshal
	// when there are none).
	policyYAML, err := MarshalPolicyYAML(policy, comments)
	if err != nil {
		log.Error().Err(err).Msgf("Error converting %s policy to YAML", policyType)
		return nil, err
	}

	return &PolicyOutput{
		Policy:    policy,
		Comments:  comments,
		YAML:      policyYAML,
		PodName:   podDetail.Name,
		Namespace: podDetail.Namespace,
		Type:      generator.GetType(),
	}, nil
}

// target returns the record of the pod the policy is for. The pod that has the
// address of its traffic may be another one: on the host network they share
// it, and an address is given out again.
func (s *PolicyService) target(namespace, podName string, traffic []api.PodTraffic) (*api.PodDetail, error) {
	if namespace == "" {
		namespace = traffic[0].SrcNamespace
	}
	if ip := traffic[0].SrcIP; ip != "" {
		pod, err := s.data.PodByIP(ip)
		if err != nil {
			return nil, err
		}
		if pod != nil && pod.Name == podName && (namespace == "" || pod.Namespace == namespace) {
			return pod, nil
		}
	}
	pod, err := s.data.PodByName(namespace, podName)
	if err != nil {
		return nil, err
	}
	if pod == nil {
		return nil, fmt.Errorf("pod details not found for pod %s/%s", namespace, podName)
	}
	return pod, nil
}

// HandlePolicyOutput handles the output of a generated policy
func (s *PolicyService) HandlePolicyOutput(output *PolicyOutput) error {
	resourceType := fmt.Sprintf("%s-networkpolicy", output.Type)

	// Save to file if output directory is specified
	if s.config.GetOutputDir() != "" {
		filename, err := common.SaveToFile(
			s.config.GetOutputDir(),
			resourceType,
			output.Namespace,
			output.PodName,
			output.YAML,
		)
		if err != nil {
			return err
		}

		log.Info().Msgf("Generated %s network policy for pod %s saved to %s",
			output.Type, output.PodName, filename)
	}

	// Print dry run message if in dry run mode
	if s.config.IsDryRun() {
		common.PrintDryRunMessage(resourceType, output.PodName, output.YAML, s.config.GetOutputDir())
	} else {
		// Apply the policy to the cluster
		log.Info().Msgf("Applying %s network policy for pod %s", output.Type, output.PodName)

		// TODO: Implement applying the policy to the cluster
		log.Warn().Msg("Applying network policies is not yet implemented - only saving to files")
	}

	return nil
}

// InitOutputDirectory initializes the output directory
func (s *PolicyService) InitOutputDirectory() error {
	if s.config.IsDryRun() {
		log.Info().Msg("Dry run: Output directory checks will be performed, but policies won't be applied.")
	}

	return common.HandleOutputDir(s.config.GetOutputDir(), "Network policies")
}

// GenerateAndHandlePolicy generates and handles a policy in a single call
func (s *PolicyService) GenerateAndHandlePolicy(namespace, podName string, policyType PolicyType) error {
	output, err := s.GeneratePolicy(namespace, podName, policyType)
	if err != nil {
		return err
	}
	if output == nil { // Handle case where policy generation results in nil output (e.g., no traffic)
		log.Info().Msgf("No policy generated for pod %s (policy type: %s), likely due to no traffic data or other issue.", podName, policyType)
		return nil
	}

	return s.HandlePolicyOutput(output)
}

// BatchGenerateAndHandlePolicies generates and handles policies for multiple pods
func (s *PolicyService) BatchGenerateAndHandlePolicies(pods []types.NamespacedName, policyType PolicyType) error {
	var firstError error // Store the first error encountered

	for _, pod := range pods {
		if err := s.GenerateAndHandlePolicy(pod.Namespace, pod.Name, policyType); err != nil {
			log.Error().Err(err).Msgf("Error generating and handling policy for pod %s", pod)
			// Store the first error but continue processing other pods
			if firstError == nil {
				firstError = err
			}
			continue
		}
	}

	return firstError // Return the first error encountered, if any
}
