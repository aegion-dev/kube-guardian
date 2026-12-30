package network

import (
	"encoding/json"
	"fmt"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	"github.com/kguardian-dev/kguardian/advisor/pkg/common"
	log "github.com/rs/zerolog/log"
	"k8s.io/apimachinery/pkg/types"
)

// PolicyService writes out the policies the broker generates
// (broker/src/netpol), with the DNS names that were asked for.
type PolicyService struct {
	config ConfigProvider
	// names are the DNS names Cilium policies may have, see UseNames.
	names []string
	// known are the names of the workloads asked about so far: pods of one
	// workload share them.
	known map[string]*KnownNames
}

// NewPolicyService creates a new PolicyService.
func NewPolicyService(config ConfigProvider) *PolicyService {
	return &PolicyService{config: config}
}

// GeneratePolicy gets the network policy for a pod.
func (s *PolicyService) GeneratePolicy(namespace, podName string, policyType PolicyType) (*PolicyOutput, error) {
	made, err := api.GetPodPolicy(namespace, podName, policyType.brokerKind())
	if err != nil {
		return nil, err
	}
	if made.Flows == 0 {
		return nil, fmt.Errorf("no traffic data found for pod %s", podName)
	}
	if made.Truncated {
		log.Warn().Msgf("Pod %s/%s has more recorded connections than the broker reads for one policy. It used the newest %d. What was only seen before is missing: review the policy before enforcing it", made.Namespace, made.PodName, made.Flows)
	}
	out := &PolicyOutput{
		YAML:      []byte(made.YAML),
		PodName:   made.PodName,
		Namespace: made.Namespace,
		Type:      policyType,
	}
	if policyType != CiliumPolicy {
		return out, nil
	}
	var policy CiliumNetworkPolicy
	var comments PolicyComments
	if err := json.Unmarshal(made.Policy, &policy); err != nil {
		return nil, fmt.Errorf("reading the policy of pod %s: %w", podName, err)
	}
	if err := json.Unmarshal(made.Comments, &comments); err != nil {
		return nil, fmt.Errorf("reading the comments on the policy of pod %s: %w", podName, err)
	}
	if s.applyNames(&policy, &comments, made) {
		if out.YAML, err = MarshalPolicyYAML(&policy, &comments); err != nil {
			return nil, err
		}
	}
	return out, nil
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
