package managedcluster

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/eks/types"
)

// EKS reads one cluster with eks:DescribeCluster.
type EKS struct {
	Region, Name string
	// Options is for tests.
	Options []func(*eks.Options)
}

func (e *EKS) Provider() string { return "EKS" }
func (e *EKS) Cluster() string  { return e.Name }

func (e *EKS) Read(ctx context.Context) (Checks, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(e.Region))
	if err != nil {
		return nil, err
	}
	out, err := eks.NewFromConfig(cfg, e.Options...).DescribeCluster(ctx, &eks.DescribeClusterInput{Name: aws.String(e.Name)})
	if err != nil {
		return nil, err
	}
	if out.Cluster == nil {
		return nil, errors.New("EKS sent no cluster")
	}
	return judgeEKS(out.Cluster), nil
}

func judgeEKS(c *types.Cluster) Checks {
	out := Checks{encryption: eksEncryption(c)}
	switch v := c.ResourcesVpcConfig; {
	case v == nil:
		out[apiEndpoint] = unknown("EKS did not send the endpoint's settings")
	case !v.EndpointPublicAccess:
		out[apiEndpoint] = pass("the endpoint is private")
	case len(v.PublicAccessCidrs) == 0:
		// What EKS uses when none is given.
		out[apiEndpoint] = fail("the endpoint is public and not limited to any addresses")
	default:
		out[apiEndpoint] = reachable(v.PublicAccessCidrs)
	}
	out[auditLog] = fail("the audit log is not sent to CloudWatch")
	if c.Logging == nil {
		out[auditLog] = unknown("EKS did not send the logging settings")
	} else {
		for _, l := range c.Logging.ClusterLogging {
			if aws.ToBool(l.Enabled) && slices.Contains(l.Types, types.LogTypeAudit) {
				out[auditLog] = pass("the audit log is sent to CloudWatch")
			}
		}
	}
	return out
}

func eksEncryption(c *types.Cluster) Result {
	for _, e := range c.EncryptionConfig {
		if e.Provider != nil && aws.ToString(e.Provider.KeyArn) != "" {
			return pass("encrypted with a KMS key of yours")
		}
	}
	if c.OutpostConfig != nil {
		return fail("a local cluster on an Outpost does not encrypt them")
	}
	// Since 1.28 EKS encrypts everything with a key of its own.
	v := aws.ToString(c.Version)
	minor, err := minorOf(v)
	switch {
	case err != nil:
		return unknown("no KMS key is set, and %v", err)
	case minor >= 28:
		return pass("encrypted with a KMS key that AWS owns")
	}
	return fail("no KMS key is set, and EKS %s does not encrypt without one", v)
}

func minorOf(version string) (int, error) {
	major, rest, ok := strings.Cut(version, ".")
	rest, _, _ = strings.Cut(rest, ".") // AKS adds the patch
	n, err := strconv.Atoi(rest)
	if !ok || major != "1" || err != nil {
		return 0, fmt.Errorf("version %q is not one kguardian knows", version)
	}
	return n, nil
}
