-- What enforces network policies on the node: cilium, calico or aws-vpc-cni.
-- NULL when policy_enforcement is not 'enforced', or from an older controller.
-- It can differ from cni: Cilium and Calico also run on top of others.
ALTER TABLE node_facts ADD COLUMN IF NOT EXISTS policy_agent VARCHAR;
