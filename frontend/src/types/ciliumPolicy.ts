/** The label Cilium derives from a pod's namespace; naming it in an endpoint
 *  selector is how a CiliumNetworkPolicy selects peers in ANOTHER namespace. */
export const CILIUM_NAMESPACE_LABEL = 'k8s:io.kubernetes.pod.namespace';

export interface EndpointSelector {
  matchLabels: Record<string, string>;
}

export interface PortProtocol {
  port: string;
  protocol: string;
}

export interface CiliumPortRule {
  ports: PortProtocol[];
}

/** Cilium entity names accepted in fromEntities / toEntities. Only the two the
 *  generators emit are listed; the field itself is `string[]`. */
export type CiliumEntity = 'host' | 'remote-node' | (string & {});

/** A network without parts of it. */
export interface CiliumCIDRSet {
  cidr: string;
  except?: string[];
}

export interface CiliumPeer {
  fromEndpoints?: EndpointSelector[];
  fromCIDR?: string[];
  fromCIDRSet?: CiliumCIDRSet[];
  fromEntities?: CiliumEntity[];
  toEndpoints?: EndpointSelector[];
  toCIDR?: string[];
  toCIDRSet?: CiliumCIDRSet[];
  toEntities?: CiliumEntity[];
}

export interface CiliumIngressRule {
  id: string;
  fromEndpoints?: EndpointSelector[];
  fromCIDR?: string[];
  fromCIDRSet?: CiliumCIDRSet[];
  /** Host-network peers: `[host, remote-node]` — a rule-level field, a sibling
   *  of fromEndpoints, never nested under a selector. */
  fromEntities?: CiliumEntity[];
  toPorts?: CiliumPortRule[];
  /** `# ...` comment lines emitted above the rule in YAML. */
  comments?: string[];
}

export interface CiliumEgressRule {
  id: string;
  toEndpoints?: EndpointSelector[];
  toCIDR?: string[];
  toCIDRSet?: CiliumCIDRSet[];
  toEntities?: CiliumEntity[];
  /** Names, each as a `matchName`. */
  toFQDNs?: string[];
  toPorts?: CiliumPortRule[];
  /** The peers (`peersKey`) whose DNS answers the user trusts. */
  trustedDns?: string;
  /** The addresses each name led to, for the comments. */
  ledTo?: ReadonlyMap<string, string[]>;
  /** Cilium reads the DNS answers on these ports, which `toFQDNs` needs. Set when
   *  the YAML is written. */
  dnsLookups?: boolean;
  comments?: string[];
}

export interface DefaultDenyConfig {
  ingress: boolean;
  egress: boolean;
}

export interface CiliumNetworkPolicy {
  /** Leading `# ...` comment block emitted before `apiVersion`. */
  warnings?: string[];
  apiVersion: 'cilium.io/v2';
  kind: 'CiliumNetworkPolicy';
  metadata: {
    name: string;
    namespace: string;
  };
  spec: {
    endpointSelector: EndpointSelector;
    ingress?: CiliumIngressRule[];
    egress?: CiliumEgressRule[];
    defaultDeny: DefaultDenyConfig;
  };
}
