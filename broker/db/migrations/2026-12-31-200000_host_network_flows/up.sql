-- Until this release the traffic of everything on a node's own network, the
-- kubelet's and etcd's too, was stored as that of whichever hostNetwork pod the
-- Controller had registered last. Nothing in a row says whose it really was. The
-- pods' own connections are stored again when the new Controllers start.
DELETE FROM pod_traffic t USING pod_details d
WHERE d.host_network AND d.pod_name = t.pod_name AND d.pod_namespace = t.pod_namespace;
