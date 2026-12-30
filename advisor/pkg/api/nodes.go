package api

import "net/url"

// NodeCheckResult is one node's result for one check.
type NodeCheckResult struct {
	Node   string `json:"node"`
	Status string `json:"status"` // pass | fail | unknown
	Detail string `json:"detail"`
}

// NodeCheck is one check over the nodes it applies to.
type NodeCheck struct {
	ID        string            `json:"id"`
	Component string            `json:"component"`
	Title     string            `json:"title"`
	Status    string            `json:"status"` // passing | failing | unknown | notSeen
	Pass      int               `json:"pass"`
	Fail      int               `json:"fail"`
	Unknown   int               `json:"unknown"`
	Nodes     []NodeCheckResult `json:"nodes"`
}

// NodeChecks is GET /node/checks.
type NodeChecks struct {
	Nodes []struct {
		Name       string   `json:"name"`
		Components []string `json:"components"`
		UpdatedAt  string   `json:"updatedAt"`
		Stale      bool     `json:"stale"`
	} `json:"nodes"`
	// ManagedCluster is null when no cloud provider was asked.
	ManagedCluster *struct {
		Name  string `json:"name"`
		Stale bool   `json:"stale"`
	} `json:"managedCluster"`
	Checks []NodeCheck `json:"checks"`
}

// GetNodeChecks fetches the checks of the kubelets and the control plane.
func GetNodeChecks() (*NodeChecks, []byte, error) {
	body, err := brokerGetBody("GetNodeChecks", "/node/checks")
	if err != nil {
		return nil, nil, err
	}
	return decodeInto[NodeChecks]("GetNodeChecks", body)
}

// SeverityCounts counts findings.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
	KEV      int `json:"kev"`
	// Urgent is nil when the broker did not count them.
	Urgent *int `json:"urgent"`
}

// NodePackages is one node of GET /node/packages.
type NodePackages struct {
	Name string `json:"name"`
	OS   struct {
		ID      string `json:"id"`
		Version string `json:"version"`
		Name    string `json:"name"`
	} `json:"os"`
	Kernel string `json:"kernel"`
	// NewerKernel is installed but not running. Empty when none is known.
	NewerKernel string `json:"newerKernel"`
	Source      string `json:"source"`
	Complete    bool   `json:"complete"`
	Reason      string `json:"reason"`
	UpdatedAt   string `json:"updatedAt"`
	Stale       bool   `json:"stale"`
	Packages    int    `json:"packages"`
	NotCompared int    `json:"notCompared"`
	// Counts is nil until the packages were compared.
	Counts    *SeverityCounts `json:"counts"`
	MatchedAt string          `json:"matchedAt"`
	DBBuilt   string          `json:"dbBuilt"`
}

// NodeFinding is a known vulnerability of a package on a node.
type NodeFinding struct {
	ID           string   `json:"id"`
	Package      string   `json:"package"`
	Version      string   `json:"version"`
	FixedVersion string   `json:"fixedVersion"`
	Severity     string   `json:"severity"`
	KEV          bool     `json:"kev"`
	EPSS         *float64 `json:"epss"`
	URL          string   `json:"url"`
}

// NodePackageDetail is GET /node/packages/{node}.
type NodePackageDetail struct {
	NodePackages
	Findings            []NodeFinding `json:"findings"`
	TotalFindings       int           `json:"totalFindings"`
	NotComparedPackages []string      `json:"notComparedPackages"`
}

// NodePackageList is GET /node/packages.
type NodePackageList struct {
	Nodes []NodePackages `json:"nodes"`
}

// GetNodePackages fetches the package summary of every node.
func GetNodePackages() (*NodePackageList, []byte, error) {
	body, err := brokerGetBody("GetNodePackages", "/node/packages")
	if err != nil {
		return nil, nil, err
	}
	return decodeInto[NodePackageList]("GetNodePackages", body)
}

// GetNodePackageDetail fetches the findings of one node.
func GetNodePackageDetail(node string) (*NodePackageDetail, []byte, error) {
	body, err := brokerGetBody("GetNodePackageDetail", "/node/packages/"+url.PathEscape(node))
	if err != nil {
		return nil, nil, err
	}
	return decodeInto[NodePackageDetail]("GetNodePackageDetail", body)
}
