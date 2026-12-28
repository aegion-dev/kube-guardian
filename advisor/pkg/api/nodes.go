package api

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
