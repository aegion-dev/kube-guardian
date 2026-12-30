package api

import (
	"net/url"
	"strconv"
)

// ComplianceControl is one framework control and how many workloads pass,
// fail or cannot be told for it.
type ComplianceControl struct {
	ID     string   `json:"id"`
	Title  string   `json:"title"`
	Note   *string  `json:"note"`
	Checks []string `json:"checks"`
	Status string   `json:"status"` // passing | failing | accepted | unknown
	// Counts is what the numbers count: workloads or nodes.
	Counts string `json:"counts"`
	Pass   int    `json:"pass"`
	Fail   int    `json:"fail"`
	// Accepted: an exception covers every failure of the workload.
	Accepted int `json:"accepted"`
	Unknown  int `json:"unknown"`
}

// ComplianceException is a failure someone accepted, until it expires.
type ComplianceException struct {
	Namespace *string `json:"namespace"`
	// Node is set instead of Namespace for checks on nodes; "*" is every node.
	Node     *string  `json:"node"`
	Kind     *string  `json:"kind"`
	Name     *string  `json:"name"`
	Checks   []string `json:"checks"`
	Reason   *string  `json:"reason"`
	Owner    *string  `json:"owner"`
	Expires  *string  `json:"expires"`
	Status   string   `json:"status"` // active | expired | invalid
	Accepted int      `json:"accepted"`
	Problem  *string  `json:"problem"`
	// ID and ApprovedBy are set for those approved in the UI. Older Brokers
	// send neither, nor the two below.
	ID          *int64  `json:"id"`
	ApprovedBy  *string `json:"approvedBy"`
	Treatment   *string `json:"treatment"` // accepted | mitigated | notApplicable
	Mitigations *string `json:"mitigations"`
}

// ComplianceGap is a control kguardian has no evidence for.
type ComplianceGap struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Reason string `json:"reason"`
}

type ComplianceFramework struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Reference string `json:"reference"`
	Summary   struct {
		Passing     int `json:"passing"`
		Failing     int `json:"failing"`
		Accepted    int `json:"accepted"`
		Unknown     int `json:"unknown"`
		NotAssessed int `json:"notAssessed"`
	} `json:"summary"`
	Controls    []ComplianceControl `json:"controls"`
	NotAssessed []ComplianceGap     `json:"notAssessed"`
}

// ComplianceReport is GET /compliance.
type ComplianceReport struct {
	GeneratedAt string  `json:"generatedAt"`
	Namespace   *string `json:"namespace"`
	Disclaimer  string  `json:"disclaimer"`
	Workloads   struct {
		Total     int  `json:"total"`
		Evaluated int  `json:"evaluated"`
		Truncated bool `json:"truncated"`
	} `json:"workloads"`
	Exceptions      []ComplianceException `json:"exceptions"`
	ExceptionsError *string               `json:"exceptionsError"`
	Frameworks      []ComplianceFramework `json:"frameworks"`
}

// ComplianceResult is one workload's checks, or one node's: Kind is then Node
// and Namespace empty.
type ComplianceResult struct {
	Namespace  string  `json:"namespace"`
	Kind       string  `json:"kind"`
	Name       string  `json:"name"`
	ComputedAt *string `json:"computedAt"`
	Results    []struct {
		Check    string  `json:"check"`
		Status   string  `json:"status"` // pass | fail | accepted | unknown
		Evidence *string `json:"evidence"`
		// Exception is set when Status is accepted.
		Exception *struct {
			Reason  string `json:"reason"`
			Owner   string `json:"owner"`
			Expires string `json:"expires"`
			// Older Brokers send none of these.
			ApprovedBy  *string `json:"approvedBy"`
			Treatment   *string `json:"treatment"`
			Mitigations *string `json:"mitigations"`
		} `json:"exception"`
	} `json:"results"`
}

type ComplianceResultsPage struct {
	Items     []ComplianceResult `json:"items"`
	NextAfter *string            `json:"nextAfter"`
}

// GetCompliance fetches the report. "" = every framework, every namespace.
func GetCompliance(framework, namespace string) (*ComplianceReport, []byte, error) {
	q := url.Values{}
	setNonEmpty(q, "framework", framework)
	setNonEmpty(q, "namespace", namespace)
	body, err := brokerGetBody("GetCompliance", withQuery("/compliance", q))
	if err != nil {
		return nil, nil, err
	}
	return decodeInto[ComplianceReport]("GetCompliance", body)
}

// GetComplianceResults fetches one page of results per workload.
func GetComplianceResults(framework, control, namespace, after string, limit int) (*ComplianceResultsPage, error) {
	q := url.Values{}
	setNonEmpty(q, "framework", framework)
	setNonEmpty(q, "control", control)
	setNonEmpty(q, "namespace", namespace)
	setNonEmpty(q, "after", after)
	q.Set("limit", strconv.Itoa(limit))
	body, err := brokerGetBody("GetComplianceResults", withQuery("/compliance/results", q))
	if err != nil {
		return nil, err
	}
	page, _, err := decodeInto[ComplianceResultsPage]("GetComplianceResults", body)
	return page, err
}

func setNonEmpty(q url.Values, k, v string) {
	if v != "" {
		q.Set(k, v)
	}
}

// ComplianceCount is one control on one day.
type ComplianceCount struct {
	Status   string `json:"status"`
	Pass     int    `json:"pass"`
	Fail     int    `json:"fail"`
	Accepted int    `json:"accepted"`
	Unknown  int    `json:"unknown"`
}

// ComplianceHistory is GET /compliance/history. A day nothing was recorded on
// is absent.
type ComplianceHistory struct {
	Name     string `json:"name"`
	KeptDays int    `json:"keptDays"`
	Days     []struct {
		Day           string `json:"day"`
		BrokerVersion string `json:"brokerVersion"`
		Workloads     struct {
			Total     int  `json:"total"`
			Evaluated int  `json:"evaluated"`
			Truncated bool `json:"truncated"`
		} `json:"workloads"`
		Summary struct {
			Passing  int `json:"passing"`
			Failing  int `json:"failing"`
			Accepted int `json:"accepted"`
			Unknown  int `json:"unknown"`
		} `json:"summary"`
		Controls map[string]ComplianceCount `json:"controls"`
	} `json:"days"`
	Changes []struct {
		ID    string           `json:"id"`
		Title string           `json:"title"`
		From  *ComplianceCount `json:"from"`
		To    *ComplianceCount `json:"to"`
	} `json:"changes"`
}

// GetComplianceHistory fetches the recorded days of one framework.
func GetComplianceHistory(framework, namespace string, days int) (*ComplianceHistory, []byte, error) {
	q := url.Values{}
	q.Set("framework", framework)
	setNonEmpty(q, "namespace", namespace)
	q.Set("days", strconv.Itoa(days))
	body, err := brokerGetBody("GetComplianceHistory", withQuery("/compliance/history", q))
	if err != nil {
		return nil, nil, err
	}
	return decodeInto[ComplianceHistory]("GetComplianceHistory", body)
}
