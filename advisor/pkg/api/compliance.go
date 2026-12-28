package api

import (
	"net/url"
	"strconv"
)

// ComplianceControl is one framework control and how many workloads pass,
// fail or cannot be told for it.
type ComplianceControl struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Note    *string  `json:"note"`
	Checks  []string `json:"checks"`
	Status  string   `json:"status"` // passing | failing | unknown
	Pass    int      `json:"pass"`
	Fail    int      `json:"fail"`
	Unknown int      `json:"unknown"`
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
	Frameworks []ComplianceFramework `json:"frameworks"`
}

// ComplianceResult is one workload's checks.
type ComplianceResult struct {
	Namespace  string  `json:"namespace"`
	Kind       string  `json:"kind"`
	Name       string  `json:"name"`
	ComputedAt *string `json:"computedAt"`
	Results    []struct {
		Check    string  `json:"check"`
		Status   string  `json:"status"` // pass | fail | unknown
		Evidence *string `json:"evidence"`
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
