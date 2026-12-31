// Package wire is the localhost contract between the supplychain
// container and this matcher. The JSON field names deliberately equal the
// supplychain payload types (supplychain/pkg/types), so a request body is
// a subset of an ImageSBOM and a response's vulnerabilities decode
// straight into types.Vulnerability. The two modules do not import each
// other: the matcher's dependency tree stays out of supplychain.
package wire

import "time"

// Limits the broker applies to a vulnerabilities payload
// (broker/src/supplychain.rs MAX_FILE_PATHS and MAX_VULNERABILITIES; a test
// keeps them equal). The matcher applies them before answering, so a
// response never carries what the broker would throw away.
const (
	// MaxFilePaths is how many of a package's file paths one finding
	// carries. The broker keeps this many per finding; the full list stays
	// in the SBOM, which is what the runtime in-use join reads.
	MaxFilePaths = 16
	// MaxFindings is the most findings one response may carry; more is an
	// explicit 413, never a truncated body.
	MaxFindings = 20000
)

// Component is one package of the SBOM to match.
type Component struct {
	Name       string   `json:"name"`
	Version    string   `json:"version,omitempty"`
	PURL       string   `json:"purl,omitempty"`
	Type       string   `json:"type,omitempty"`
	SrcName    string   `json:"src_name,omitempty"`
	SrcVersion string   `json:"src_version,omitempty"`
	Licenses   []string `json:"licenses,omitempty"`
	FilePaths  []string `json:"file_paths,omitempty"`
}

// MatchRequest is POST /match's body (gzip JSON), an ImageSBOM subset.
type MatchRequest struct {
	Image struct {
		Digest string `json:"digest"`
	} `json:"image"`
	Components []Component `json:"components"`
}

// DB describes the loaded vulnerability database.
type DB struct {
	Built         *time.Time `json:"built,omitempty"`
	SchemaVersion string     `json:"schema_version,omitempty"`
	// Loaded is false until a database is ready to match against.
	Loaded bool `json:"loaded"`
	// LastUpdateCheck/LastUpdateError describe the refresh loop.
	LastUpdateCheck *time.Time `json:"last_update_check,omitempty"`
	LastUpdateError string     `json:"last_update_error,omitempty"`
	// Scanner version string, e.g. "grype v0.119.0".
	Scanner string `json:"scanner"`
}

// CVSS mirrors supplychain types.CVSS.
type CVSS struct {
	V2Score   *float64 `json:"v2_score,omitempty"`
	V2Vector  string   `json:"v2_vector,omitempty"`
	V3Score   *float64 `json:"v3_score,omitempty"`
	V3Vector  string   `json:"v3_vector,omitempty"`
	V40Score  *float64 `json:"v40_score,omitempty"`
	V40Vector string   `json:"v40_vector,omitempty"`
}

// Package mirrors supplychain types.Package.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type,omitempty"`
	PURL    string `json:"purl,omitempty"`
}

// Vulnerability mirrors supplychain types.Vulnerability.
type Vulnerability struct {
	ID             string          `json:"id"`
	Package        Package         `json:"package"`
	FixedVersion   string          `json:"fixed_version,omitempty"`
	Severity       string          `json:"severity"`
	Score          *float64        `json:"score,omitempty"`
	CVSS           map[string]CVSS `json:"cvss,omitempty"`
	Title          string          `json:"title,omitempty"`
	PrimaryURL     string          `json:"primary_url,omitempty"`
	Target         string          `json:"target,omitempty"`
	Class          string          `json:"class,omitempty"`
	KnownExploited bool            `json:"kev,omitempty"`
	KEVDateAdded   *time.Time      `json:"kev_date_added,omitempty"`
	EPSS           *float64        `json:"epss,omitempty"`
	EPSSPercentile *float64        `json:"epss_percentile,omitempty"`
	FilePaths      []string        `json:"file_paths,omitempty"`
}

// OS mirrors supplychain types.OS.
type OS struct {
	Family string `json:"family,omitempty"`
	Name   string `json:"name,omitempty"`
	// EOSL is true when the release is past its end of life: no advisories are
	// written for it any more, so new vulnerabilities are missing here.
	EOSL bool `json:"eosl,omitempty"`
}

// MaxNotCompared is how many of the packages in NotCompared are named.
const MaxNotCompared = 50

// Why nothing can be said of a package.
const (
	// NoVersion: the SBOM does not say which version it is.
	NoVersion = "no_version"
	// NoDistro: it is a distribution's package, and the distribution is not known
	// or not one the database has.
	NoDistro = "no_distro"
	// NoAdvisories: the database has no advisories for this kind of package.
	NoAdvisories = "no_advisories"
)

// NotCompared mirrors supplychain types.NotCompared: the packages for which no
// finding does not mean no vulnerability.
type NotCompared struct {
	Total    int                  `json:"total"`
	Packages []NotComparedPackage `json:"packages,omitempty"`
}

// NotComparedPackage is one of them.
type NotComparedPackage struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Why     string `json:"why"`
}

// Result is what a match finds, and what it cannot say.
type Result struct {
	OS              OS
	NotCompared     NotCompared
	Vulnerabilities []Vulnerability
}

// MatchResponse is POST /match's response.
type MatchResponse struct {
	DB              DB              `json:"db"`
	OS              OS              `json:"os"`
	NotCompared     NotCompared     `json:"not_compared"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}
