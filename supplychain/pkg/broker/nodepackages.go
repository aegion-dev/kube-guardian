package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/kguardian-dev/kguardian/supplychain/pkg/types"
)

// ErrNoNodePackages: the broker is too old to have node packages.
var ErrNoNodePackages = errors.New("the broker has no node packages")

// NodePackageList names one list of packages installed on nodes. Nodes with
// the same packages share one.
type NodePackageList struct {
	ID        string     `json:"id"`
	MatchedAt *time.Time `json:"matchedAt"`
	DBBuilt   *time.Time `json:"dbBuilt"`
}

// NodePackageFindings is what was found for one list.
type NodePackageFindings struct {
	DBBuilt         *time.Time            `json:"db_built"`
	Scanner         string                `json:"scanner"`
	Vulnerabilities []types.Vulnerability `json:"vulnerabilities"`
}

// NodePackageClient reads the lists and sends findings back.
type NodePackageClient struct {
	*ReadClient
	write *HTTPClient
}

// NewNodePackageClient returns a client for the broker at baseURL. The token
// needs the supplychain scope.
func NewNodePackageClient(baseURL, token string) (*NodePackageClient, error) {
	r, err := NewReadClient(baseURL, token)
	if err != nil {
		return nil, err
	}
	w, err := NewHTTPClient(baseURL, token)
	if err != nil {
		return nil, err
	}
	return &NodePackageClient{ReadClient: r, write: w}, nil
}

func (c *NodePackageClient) read(ctx context.Context, path string, into any) error {
	resp, err := c.getRetrying(ctx, path)
	if err != nil {
		return err
	}
	if resp.status/100 != 2 {
		return &StatusError{Path: path, StatusCode: resp.status, Body: errorBody(resp.body)}
	}
	if err := json.Unmarshal(resp.body, into); err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	return nil
}

// NodePackageLists names the lists in use.
func (c *NodePackageClient) NodePackageLists(ctx context.Context) ([]NodePackageList, error) {
	var out struct {
		Items []NodePackageList `json:"items"`
	}
	err := c.read(ctx, "/node/package-lists", &out)
	var se *StatusError
	if errors.As(err, &se) && se.StatusCode == http.StatusNotFound {
		return nil, ErrNoNodePackages
	}
	return out.Items, err
}

// NodePackages returns the packages of a list.
func (c *NodePackageClient) NodePackages(ctx context.Context, id string) ([]types.Component, error) {
	var out struct {
		Components []types.Component `json:"components"`
	}
	err := c.read(ctx, "/node/package-lists/"+url.PathEscape(id), &out)
	return out.Components, err
}

// SubmitNodePackageFindings stores what was found for a list.
func (c *NodePackageClient) SubmitNodePackageFindings(ctx context.Context, id string, f *NodePackageFindings) error {
	if len(f.Vulnerabilities) > MaxRequestFindings {
		return fmt.Errorf("node packages %s: %d findings: %w", id, len(f.Vulnerabilities), ErrPayloadTooLarge)
	}
	if f.Vulnerabilities == nil {
		f.Vulnerabilities = []types.Vulnerability{}
	}
	body, _, err := gzipJSON(f)
	if err != nil {
		return err
	}
	return c.write.post(ctx, "/node/package-lists/"+url.PathEscape(id)+"/vulnerabilities", body)
}
