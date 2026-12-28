package api

import (
	"net/url"
	"strconv"
	"time"
)

// AccessEntry is one request, or the same one repeated within five minutes.
type AccessEntry struct {
	ID         int64  `json:"id"`
	FirstAt    string `json:"firstAt"`
	LastAt     string `json:"lastAt"`
	Count      int64  `json:"count"`
	Action     string `json:"action"` // view | export | change | refused | lost
	Method     string `json:"method"`
	Route      string `json:"route"`
	Target     string `json:"target"`
	Status     int    `json:"status"`
	Credential string `json:"credential"`
	// ReportedUser is what the frontend said, not something the broker checked.
	ReportedUser string `json:"reportedUser"`
	Client       string `json:"client"`
}

// AccessLogPage is GET /access-log, newest first.
type AccessLogPage struct {
	Enabled  bool `json:"enabled"`
	KeptDays int  `json:"keptDays"`
	// Lost requests are not listed. All in that time, whatever the filter.
	Lost       int64         `json:"lost"`
	Items      []AccessEntry `json:"items"`
	NextBefore *int64        `json:"nextBefore"`
}

// GetAccessLog fetches one page. before is the page before's NextBefore, 0 for
// the first.
func GetAccessLog(since time.Time, action, user string, before int64, limit int) (*AccessLogPage, error) {
	q := url.Values{}
	q.Set("since", since.UTC().Format(time.RFC3339))
	setNonEmpty(q, "action", action)
	setNonEmpty(q, "user", user)
	if before > 0 {
		q.Set("before", strconv.FormatInt(before, 10))
	}
	q.Set("limit", strconv.Itoa(limit))
	body, err := brokerGetBody("GetAccessLog", withQuery("/access-log", q))
	if err != nil {
		return nil, err
	}
	page, _, err := decodeInto[AccessLogPage]("GetAccessLog", body)
	return page, err
}
