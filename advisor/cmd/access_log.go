package cmd

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	"github.com/spf13/cobra"
)

var (
	accessLogSince  time.Duration
	accessLogAction string
	accessLogUser   string
	accessLogLimit  int
	accessLogOutput string
)

const accessLogPageSize = 1000

var accessLogCmd = &cobra.Command{
	Use:   "access-log",
	Short: "Show who viewed or exported a report, changed something, or was refused",
	Long: `Show the broker's access log, newest first. It is off unless the chart value
broker.accessLog.enabled is true, and reading it needs the broker's admin or audit token.

The token is what the broker checked. The user is what the frontend reported
from SSO: anyone who holds a broker token can send any name.

Examples:
  kubectl kguardian access-log --broker-token-file admin-token
  kubectl kguardian access-log --since 720h --action export -o csv`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		output, err := parseOutput(accessLogOutput, "table", "json", "yaml", "csv")
		if err != nil {
			return err
		}
		if accessLogSince <= 0 {
			return errors.New("--since must be more than 0, such as 24h")
		}
		if accessLogLimit < 1 {
			return errors.New("--limit must be at least 1")
		}
		closeFn, err := connectBroker(cmd)
		if err != nil {
			return err
		}
		defer closeFn()
		return accessLog(time.Now().Add(-accessLogSince), strings.ToLower(accessLogAction), accessLogUser, accessLogLimit, output, os.Stdout, os.Stderr)
	},
}

func init() {
	rootCmd.AddCommand(accessLogCmd)
	f := accessLogCmd.Flags()
	f.DurationVar(&accessLogSince, "since", 24*time.Hour, "How far back to look, such as 24h or 720h")
	f.StringVar(&accessLogAction, "action", "", "Only view, export, change, refused or lost")
	f.StringVar(&accessLogUser, "user", "", "Only this user, exactly as reported")
	f.IntVar(&accessLogLimit, "limit", 1000, "Show at most this many entries")
	f.StringVarP(&accessLogOutput, "output", "o", "table", "Output format: table, json, yaml or csv")
}

func accessLog(since time.Time, action, user string, limit int, output string, out, errOut io.Writer) error {
	all := api.AccessLogPage{Items: []api.AccessEntry{}}
	var before int64
	for {
		p, err := api.GetAccessLog(since, action, user, before, min(accessLogPageSize, limit-len(all.Items)))
		if err != nil {
			if errors.Is(err, api.ErrNotFound) {
				return errors.New("this broker keeps no access log: upgrade it")
			}
			var ae *api.BrokerAuthError
			if errors.As(err, &ae) {
				return errors.New("reading the access log needs the broker's admin or audit token (the \"admin\" or \"audit\" key of the broker auth Secret), and it was not given or not accepted, or broker auth is off; pass it with --broker-token-file or set KGUARDIAN_BROKER_TOKEN")
			}
			return fmt.Errorf("reading the access log: %w", err)
		}
		if before == 0 {
			all.Enabled, all.KeptDays, all.Lost = p.Enabled, p.KeptDays, p.Lost
		}
		all.NextBefore = p.NextBefore
		all.Items = append(all.Items, p.Items...)
		if p.NextBefore == nil || len(all.Items) >= limit {
			break
		}
		before = *p.NextBefore
	}
	// The broker's order is when each entry began, to within a few seconds.
	at := func(e api.AccessEntry) time.Time {
		t, _ := time.Parse(time.RFC3339Nano, e.LastAt)
		return t
	}
	sort.SliceStable(all.Items, func(i, j int) bool { return at(all.Items[i]).After(at(all.Items[j])) })
	if !all.Enabled {
		_, _ = fmt.Fprintln(errOut, "warning: the access log is off (broker.accessLog.enabled): nothing new is recorded")
	}
	if all.NextBefore != nil {
		_, _ = fmt.Fprintf(errOut, "warning: there may be more: showing the newest %d, raise --limit\n", len(all.Items))
	}
	if all.Lost > 0 {
		_, _ = fmt.Fprintf(errOut, "warning: the log had no room for %d requests in that time; --action lost shows whose, where known\n", all.Lost)
	}
	switch output {
	case "json", "yaml":
		raw, err := json.Marshal(all)
		if err != nil {
			return err
		}
		return writeRaw(out, raw, output)
	case "csv":
		w := csv.NewWriter(out)
		_ = w.Write([]string{"first_at", "last_at", "count", "action", "method", "target", "status", "token", "reported_user", "client"})
		for _, e := range all.Items {
			_ = w.Write([]string{csvCell(e.FirstAt), csvCell(e.LastAt), strconv.FormatInt(e.Count, 10), csvCell(e.Action), csvCell(e.Method), csvCell(accessTarget(e)), strconv.Itoa(e.Status), csvCell(e.Credential), csvCell(e.ReportedUser), csvCell(e.Client)})
		}
		w.Flush()
		return w.Error()
	}
	if len(all.Items) == 0 {
		_, err := fmt.Fprintln(out, "No entries in that time.")
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "LAST AT\tACTION\tTIMES\tTOKEN\tUSER (REPORTED)\tCLIENT\tSTATUS\tWHAT")
	for _, e := range all.Items {
		what := strings.TrimSpace(e.Method + " " + accessTarget(e))
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\t%d\t%s\n", at(e).UTC().Format("2006-01-02T15:04:05Z"), cell(e.Action), e.Count, cell(e.Credential), cell(orDash(&e.ReportedUser)), cell(orDash(&e.Client)), e.Status, cell(orDash(&what)))
	}
	return w.Flush()
}

// accessTarget is the path asked for. The broker keeps only the route's
// pattern for a caller without a valid token.
func accessTarget(e api.AccessEntry) string {
	if e.Target == "" {
		return e.Route
	}
	return e.Target
}
