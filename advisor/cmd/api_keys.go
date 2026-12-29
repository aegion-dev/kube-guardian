package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	"github.com/spf13/cobra"
)

var (
	apiKeysOutput     string
	apiKeysDays       int
	apiKeysNamespaces []string
	apiKeysClusters   []string
)

var apiKeysCmd = &cobra.Command{
	Use:   "api-keys",
	Short: "Make, list and revoke keys for reading the API from outside the cluster",
	Long: `Manage the keys that let programs outside the cluster read kguardian's API.

They need the chart value broker.apiKeys.enabled, and managing them needs the
broker's admin or apikeys token.

Examples:
  kubectl kguardian api-keys create grafana --expires-in-days 90 --broker-token-file admin-token
  kubectl kguardian api-keys create shop-report --only-namespace shop --only-namespace shop-jobs
  kubectl kguardian api-keys list
  kubectl kguardian api-keys revoke 3`,
}

var apiKeysListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the keys, also revoked and expired ones",
	Args:  cobra.NoArgs,
	RunE: withBroker(func(_ []string) error {
		output, err := parseOutput(apiKeysOutput, "table", "json", "yaml")
		if err != nil {
			return err
		}
		return listAPIKeys(output, time.Now(), os.Stdout, os.Stderr)
	}),
}

var apiKeysCreateCmd = &cobra.Command{
	Use:   "create NAME",
	Short: "Make a key and print it, once",
	Args:  cobra.ExactArgs(1),
	RunE: withBroker(func(args []string) error {
		return createAPIKey(api.NewAPIKey{Name: args[0], ExpiresInDays: apiKeysDays, Namespaces: apiKeysNamespaces, Clusters: apiKeysClusters}, os.Stdout, os.Stderr)
	}),
}

var apiKeysRevokeCmd = &cobra.Command{
	Use:   "revoke ID",
	Short: "End a key at once; list has the ids",
	Args:  cobra.ExactArgs(1),
	RunE: withBroker(func(args []string) error {
		id, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil || id < 1 {
			return fmt.Errorf("%q is not the id of a key: see kubectl kguardian api-keys list", args[0])
		}
		k, err := api.RevokeAPIKey(id)
		if err != nil {
			return apiKeysErr(err)
		}
		_, err = fmt.Fprintf(os.Stdout, "Revoked %s (%s…).\n", cell(k.Name), cell(k.Hint))
		return err
	}),
}

func init() {
	rootCmd.AddCommand(apiKeysCmd)
	apiKeysCmd.AddCommand(apiKeysListCmd, apiKeysCreateCmd, apiKeysRevokeCmd)
	apiKeysListCmd.Flags().StringVarP(&apiKeysOutput, "output", "o", "table", "Output format: table, json or yaml")
	f := apiKeysCreateCmd.Flags()
	f.IntVar(&apiKeysDays, "expires-in-days", 90, "How long it is valid, at most 366 days")
	f.StringArrayVar(&apiKeysNamespaces, "only-namespace", nil, "Limit it to this namespace; repeat for more")
	f.StringArrayVar(&apiKeysClusters, "also-cluster", nil, "Let it read this cluster too, by its id in the chart's frontend.clusters; repeat for more")
}

func withBroker(run func(args []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		closeFn, err := connectBroker(cmd)
		if err != nil {
			return err
		}
		defer closeFn()
		return run(args)
	}
}

func apiKeysErr(err error) error {
	var ae *api.BrokerAuthError
	if errors.As(err, &ae) {
		return errors.New("managing API keys needs the broker's admin or apikeys token (the \"admin\" or \"apikeys\" key of the broker auth Secret), and it was not given or not accepted; pass it with --broker-token-file or set KGUARDIAN_BROKER_TOKEN")
	}
	var nf *api.NotFoundError
	if errors.As(err, &nf) && nf.Message == "" {
		return errors.New("this broker has no API keys: upgrade it")
	}
	return err
}

// createAPIKey prints the key alone on out, so that it can go into a file or
// another command, and the rest on errOut.
func createAPIKey(want api.NewAPIKey, out, errOut io.Writer) error {
	k, key, err := api.CreateAPIKey(want)
	if err != nil {
		return apiKeysErr(err)
	}
	if _, err := fmt.Fprintln(out, key); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(errOut, "Key %d, %s, is valid until %s. It is not stored, so this is the only time it is shown.\n", k.ID, cell(k.Name), apiKeyDay(k.ExpiresAt))
	return nil
}

func apiKeyDay(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return "?"
	}
	return t.UTC().Format("2006-01-02")
}

func listAPIKeys(output string, now time.Time, out, errOut io.Writer) error {
	list, err := api.GetAPIKeys()
	if err != nil {
		return apiKeysErr(err)
	}
	if !list.Enabled {
		_, _ = fmt.Fprintln(errOut, "warning: the broker takes no API keys (broker.apiKeys.enabled): none of these works")
	}
	if output != "table" {
		raw, err := json.Marshal(list)
		if err != nil {
			return err
		}
		return writeRaw(out, raw, output)
	}
	if len(list.Items) == 0 {
		_, err := fmt.Fprintln(out, "No API keys.")
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tNAME\tBEGINS\tNAMESPACES\tALSO IN\tMADE BY (REPORTED)\tLAST USED\tSTATE")
	for _, k := range list.Items {
		ns := "all"
		if k.Namespaces != nil {
			ns = strings.Join(k.Namespaces, ",")
		}
		also := "-"
		if len(k.Clusters) > 0 {
			also = strings.Join(k.Clusters, ",")
		}
		used := "never"
		if k.LastUsedAt != nil {
			used = "?"
			if t, err := time.Parse(time.RFC3339Nano, *k.LastUsedAt); err == nil {
				used = t.UTC().Format("2006-01-02T15:04Z")
			}
		}
		state := "valid until " + apiKeyDay(k.ExpiresAt)
		if k.RevokedAt != nil {
			state = "revoked " + apiKeyDay(*k.RevokedAt)
		} else if t, err := time.Parse(time.RFC3339Nano, k.ExpiresAt); err != nil || !t.After(now) {
			state = "expired " + apiKeyDay(k.ExpiresAt)
		}
		_, _ = fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k.ID, cell(k.Name), cell(k.Hint), cell(ns), cell(also), cell(orDash(&k.CreatedBy)), used, state)
	}
	return w.Flush()
}
