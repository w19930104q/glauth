package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/glauth/glauth/v2/internal/audit"
)

// runAuditQuery implements the offline incident query command:
//
//	glauth audit-query --file auth-audit.jsonl --account alice \
//	  --start 2026-12-10 --end 2026-12-11 --reason invalid_password
func runAuditQuery(args []string) int {
	fs := flag.NewFlagSet("audit-query", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	file := fs.String("file", "glauth-auth-audit.jsonl", "Audit JSONL file path")
	account := fs.String("account", "", "Exact account or bind DN")
	accountContains := fs.String("account-contains", "", "Substring match on account or bind DN")
	source := fs.String("source", "", "Exact source IP")
	start := fs.String("start", "", "Start time (RFC3339 or YYYY-MM-DD, inclusive)")
	end := fs.String("end", "", "End time (RFC3339 or YYYY-MM-DD, inclusive day)")
	reason := fs.String("reason", "", "Failure reason category")
	backend := fs.String("backend", "", "Backend type")
	success := fs.String("success", "", "Filter by success: true or false")
	limit := fs.Int("limit", 100, "Maximum rows to display after ordering; 0 means all")
	order := fs.String("order", "desc", "Sort order: desc (newest first) or asc")
	format := fs.String("format", "table", "Output format: table or json")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	filter := audit.Filter{
		Account:         *account,
		AccountContains: *accountContains,
		Source:          *source,
		ReasonCategory:  *reason,
		Backend:         *backend,
	}
	if *start != "" {
		parsed, err := audit.ParseQueryTime(*start, false)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --start: %v\n", err)
			return 2
		}
		filter.Start = parsed
	}
	if *end != "" {
		parsed, err := audit.ParseQueryTime(*end, true)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --end: %v\n", err)
			return 2
		}
		filter.End = parsed
	}
	if *success != "" {
		ok, err := parseBoolFlag(*success)
		if err != nil {
			fmt.Fprintln(os.Stderr, "invalid --success: must be true or false")
			return 2
		}
		filter.Success = &ok
	}

	events, err := audit.QueryFile(*file, filter)
	if err != nil {
		fmt.Fprintf(os.Stderr, "query audit log: %v\n", err)
		return 1
	}

	if *order == "asc" {
		// QueryFile already returns chronological order.
	} else if *order == "desc" {
		for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
			events[i], events[j] = events[j], events[i]
		}
	} else {
		fmt.Fprintln(os.Stderr, "invalid --order: must be desc or asc")
		return 2
	}
	if *limit > 0 && len(events) > *limit {
		events = events[:*limit]
	}

	switch *format {
	case "json":
		if events == nil {
			events = []audit.Event{}
		}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(events); err != nil {
			fmt.Fprintf(os.Stderr, "encode audit events: %v\n", err)
			return 1
		}
	case "table":
		printAuditTable(events)
	default:
		fmt.Fprintln(os.Stderr, "invalid --format: must be table or json")
		return 2
	}
	return 0
}

func parseBoolFlag(value string) (bool, error) {
	switch value {
	case "true", "1", "yes", "TRUE", "True":
		return true, nil
	case "false", "0", "no", "FALSE", "False":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean %q", value)
	}
}

func printAuditTable(events []audit.Event) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TIME\tACCOUNT\tSOURCE\tRESULT\tREASON")
	for _, event := range events {
		result := "FAILURE"
		reason := event.ReasonCategory
		if event.Success {
			result = "SUCCESS"
			reason = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			event.Time.Local().Format("2006-01-02 15:04:05 -07:00"),
			event.Account,
			event.Source,
			result,
			reason,
		)
	}
	_ = w.Flush()
	fmt.Printf("%d event(s)\n", len(events))
}
