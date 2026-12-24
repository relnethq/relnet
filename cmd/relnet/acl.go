package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"relnet/internal/acl"
	cc "relnet/internal/controlclient"
)

// relnet acl get|set -f|validate -f|versions|rollback <v> (stream A).
func runACL(args []string) {
	if len(args) == 0 {
		fmt.Print(usage)
		os.Exit(2)
	}
	switch args[0] {
	case "get":
		runACLGet(args[1:])
	case "set":
		runACLSet(args[1:])
	case "validate":
		runACLValidate(args[1:])
	case "versions":
		runACLVersions(args[1:])
	case "rollback":
		runACLRollback(args[1:])
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

func aclFlags(name string) (*flag.FlagSet, *cc.Client, *bool, *string) {
	fs := flag.NewFlagSet("acl "+name, flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	return fs, c, asJSON, network
}

// readACLFile reads FILE ("-" = stdin) and strips comments and trailing
// commas: the API takes strict JSON.
func readACLFile(path string) []byte {
	if path == "" {
		fail(errors.New("-f FILE is required (- for stdin)"))
	}
	var (
		b   []byte
		err error
	)
	if path == "-" {
		b, err = io.ReadAll(os.Stdin)
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		fail(err)
	}
	if b, err = acl.StripComments(b); err != nil {
		fail(fmt.Errorf("%s: %w", path, err))
	}
	return b
}

// runACLGet prints the document in force (stdout) and its version (stderr).
func runACLGet(args []string) {
	fs, c, asJSON, network := aclFlags("get")
	parseInterleaved(fs, args)
	requireNetwork(c, network)
	a, err := c.GetACL(context.Background(), *network)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(a)
		return
	}
	if a.Version == 0 {
		fmt.Fprintln(os.Stderr, "no ACL (version 0)")
	} else {
		fmt.Fprintf(os.Stderr, "version %d by %s at %s\n", a.Version, a.Author, timeOr(a.CreatedAt))
	}
	printWarnings(a.Warnings)
	var out bytes.Buffer
	if err := json.Indent(&out, a.Document, "", "  "); err != nil {
		fail(err)
	}
	fmt.Println(out.String())
}

// printValidation prints errors, tests, the diff and isolated nodes, and
// reports whether the document is valid.
func printValidation(v *cc.ACLValidation, doc []byte) bool {
	var d acl.Doc
	_ = json.Unmarshal(doc, &d) // only to name the tests
	for _, e := range v.Errors {
		path := e.Path
		if path == "" {
			path = "document"
		}
		fmt.Printf("error  %s: %s\n", path, e.Message)
	}
	failed := 0
	for _, t := range v.Tests {
		if t.Passed {
			continue
		}
		failed++
		what := fmt.Sprintf("tests[%d]", t.Index)
		if t.Index < len(d.Tests) {
			tt := d.Tests[t.Index]
			what += fmt.Sprintf(" %s → %s:%d expect %s", tt.From, tt.To, tt.Port, tt.Expect)
		}
		fmt.Printf("FAIL   %s, got %s\n", what, t.Got)
	}
	if len(v.Tests) > 0 {
		fmt.Printf("tests: %d passed, %d failed\n", len(v.Tests)-failed, failed)
	}
	pair := func(sign string, p cc.ACLPair) {
		ports := joinInts(p.Ports)
		if p.All {
			ports = "all ports"
		}
		fmt.Printf("%s %s → %s: %s\n", sign, p.From, p.To, ports)
	}
	if len(v.Diff.Added)+len(v.Diff.Removed) > 0 {
		fmt.Println("changes for live nodes:")
		for _, p := range v.Diff.Added {
			pair("  +", p)
		}
		for _, p := range v.Diff.Removed {
			pair("  -", p)
		}
	} else if len(v.Errors) == 0 {
		fmt.Println("no change for live nodes")
	}
	if len(v.IsolatedNodes) > 0 {
		fmt.Printf("isolated (no peer at all): %s\n", strings.Join(v.IsolatedNodes, ", "))
	}
	// M5.1: who stops being a member, and the nodes applying it disables.
	printNodesToDisable(os.Stdout, v.NodesToDisable)
	for _, w := range v.Warnings {
		fmt.Printf("warning (%s): %s\n", w.Code, w.Message)
	}
	return v.Valid
}

func runACLValidate(args []string) {
	fs, c, asJSON, network := aclFlags("validate")
	file := fs.String("f", "", "ACL file (- for stdin); // and /* */ comments and trailing commas allowed")
	parseInterleaved(fs, args)
	requireNetwork(c, network)
	doc := readACLFile(*file)
	v, err := c.ValidateACL(context.Background(), *network, doc)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(v)
	} else {
		printValidation(v, doc)
	}
	if !v.Valid {
		os.Exit(1)
	}
}

// runACLSet validates FILE against the network, shows what changes and,
// with -yes (or a "y" at the prompt), applies it with If-Match on the
// version it validated against, so a concurrent change is not lost. M5.1:
// when it takes people with nodes out of members, the prompt says how
// many nodes it disables and the change is applied with
// ?disable_nodes=true (withDisableConfirm).
func runACLSet(args []string) {
	fs, c, asJSON, network := aclFlags("set")
	file := fs.String("f", "", "ACL file (- for stdin); // and /* */ comments and trailing commas allowed")
	yes := fs.Bool("yes", false, "apply without asking")
	parseInterleaved(fs, args)
	requireNetwork(c, network)
	doc := readACLFile(*file)
	ctx := context.Background()
	cur, err := c.GetACL(ctx, *network)
	if err != nil {
		fail(err)
	}
	v, err := c.ValidateACL(ctx, *network, doc)
	if err != nil {
		fail(err)
	}
	if !*asJSON || !v.Valid {
		if !printValidation(v, doc) {
			fail(errors.New("not applied: the document is invalid or its tests fail"))
		}
	}
	question := fmt.Sprintf("apply as version %d of %s?", cur.Version+1, *network)
	if n := countNodes(v.NodesToDisable); n > 0 {
		question = fmt.Sprintf("apply as version %d of %s and disable %d node(s)?", cur.Version+1, *network, n)
	}
	if !*yes && !confirm(*file, question) {
		fail(errors.New("not applied (run again with -yes to apply)"))
	}
	var a cc.ACL
	err = withDisableConfirm(os.Stderr, *yes, nodeIDs(v.NodesToDisable), ttyAsk(*file), func(disable bool) error {
		path := "/v1/networks/" + url.PathEscape(*network) + "/acl"
		if disable {
			path += "?disable_nodes=true"
		}
		_, _, err := c.DoHeader(ctx, "PUT", path, json.RawMessage(doc), &a,
			http.Header{"If-Match": {`"v` + strconv.FormatInt(cur.Version, 10) + `"`}})
		return err
	})
	var ae *cc.Error
	if errors.As(err, &ae) && ae.Code == "precondition_failed" {
		fail(fmt.Errorf("the ACL changed while you were looking (it is no longer version %d); validate again", cur.Version))
	}
	if err != nil {
		if ae != nil && ae.Validation != nil {
			printValidation(ae.Validation, doc)
		}
		fail(err)
	}
	if *asJSON {
		printJSON(a)
		return
	}
	// The warnings were printed with the validation (printValidation).
	if a.Version == cur.Version {
		fmt.Fprintf(os.Stderr, "unchanged: identical to version %d\n", a.Version)
		return
	}
	fmt.Fprintf(os.Stderr, "ACL version %d applied to %s\n", a.Version, *network)
}

// confirm asks on the terminal; without one (or when the document came on
// stdin) it is a no.
func confirm(file, question string) bool {
	if file == "-" {
		return false
	}
	if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	fmt.Fprintf(os.Stderr, "%s [y/N] ", question)
	var answer string
	_, _ = fmt.Fscanln(os.Stdin, &answer)
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
}

func runACLVersions(args []string) {
	fs, c, asJSON, network := aclFlags("versions")
	parseInterleaved(fs, args)
	requireNetwork(c, network)
	vs, err := c.ACLVersions(context.Background(), *network)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(vs)
		return
	}
	cur, err := c.GetACL(context.Background(), *network)
	if err != nil {
		fail(err)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VERSION\tAUTHOR\tCREATED\tRULES\tTESTS\t")
	for _, a := range vs {
		var d acl.Doc
		_ = json.Unmarshal(a.Document, &d)
		mark := ""
		if a.Version == cur.Version {
			mark = " (current)"
		}
		created := "-"
		if a.CreatedAt != nil {
			created = a.CreatedAt.Local().Format(time.DateTime)
		}
		fmt.Fprintf(tw, "%d%s\t%s\t%s\t%d\t%d\t\n", a.Version, mark, a.Author, created, len(d.Rules), len(d.Tests))
	}
	tw.Flush()
}

// runACLRollback applies the document of an older version as a new one.
// M5.1: if that takes people with nodes out of members, it lists them and
// asks (-yes: doesn't) before disabling their nodes.
func runACLRollback(args []string) {
	fs, c, asJSON, network := aclFlags("rollback")
	yes := fs.Bool("yes", false, "also disable the nodes of people it takes out of members, without asking")
	pos := parseInterleaved(fs, args)
	requireNetwork(c, network)
	if len(pos) != 1 {
		fail(errors.New("usage: relnet acl rollback -network NET [-yes] <version>"))
	}
	v, err := strconv.ParseInt(pos[0], 10, 64)
	if err != nil || v < 1 {
		fail(fmt.Errorf("invalid version %q", pos[0]))
	}
	var a *cc.ACL
	err = withDisableConfirm(os.Stderr, *yes, nil, ttyAsk(""), func(disable bool) error {
		var err error
		a, err = c.RollbackACLWith(context.Background(), *network, v, disable)
		return err
	})
	var ae *cc.Error
	if errors.As(err, &ae) && ae.Validation != nil {
		printValidation(ae.Validation, nil)
	}
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(a)
		return
	}
	printWarnings(a.Warnings)
	fmt.Fprintf(os.Stderr, "ACL version %d (the document of version %d) applied to %s\n", a.Version, v, *network)
}
