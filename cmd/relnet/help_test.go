package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

// U8/U9: help exits 0 on stdout; unknown commands and missing ones exit 2
// on stderr, saying so; relnet <group> -h lists the group's commands.
func TestCommandHelp(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		code     int
		done     bool
		out, err string
	}{
		{nil, 2, true, "", "Control server:"},
		{[]string{"-h"}, 0, true, "Control server:", ""},
		{[]string{"--help"}, 0, true, "Control server:", ""},
		{[]string{"help"}, 0, true, "Control server:", ""},
		{[]string{"help", "token"}, 0, true, "relnet token <command>", ""},
		{[]string{"help", "dns", "upstream"}, 0, true, "relnet dns upstream <command>", ""},
		{[]string{"foo"}, 2, true, "", `unknown command "foo"`},
		{[]string{"token", "-h"}, 0, true, "  rotate", ""},
		{[]string{"release", "--help"}, 0, true, "  status", ""},
		{[]string{"release", "install-script"}, 0, false, "", ""}, // scripts/release.sh
		{[]string{"webhook", "-h"}, 0, true, "  deliveries", ""},
		{[]string{"dns", "-h"}, 0, true, "  upstream", ""},
		{[]string{"dns", "upstream", "-h"}, 0, true, "relnet dns upstream <command>", ""},
		{[]string{"nodes", "help"}, 0, true, "  disable", ""},
		{[]string{"service", "-h"}, 0, true, "  install", ""},
		{[]string{"token"}, 2, true, "", "relnet token: missing command"},
		{[]string{"nodes", "frob"}, 2, true, "", `relnet nodes: unknown command "frob"`},
		{[]string{"dns", "upstream", "frob"}, 2, true, "", `relnet dns upstream: unknown command "frob"`},
		// Run by main: leaves (their own -h is the flag package's), and
		// commands that are not groups.
		{[]string{"token", "rotate", "-h"}, 0, false, "", ""},
		{[]string{"dns", "upstream", "list"}, 0, false, "", ""},
		{[]string{"up", "-h"}, 0, false, "", ""},
		{[]string{"server"}, 0, false, "", ""},
		{[]string{"control", "-h"}, 0, false, "", ""},
		{[]string{"--version"}, 0, false, "", ""},
	} {
		var out, errb bytes.Buffer
		code, done := checkCommand(tc.args, &out, &errb)
		if code != tc.code || done != tc.done || !strings.Contains(out.String(), tc.out) || !strings.Contains(errb.String(), tc.err) ||
			(tc.out == "" && out.Len() > 0) || (tc.err == "" && errb.Len() > 0) {
			t.Errorf("%q: exit %d done %v\nstdout %q\nstderr %q", tc.args, code, done, out.String(), errb.String())
		}
	}
}

// knownCommands is exactly what main's switch dispatches.
func TestKnownCommandsMatchMain(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "main" {
			continue
		}
		for _, st := range fn.Body.List {
			sw, ok := st.(*ast.SwitchStmt)
			if !ok {
				continue
			}
			for _, cl := range sw.Body.List {
				for _, e := range cl.(*ast.CaseClause).List {
					if lit, ok := e.(*ast.BasicLit); ok {
						s, _ := strconv.Unquote(lit.Value)
						cases[s] = true
					}
				}
			}
		}
	}
	if len(cases) != len(knownCommands) {
		t.Errorf("main dispatches %d commands, knownCommands has %d", len(cases), len(knownCommands))
	}
	for c := range cases {
		if !knownCommands[c] {
			t.Errorf("%q missing from knownCommands", c)
		}
	}
	for g := range groups {
		if !knownCommands[strings.Fields(g)[0]] {
			t.Errorf("group %q is not a command", g)
		}
	}
}
