package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Confirmation of destructive CLI commands (M6, K3, Q14): the summary of
// what goes is always printed; then -yes goes ahead, a terminal is asked
// (y/N, or typing a name), and without a terminal nothing happens and the
// error carries the summary.

// prompt is where a confirmation is asked: in and out are the terminal
// (stdin/stderr); tty says whether in is one.
type prompt struct {
	in  io.Reader
	out io.Writer
	tty bool
}

func stdPrompt() prompt {
	return prompt{in: os.Stdin, out: os.Stderr, tty: stdinIsTerminal()}
}

// errNotConfirmed: the person said no (or typed something else).
var errNotConfirmed = errors.New("not confirmed: nothing deleted")

// confirmYN prints summary and asks question [y/N].
func (p prompt) confirmYN(summary, question string, yes bool) error {
	return p.confirm(summary, question+" [y/N] ", yes, func(a string) bool {
		return strings.EqualFold(a, "y") || strings.EqualFold(a, "yes")
	})
}

// confirmName prints summary and asks to type name exactly.
func (p prompt) confirmName(summary, what, name string, yes bool) error {
	return p.confirm(summary, fmt.Sprintf("type the %s name (%s) to confirm: ", what, name), yes, func(a string) bool {
		return a == name
	})
}

func (p prompt) confirm(summary, question string, yes bool, ok func(answer string) bool) error {
	if yes {
		fmt.Fprint(p.out, summary)
		return nil
	}
	if !p.tty {
		return fmt.Errorf("stdin is not a terminal: nothing deleted; run again with -yes to delete:\n%s", strings.TrimRight(summary, "\n"))
	}
	fmt.Fprint(p.out, summary)
	fmt.Fprint(p.out, question)
	answer, err := bufio.NewReader(p.in).ReadString('\n')
	if err != nil && answer == "" {
		// /dev/null passes for a terminal (a character device).
		fmt.Fprintln(p.out)
		return errors.New("no answer on stdin: nothing deleted (run again with -yes without a terminal)")
	}
	if !ok(strings.TrimSpace(answer)) {
		return errNotConfirmed
	}
	return nil
}
