package main

import (
	"flag"
	"strings"
	"testing"
)

// -h must not print a token taken from the environment as the default.
func TestHelpDoesNotPrintTheToken(t *testing.T) {
	const secret = "rlt_very_secret"
	t.Setenv("RELNET_API_TOKEN", secret)
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	var out strings.Builder
	fs.SetOutput(&out)
	c, _ := apiFlags(fs)
	fs.PrintDefaults()
	if strings.Contains(out.String(), secret) || !strings.Contains(out.String(), "api-token") {
		t.Fatalf("help:\n%s", out.String())
	}
	if err := fs.Parse(nil); err != nil || c.Token != secret {
		t.Fatalf("token %q, %v: want the one of the environment", c.Token, err)
	}
	if err := fs.Parse([]string{"-api-token", "other"}); err != nil || c.Token != "other" {
		t.Fatalf("token %q, %v: want the one of the flag", c.Token, err)
	}
}
