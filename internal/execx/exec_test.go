package execx

import (
	"context"
	"strings"
	"testing"
)

func TestRunNoShell(t *testing.T) {
	// A shell metacharacter in argv is passed literally.
	out, err := New().Run(context.Background(), "echo", "a;", "$(id)")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != "a; $(id)" {
		t.Fatalf("got %q", got)
	}
}

func TestRunInputStdin(t *testing.T) {
	out, err := New().RunInput(context.Background(), []byte("secret\n"), "cat")
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "secret\n" {
		t.Fatalf("got %q", out)
	}
}

func TestRunErrorIncludesOutput(t *testing.T) {
	_, err := New().Run(context.Background(), "ls", "/definitely/not/here")
	if err == nil || !strings.Contains(err.Error(), "ls /definitely/not/here") {
		t.Fatalf("got %v", err)
	}
}

func TestCheckIfname(t *testing.T) {
	for _, ok := range []string{"relnet0", "utun7", "wg-mesh", "a.b_c"} {
		if err := CheckIfname(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-x", "..", ".", "a b", "a/b", "a;b", "0123456789abcdef", "é"} {
		if CheckIfname(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
