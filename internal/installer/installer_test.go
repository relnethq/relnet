package installer

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFor(t *testing.T) {
	if !strings.Contains(Script(), "\nDEFAULT_CONTROL=''\n") || !strings.Contains(Script(), "\nDEFAULT_VERSION=''\n") {
		t.Fatal("install.sh lost its DEFAULT_CONTROL/DEFAULT_VERSION lines")
	}
	s := For("https://relnet.example.com", "v0.8.0")
	for _, want := range []string{"\nDEFAULT_CONTROL='https://relnet.example.com'\n", "\nDEFAULT_VERSION='v0.8.0'\n"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	if s := For("https://x.example.com", "dev"); !strings.Contains(s, "\nDEFAULT_VERSION=''\n") {
		t.Error("a dev build must not pin the version")
	}
	if s := For("https://x'; rm -rf /", ""); !strings.Contains(s, `DEFAULT_CONTROL='https://x'\''; rm -rf /'`) {
		t.Error("control not quoted")
	}
}

func TestHandler(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler("", "v1.2.3").ServeHTTP(rec, httptest.NewRequest("GET", "http://localhost:7070/install.sh", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "DEFAULT_CONTROL='http://localhost:7070'") {
		t.Fatalf("got %d\n%.300s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type %q", ct)
	}
}
