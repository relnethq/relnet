package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/oidc"
)

// Admin sign-in by SSO (stream S): relnet login opens the
// provider in a browser and receives the result on a loopback port
// (RFC 8252 + PKCE); the short-lived token goes to the user's config.

// savedLogin is what relnet login keeps in <user config>/relnet/login.json
// (mode 0600).
type savedLogin struct {
	API       string    `json:"api"`
	Token     string    `json:"token"`
	Email     string    `json:"email"`
	ExpiresAt time.Time `json:"expires_at"` // zero: none known (-token-stdin)
	// Source is "token" for a token saved with relnet login -token-stdin
	// (created in the web panel): logout forgets it but does not revoke it.
	Source string `json:"source,omitempty"`
}

// configDir is the user's config directory (tests replace it).
var configDir = os.UserConfigDir

func loginPath() (string, error) {
	d, err := configDir()
	if err != nil {
		return "", fmt.Errorf("no user config directory: %w", err)
	}
	return filepath.Join(d, "relnet", "login.json"), nil
}

func loadLogin() (*savedLogin, error) {
	p, err := loginPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var l savedLogin
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return &l, nil
}

func saveLogin(l *savedLogin) (string, error) {
	p, err := loginPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	b, _ := json.MarshalIndent(l, "", "  ")
	tmp, err := os.CreateTemp(filepath.Dir(p), ".login-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return p, os.Rename(tmp.Name(), p)
}

// useSavedLogin gives c the token of relnet login when it has none (no
// -api-token, no RELNET_API_TOKEN) and the saved one is for c's API and
// still valid.
func useSavedLogin(c *cc.Client, now time.Time) {
	if c.Token != "" {
		return
	}
	l, err := loadLogin()
	if err != nil || l == nil || strings.TrimSuffix(l.API, "/") != strings.TrimSuffix(c.BaseURL, "/") ||
		(!l.ExpiresAt.IsZero() && !now.Before(l.ExpiresAt)) {
		return
	}
	c.Token = l.Token
}

// relnet login [-api URL] [-no-browser] | -token-stdin
func runLogin(args []string) {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	noBrowser := fs.Bool("no-browser", false, "only print the URL to open")
	tokenStdin := fs.Bool("token-stdin", false, "instead of SSO, save an API token read from stdin (create one in the web panel: Settings, API tokens)")
	if pos := parseInterleaved(fs, args); len(pos) > 0 {
		fail(errors.New("usage: relnet login [-api URL] [-no-browser] | [-api URL] -token-stdin"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *tokenStdin {
		l, err := tokenLogin(ctx, c.BaseURL, os.Stdin, stdinIsTerminal(), os.Stderr)
		if err != nil {
			fail(err)
		}
		p, err := saveLogin(l)
		if err != nil {
			fail(fmt.Errorf("save the token: %w", err))
		}
		if *asJSON {
			printJSON(struct {
				API   string `json:"api"`
				Email string `json:"email,omitempty"`
				Saved string `json:"saved"`
			}{l.API, l.Email, p})
			return
		}
		fmt.Printf("API token for %s saved in %s; relnet commands use it from now on\n", l.API, p)
		return
	}
	open := openBrowser
	if *noBrowser {
		open = nil
	}
	tok, err := login(ctx, c, open, os.Stderr)
	if err != nil {
		fail(explainLoginError(err, c.BaseURL))
	}
	p, err := saveLogin(&savedLogin{API: c.BaseURL, Token: tok.Token, Email: tok.User.Email, ExpiresAt: tok.ExpiresAt})
	if err != nil {
		fail(fmt.Errorf("save the token: %w", err))
	}
	if *asJSON {
		printJSON(struct {
			User      cc.User   `json:"user"`
			ExpiresAt time.Time `json:"expires_at"`
			Saved     string    `json:"saved"`
		}{tok.User, tok.ExpiresAt, p})
		return
	}
	fmt.Printf("signed in as %s (server admin) until %s; token saved in %s\n",
		tok.User.Email, tok.ExpiresAt.Local().Format(time.RFC1123), p)
}

// tokensPage is where the web panel creates API tokens.
func tokensPage(api string) string { return strings.TrimSuffix(api, "/") + "/#/tokens" }

// explainLoginError turns oidc_disabled (a server with local accounts and
// no SSO) into the way to use the CLI there: an API token from the panel.
func explainLoginError(err error, api string) error {
	var e *cc.Error
	if !errors.As(err, &e) || e.Code != "oidc_disabled" {
		return err
	}
	return fmt.Errorf(`this server has no single sign-on (oidc_disabled), so relnet login cannot sign you in with a browser.
Use an API token instead:
  1. In the web panel open Settings, API tokens (%s) and create a token.
  2. Save it for the CLI; it is read from stdin, so it stays out of argv and your shell history:
       relnet login -api %s -token-stdin
     (or set RELNET_API_TOKEN for one shell)`, tokensPage(api), strings.TrimSuffix(api, "/"))
}

// tokenLogin reads an API token from in (its first line; tty: asks for it
// on out first), checks it against the server and returns what to save.
func tokenLogin(ctx context.Context, api string, in io.Reader, tty bool, out io.Writer) (*savedLogin, error) {
	if tty {
		fmt.Fprintf(out, "Paste an API token (create one at %s) and press Enter: ", tokensPage(api))
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	tok := strings.TrimSpace(line)
	if tok == "" {
		return nil, errors.New("no token on stdin (relnet login -token-stdin < file, or paste it)")
	}
	w, err := (&cc.Client{BaseURL: api, Token: tok}).Whoami(ctx)
	if err != nil {
		var e *cc.Error
		if errors.As(err, &e) && e.Status == http.StatusUnauthorized {
			return nil, fmt.Errorf("the server refused the token (revoked, expired or not from %s): %w", api, err)
		}
		return nil, err
	}
	l := &savedLogin{API: api, Token: tok, Source: "token"}
	if w.User != nil {
		l.Email = w.User.Email
	}
	return l, nil
}

// login runs the admin sign-in: it listens on a loopback port, starts the
// sign-in with that redirect and a PKCE challenge, has the browser open
// the URL (open nil: only printed to out), waits for the redirect with the
// right state and trades its code and the verifier for the token.
func login(ctx context.Context, c *cc.Client, open func(string) error, out io.Writer) (*cc.LoginTokenResult, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)
	verifier, challenge := oidc.NewPKCE()
	state := oidc.RandomString(16)
	started, err := c.StartLogin(ctx, cc.LoginStart{RedirectURI: redirect, CodeChallenge: challenge, State: state})
	if err != nil {
		return nil, err
	}
	codes := make(chan string, 1)
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			if r.URL.Path != "/callback" {
				http.NotFound(w, r)
				return
			}
			if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 || q.Get("code") == "" {
				http.Error(w, "This is not the sign-in relnet login started.", http.StatusBadRequest)
				return
			}
			select {
			case codes <- q.Get("code"):
				_, _ = io.WriteString(w, "Signed in to relnet. You can close this tab.\n")
			default:
				http.Error(w, "Already signed in.", http.StatusConflict)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	fmt.Fprintf(out, "To sign in, open:\n\n  %s\n\n", started.URL)
	if open != nil {
		if err := open(started.URL); err != nil {
			fmt.Fprintf(out, "(could not open a browser: %v)\n", err)
		}
	}
	wait, cancel := context.WithDeadline(ctx, started.ExpiresAt)
	defer cancel()
	var code string
	select {
	case code = <-codes:
	case <-wait.Done():
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("the sign-in expired; run relnet login again")
	}
	return c.FinishLogin(ctx, started.ID, cc.LoginToken{Code: code, PKCEVerifier: verifier})
}

// openBrowser opens u in the desktop's browser.
func openBrowser(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// relnet logout: revokes the saved token (best effort) and forgets it.
func runLogout(args []string) {
	fs := flag.NewFlagSet("logout", flag.ExitOnError)
	if pos := parseInterleaved(fs, args); len(pos) > 0 {
		fail(errors.New("usage: relnet logout"))
	}
	if err := logout(context.Background()); err != nil {
		fail(err)
	}
}

func logout(ctx context.Context) error {
	l, err := loadLogin()
	if err != nil {
		return err
	}
	if l == nil {
		fmt.Println("not signed in")
		return nil
	}
	c := &cc.Client{BaseURL: strings.TrimSuffix(l.API, "/"), Token: l.Token}
	if l.Source == "token" {
		// Not ours to revoke: the panel created it, other places may use it.
		fmt.Fprintf(os.Stderr, "the API token stays valid; revoke it in the web panel (%s) if it is no longer needed\n", tokensPage(l.API))
	} else if w, err := c.Whoami(ctx); err == nil {
		if _, err := c.Do(ctx, "DELETE", "/v1/api-tokens/"+url.PathEscape(w.TokenID), nil, nil, nil); err != nil {
			fmt.Fprintf(os.Stderr, "could not revoke the token (it expires on its own at %s): %v\n", l.ExpiresAt.Local().Format(time.RFC1123), err)
		}
	}
	p, _ := loginPath()
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Printf("signed out of %s (%s)\n", l.API, l.Email)
	return nil
}

// relnet whoami [-api URL] [-json]
func runWhoami(args []string) {
	fs := flag.NewFlagSet("whoami", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	if pos := parseInterleaved(fs, args); len(pos) > 0 {
		fail(errors.New("usage: relnet whoami"))
	}
	w, err := c.Whoami(context.Background())
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(w)
		return
	}
	fmt.Println(describeWhoami(w))
}

func describeWhoami(w *cc.Whoami) string {
	scope := "server-wide"
	if w.NetworkID != nil {
		scope = "network " + *w.NetworkID
	}
	s := fmt.Sprintf("token %s (%s)", w.TokenID, scope)
	if w.User != nil {
		s += fmt.Sprintf(", signed in as user:%s (%s)", w.User.Email, w.User.Issuer)
	}
	if w.Subject != nil {
		s += ", only asks for access as " + *w.Subject
	}
	return s
}
