package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	cc "relnet/internal/controlclient"
)

// Enrolment by SSO (stream S): relnet up -login. Signatures
// frozen in run.go; bodies are S's.

// Problem codes of the SSO flows the agent reacts to.
const (
	codeLoginExpired  = "login_expired"
	codeOIDCDisabled  = "oidc_disabled"
	codeLoginDenied   = "login_denied"
	codeNotMember     = "not_member"
	codeTagNotOwned   = "tag_not_owned"
	codeEmailConflict = "user_email_conflict"
)

// interactiveLogin enrolls the machine through SSO: POST
// /v1/register/interactive (Options.Network, Tags, Name), shows the URL and
// code (Deps.OpenURL), polls until the person confirms, then saves the
// state (Owner set) and switches the client to the node key, like a
// registration. Returns the state and the node.
func (a *agent) interactiveLogin(ctx context.Context) (*State, *cc.Node, error) {
	if a.o.Network == "" {
		return nil, nil, errors.New("-login needs -network (the network to join)")
	}
	gen := a.d.KeyGen
	if gen == nil {
		gen = newPrivateKey
	}
	priv, err := gen()
	if err != nil {
		return nil, nil, err
	}
	host, _ := os.Hostname()
	req := cc.InteractiveRegister{
		Network: a.o.Network, Tags: a.o.Tags, Hostname: host, Name: a.o.Name,
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		ListenPort: a.o.ListenPort, Endpoints: a.o.Endpoints,
	}
	a.client.SetToken("") // no credential: the poll token authenticates the result
	var started *cc.InteractiveStarted
	err = a.retry(ctx, "sign in", func() (err error) {
		started, err = a.client.RegisterInteractive(ctx, req)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	a.showLogin(started, "add this machine to network "+a.o.Network)
	res, err := a.pollLogin(ctx, started)
	if isCode(err, codeLoginExpired) {
		return nil, nil, errors.New("the sign-in expired before it was confirmed; run relnet up -login again")
	}
	if err != nil {
		return nil, nil, err
	}
	if res.Register == nil {
		return nil, nil, errors.New("the control server answered the sign-in without a node")
	}
	resp := res.Register
	node := &resp.Node
	st := &State{
		ControlURL: a.o.ControlURL,
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		NodeID:     node.ID,
	}
	if node.Owner != nil {
		st.Owner = *node.Owner
	}
	st.update(node)
	a.st = st
	if err := a.setNodeKey(resp.NodeKey, ""); err != nil {
		// Without the state the node is unusable: do not leave it behind.
		a.client.SetToken(resp.NodeKey)
		lctx, cancel := context.WithTimeout(context.Background(), teardownTime)
		_ = a.client.Leave(lctx)
		cancel()
		a.st = nil
		return nil, nil, err
	}
	a.logf("relnet: signed in as %s; registered as %s (%s)", st.Owner, node.ID, node.Name)
	return st, node, nil
}

// showLogin hands the URL and code of a sign-in to the person.
func (a *agent) showLogin(s *cc.InteractiveStarted, what string) {
	if a.d.OpenURL != nil {
		a.d.OpenURL(s.URL, s.Code)
		return
	}
	a.logf("relnet: to %s, open %s and check that the page shows the code %s (valid until %s)",
		what, s.URL, s.Code, s.ExpiresAt.Local().Format(time.Kitchen))
}

// pollLogin long-polls flow s until it has a result. Network errors and 5xx
// are retried; an API error (403 denied, 410 expired...) is returned.
func (a *agent) pollLogin(ctx context.Context, s *cc.InteractiveStarted) (*cc.InteractiveResult, error) {
	var b backoff
	for {
		rctx, cancel := context.WithTimeout(ctx, pollWait+pollSlack)
		res, err := a.client.PollInteractive(rctx, s.ID, s.PollToken, pollWait)
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var ce *cc.Error
		switch {
		case err == nil && (res.Register != nil || res.Node != nil):
			return res, nil
		case err == nil: // 202: still waiting for the person
			b = backoff{}
			continue
		case errors.As(err, &ce) && ce.Status < 500 && ce.Status != http.StatusTooManyRequests:
			return nil, signInError(err)
		}
		wait := b.next()
		a.logf("relnet: waiting for the sign-in: %v (retrying in %s)", redactErr(err), wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-a.clk.After(wait):
		}
	}
}

// signInError explains a refused sign-in.
func signInError(err error) error {
	switch {
	case isCode(err, codeLoginDenied):
		return fmt.Errorf("the sign-in was refused: %w", err)
	case isCode(err, codeNotMember):
		return fmt.Errorf("this person may not add machines to the network (ask an admin to add you to the ACL's members): %w", err)
	case isCode(err, codeTagNotOwned):
		return fmt.Errorf("this person does not own the requested tags (ACL tag_owners): %w", err)
	case isCode(err, codeEmailConflict):
		return fmt.Errorf("another account uses this email; an admin must resolve it: %w", err)
	}
	return err
}

// reauth signs a person's expired SSO machine in again (POST
// /v1/self/reauth, URL + code, poll) and returns once its key is renewed.
// The node keeps its key, IP and name. A sign-in that expires or is
// refused starts again (the person may be away): it only gives up when ctx
// ends or the server cannot reauthenticate this node at all.
func (a *agent) reauth(ctx context.Context) error {
	// The netmap poll and other calls may all meet key_expired at once;
	// the person should see one sign-in, not several.
	a.reauthMu.Lock()
	defer a.reauthMu.Unlock()
	if _, err := a.client.Self(ctx); err == nil {
		return nil // another caller just did it
	}
	var b backoff
	for {
		started, err := a.client.Reauth(ctx)
		var ce *cc.Error
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err == nil:
			a.showLogin(started, "sign this machine in again (its key expired)")
			_, err = a.pollLogin(ctx, started)
			if err == nil {
				a.logf("relnet: signed in again; this node is back in the network")
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if isCode(err, codeLoginExpired) {
				a.logf("relnet: the sign-in expired before it was confirmed; starting a new one")
				continue
			}
		case errors.As(err, &ce) && (ce.Code == codeOIDCDisabled || ce.Status == http.StatusUnauthorized ||
			(ce.Status == http.StatusForbidden && ce.Code != codeKeyExpired)):
			return fmt.Errorf("this node cannot sign in again: %w", err)
		}
		wait := max(b.next(), keyExpiredMinWait)
		a.logf("relnet: signing in again: %v (retrying in %s)", redactErr(err), wait.Round(time.Second))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-a.clk.After(wait):
		}
	}
}
