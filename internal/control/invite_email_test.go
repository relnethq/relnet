package control_test

import (
	"context"
	"testing"

	cc "relnet/internal/controlclient"
)

// 1.1 (S1): an admin's open invitation let the invited person pick an email
// that an access grant names, and so inherit the grant.
func TestInvite_OpenCannotSquatNamedEmail(t *testing.T) {
	e, admin := rolesEnv(t)
	ctx := context.Background()
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	if _, err := e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "user:ceo@example.com", Target: "node:db", Ports: []int{22}}); err != nil {
		t.Fatal(err)
	}
	var inv inviteOut
	admin.want(201, "POST", "/v1/networks/lab/invites", nil, &inv)
	guest := e.browser()
	guest.wantCode(409, "user_email_named", "POST", "/v1/invites/accept",
		map[string]string{"secret": inv.Secret, "email": "ceo@example.com", "password": "guest password"})
	guest.wantCode(401, "unauthorized", "GET", "/v1/me/access", nil)
}

// 1.1: an invitation for an email lets in only that email; the invited
// person cannot change it.
func TestInvite_FixedEmail(t *testing.T) {
	e, admin := rolesEnv(t)
	admin.wantCode(422, "validation_failed", "POST", "/v1/networks/lab/invites", map[string]string{"email": "not an email"})

	var inv struct {
		inviteOut
		Email *string `json:"email"`
	}
	admin.want(201, "POST", "/v1/networks/lab/invites", map[string]string{"email": " Bob@Example.com "}, &inv)
	if inv.Email == nil || *inv.Email != "bob@example.com" {
		t.Fatalf("invite email %v", inv.Email)
	}
	var look struct {
		Email *string `json:"email"`
	}
	e.browser().want(200, "POST", "/v1/invites/lookup", map[string]string{"secret": inv.Secret}, &look)
	if look.Email == nil || *look.Email != "bob@example.com" {
		t.Fatalf("lookup email %v", look.Email)
	}

	e.browser().wantCode(409, "invite_email_mismatch", "POST", "/v1/invites/accept",
		map[string]string{"secret": inv.Secret, "email": "ceo@example.com", "password": "guest password"})
	// Without an email the invitation's is used (and it was not consumed).
	var out sessionOut
	e.browser().want(201, "POST", "/v1/invites/accept",
		map[string]string{"secret": inv.Secret, "password": "guest password"}, &out)
	if out.User.Email != "bob@example.com" {
		t.Fatalf("joined as %q", out.User.Email)
	}

	// The same email, written otherwise, is accepted.
	admin.want(201, "POST", "/v1/networks/lab/invites", map[string]string{"email": "carol@example.com"}, &inv)
	e.browser().want(201, "POST", "/v1/invites/accept",
		map[string]string{"secret": inv.Secret, "email": "CAROL@example.com", "password": "guest password"}, &out)
	if out.User.Email != "carol@example.com" {
		t.Fatalf("joined as %q", out.User.Email)
	}
}

// 1.1: with single sign-on, an open invitation cannot take an email that
// SSO owns (an -oidc-admin); one for that email from an admin can.
func TestInvite_OpenCannotTakeSSOEmail(t *testing.T) {
	se := newSSOEnv(t)
	e := se.env
	admin := setupAdmin(t, e)
	must[*cc.Network](t)(e.admin.CreateNetwork(context.Background(), "lab"))
	var inv inviteOut
	admin.want(201, "POST", "/v1/networks/lab/invites", nil, &inv)
	e.browser().wantCode(409, "user_email_named", "POST", "/v1/invites/accept",
		map[string]string{"secret": inv.Secret, "email": "ADMIN@x.com", "password": "guest password"})
	e.browser().want(201, "POST", "/v1/invites/accept",
		map[string]string{"secret": inv.Secret, "email": "guest@y.com", "password": "guest password"}, nil)
}
