// Command oidctest runs the fake identity provider of package oidctest for
// the M4/M5 demos and manual tests (never in production):
//
//	go run ./internal/oidc/oidctest/cmd -listen 127.0.0.1:9000 -user alice@example.com -groups dba-team
//
// Client "relnet", secret from -client-secret (default "secret"). Every
// /authorize signs in at once as -user (email verified, sub = the email),
// with the groups of -groups (comma-separated; M5). The demo changes them
// later with `curl -d groups=a,b http://<listen>/_groups` ("" = no groups
// claim).
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"strings"

	"relnet/internal/oidc/oidctest"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9000", "listen address (the issuer is http://<it>)")
	user := flag.String("user", "alice@example.com", "who signs in")
	unverified := flag.Bool("unverified", false, "email_verified=false")
	alg := flag.String("alg", oidctest.RS256, "signing algorithm: RS256, ES256 or EdDSA")
	clientID := flag.String("client-id", "relnet", "OAuth client ID")
	secret := flag.String("client-secret", "secret", "OAuth client secret")
	groups := flag.String("groups", "", "comma-separated provider groups of the user (M5; empty = no groups claim)")
	groupsIn := flag.String("groups-in", oidctest.GroupsInIDToken, "where the groups claim goes: id_token or userinfo")
	flag.Parse()

	p := oidctest.NewHandler("http://" + *listen)
	p.ClientID, p.ClientSecret = *clientID, *secret
	p.SetUser(*user, *user, !*unverified, split(*groups)...)
	p.SetGroupsClaim("groups", *groupsIn)
	p.SetAlg(*alg)
	mux := http.NewServeMux()
	mux.Handle("/", p)
	mux.HandleFunc("POST /_groups", func(w http.ResponseWriter, r *http.Request) {
		p.SetGroups(split(r.FormValue("groups"))...)
		log.Printf("oidctest: %s now in groups %q", *user, r.FormValue("groups"))
	})
	log.Printf("oidctest: issuer %s, client %s, signing in as %s (groups %q)", p.URL(), p.ClientID, *user, *groups)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.Serve(ln, mux))
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}
