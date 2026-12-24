package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	cc "relnet/internal/controlclient"
)

// relnet users list|rm <id>|refresh <id> (stream S; M5 G3:
// groups; M6 G3: refresh of the provider groups).
// Server-scoped tokens only (an SSO admin's token from relnet login is
// one).
func runUsers(args []string) {
	const usageUsers = "usage: relnet users list | rm <id> | refresh <id>"
	if len(args) == 0 || (args[0] != "list" && args[0] != "rm" && args[0] != "refresh") {
		fail(errors.New(usageUsers))
	}
	fs := flag.NewFlagSet("users "+args[0], flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	pos := parseInterleaved(fs, args[1:])
	ctx := context.Background()
	switch args[0] {
	case "list":
		if len(pos) != 0 {
			fail(errors.New(usageUsers))
		}
		us, err := c.ListUsers(ctx)
		if err != nil {
			fail(err)
		}
		if *asJSON {
			printJSON(us)
			return
		}
		printUsers(os.Stdout, us)
	case "rm":
		if len(pos) != 1 {
			fail(errors.New(usageUsers))
		}
		if err := c.DeleteUser(ctx, pos[0]); err != nil {
			fail(err)
		}
		fmt.Printf("deleted user %s (its machines were removed and its tokens revoked)\n", pos[0])
	case "refresh":
		if len(pos) != 1 {
			fail(errors.New(usageUsers))
		}
		u, err := c.RefreshUser(ctx, pos[0])
		if err != nil {
			fail(err)
		}
		if *asJSON {
			printJSON(u)
			return
		}
		printRefreshed(os.Stdout, u)
	}
}

// printRefreshed is the outcome of users refresh (POST
// /v1/users/{id}/refresh): the groups now or, after invalid_grant, that
// the person is inactive at the provider.
func printRefreshed(w io.Writer, u *cc.User) {
	if u.Refresh != nil && !u.Refresh.Enabled && u.Refresh.Error != nil {
		fmt.Fprintf(w, "user:%s is inactive at the identity provider: groups cleared, nodes disabled where that ends their membership, "+
			"relnet login tokens revoked (%s)\n", u.Email, *u.Refresh.Error)
		return
	}
	fmt.Fprintf(w, "refreshed user:%s: groups %s\n", u.Email, groupsCell(u.Groups))
}

// usersMaxGroups is how many groups a row of users list shows (-json has
// them all).
const usersMaxGroups = 5

// printUsers is the table of users list, with the provider groups of each
// person's last sign-in written as the idp: names an ACL group uses (M5).
func printUsers(w io.Writer, us []cc.User) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tUSER\tISSUER\tLAST LOGIN\tREFRESH\tGROUPS")
	for _, u := range us {
		last := "-"
		if u.LastLoginAt != nil {
			last = u.LastLoginAt.Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s\tuser:%s\t%s\t%s\t%s\t%s\n", u.ID, u.Email, u.Issuer, last, refreshCell(u.Refresh), groupsCell(u.Groups))
	}
	tw.Flush()
}

// refreshCell is the state of the periodic group refresh (M6): "-" (off,
// none stored, or an older server), "ok", "failing xN" (temporary
// errors: nothing changed, Q23) or "stopped" (invalid_grant or an unusable
// token; refreshed again at the next sign-in). -json has the details.
func refreshCell(r *cc.UserRefresh) string {
	switch {
	case r == nil:
		return "-"
	case !r.Enabled && r.Error != nil:
		return "stopped"
	case !r.Enabled:
		return "-"
	case r.Failures > 0:
		return fmt.Sprintf("failing x%d", r.Failures)
	default:
		return "ok"
	}
}

// groupsCell lists up to usersMaxGroups groups; a name that could break
// the table (spaces, commas, quotes, control characters) is quoted.
func groupsCell(gs []string) string {
	if len(gs) == 0 {
		return "-"
	}
	shown := make([]string, 0, usersMaxGroups)
	for i, g := range gs {
		if i == usersMaxGroups {
			break
		}
		if strings.ContainsAny(g, " ,\"") || strings.IndexFunc(g, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
			g = fmt.Sprintf("%q", g)
		}
		shown = append(shown, "idp:"+g)
	}
	out := strings.Join(shown, ",")
	if n := len(gs) - usersMaxGroups; n > 0 {
		out += fmt.Sprintf(" (+%d)", n)
	}
	return out
}
