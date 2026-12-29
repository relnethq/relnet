package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// U8/U9: one pattern for help and mistakes. relnet -h | help prints the
// help and exits 0; an unknown command says so on stderr and exits 2;
// relnet <group> -h lists the group's commands (exit 0); relnet <group>
// alone or with an unknown command prints that list on stderr (exit 2).

type subcmd struct{ name, summary string }

// groups are the commands made only of subcommands, with the ones their
// dispatchers know (dns upstream is a group inside dns). relnet server
// and relnet control are not here: alone they run a server.
var groups = map[string][]subcmd{
	"network": {
		{"create", "create the network (<name> [-policy open|grants])"},
		{"list", "list the networks"},
		{"set-policy", "switch between open (full mesh) and grants (deny by default)"},
		{"update", "key rotation and expiry, IPv6, auto-update"},
		{"rm", "delete the network with everything in it (asks first)"},
	},
	"authkey": {
		{"create", "create an auth key to register machines"},
		{"list", "list the auth keys"},
		{"get", "show one auth key"},
		{"revoke", "revoke an auth key"},
		{"rotate", "replace an auth key with a new one of the same configuration"},
	},
	"nodes": {
		{"list", "list the machines"},
		{"get", "show one machine"},
		{"update", "rename, retag, or update its agent"},
		{"rotate", "ask the machine for a new WireGuard key"},
		{"renew", "extend the machine's key expiry"},
		{"disable", "take the machine out of the network without deleting it"},
		{"enable", "bring a disabled machine back"},
		{"rm", "delete the machine (asks first)"},
	},
	"access": {
		{"create", "grant access to a target and ports"},
		{"list", "list the grants"},
		{"revoke", "revoke a grant"},
		{"check", "whether a connection is allowed now (exit 1 when denied)"},
		{"request", "ask for access, with an agent token"},
		{"requests", "list the access requests (-mine: the agent token's own)"},
		{"approve", "approve an access request, as asked or narrower"},
		{"deny", "deny an access request"},
	},
	"acl": {
		{"get", "print the ACL"},
		{"set", "replace the ACL from a file"},
		{"validate", "check an ACL file without applying it"},
		{"versions", "list the ACL's versions"},
		{"rollback", "apply the document of an earlier version"},
	},
	"routes": {
		{"list", "subnet routes and exit nodes, offered and approved"},
		{"approve", "approve prefixes a router offers"},
		{"unapprove", "withdraw the approval (revoke is the same)"},
		{"revoke", "same as unapprove"},
		{"site", "set a router's 4via6 site"},
		{"check-return", "on a router: check that a LAN host answers through it"},
	},
	"dns": {
		{"get", "show the network's DNS settings and aliases"},
		{"set", "set an alias, or switch DNS options"},
		{"add", "add an alias"},
		{"rm", "remove an alias"},
		{"upstream", "split DNS: domains answered by servers behind routers"},
	},
	"dns upstream": {
		{"list", "list the split DNS domains"},
		{"add", "add a domain or servers to it"},
		{"rm", "remove a domain or some of its servers"},
	},
	"webhook": {
		{"create", "create a webhook"},
		{"list", "list the webhooks"},
		{"get", "show one webhook"},
		{"enable", "enable a webhook"},
		{"disable", "disable a webhook"},
		{"delete", "delete a webhook"},
		{"test", "send a test event"},
		{"deliveries", "recent deliveries and their results"},
	},
	"token": {
		{"list", "list the API tokens (never their secrets)"},
		{"create", "create an API token; prints the secret once"},
		{"revoke", "revoke an API token"},
		{"rotate", "new secret for a token; the old one works for a grace period"},
	},
	"users": {
		{"list", "list the people who signed in"},
		{"rm", "remove a person"},
		{"refresh", "ask the identity provider for the person's groups now"},
	},
	"release": {
		{"status", "the signed release the control server has read"},
		{"sign", "sign a release directory (maintainers)"},
		{"verify", "check a release directory's signature"},
		{"install-script", "print install.sh with the release keys of this binary (maintainers)"},
	},
	"service": {
		{"install", "run relnet up as a system service (systemd or launchd)"},
		{"uninstall", "remove the service (-purge: also the node's state)"},
		{"status", "whether the service is installed and running"},
	},
	"exit-node": {
		{"list", "the exit nodes this machine may use and the one in use"},
	},
}

func isHelpArg(s string) bool {
	return s == "-h" || s == "-help" || s == "--help" || s == "help"
}

func printGroup(w io.Writer, name string, cmds []subcmd) {
	fmt.Fprintf(w, "Usage: relnet %s <command> [flags]\n\nCommands:\n", name)
	width := 0
	for _, c := range cmds {
		width = max(width, len(c.name))
	}
	for _, c := range cmds {
		fmt.Fprintf(w, "  %-*s  %s\n", width, c.name, c.summary)
	}
	fmt.Fprintf(w, "\nRun relnet %s <command> -h for its flags.\n", name)
}

// checkCommand handles help and unknown commands for args (os.Args[1:]):
// it returns the exit status and true when it printed something and
// relnet must exit; false lets main run the command.
func checkCommand(args []string, stdout, stderr io.Writer) (int, bool) {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2, true
	}
	if isHelpArg(args[0]) {
		if len(args) > 1 { // relnet help <group> [<group>]
			name := strings.Join(args[1:], " ")
			if cmds, ok := groups[name]; ok {
				printGroup(stdout, name, cmds)
				return 0, true
			}
		}
		fmt.Fprint(stdout, usage)
		return 0, true
	}
	if !knownCommands[args[0]] {
		fmt.Fprintf(stderr, "relnet: unknown command %q (relnet -h lists them)\n", args[0])
		return 2, true
	}
	name, rest := args[0], args[1:]
	if len(rest) > 0 {
		if _, ok := groups[name+" "+rest[0]]; ok {
			name, rest = name+" "+rest[0], rest[1:]
		}
	}
	cmds, ok := groups[name]
	if !ok {
		return 0, false
	}
	switch {
	case len(rest) == 0:
		fmt.Fprintf(stderr, "relnet %s: missing command\n\n", name)
		printGroup(stderr, name, cmds)
		return 2, true
	case isHelpArg(rest[0]):
		printGroup(stdout, name, cmds)
		return 0, true
	case !slices.ContainsFunc(cmds, func(c subcmd) bool { return c.name == rest[0] }):
		fmt.Fprintf(stderr, "relnet %s: unknown command %q\n\n", name, rest[0])
		printGroup(stderr, name, cmds)
		return 2, true
	}
	return 0, false
}

// knownCommands are main's top-level commands.
var knownCommands = map[string]bool{
	"server": true, "http": true, "control": true, "network": true, "authkey": true,
	"nodes": true, "up": true, "down": true, "status": true, "access": true,
	"events": true, "webhook": true, "dns": true, "acl": true, "token": true,
	"login": true, "logout": true, "whoami": true, "users": true, "routes": true,
	"release": true, "service": true, "set": true, "exit-node": true, "mcp": true,
	"version": true, "-version": true, "--version": true,
}
