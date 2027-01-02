<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo/relnet-lockup-oscuro.svg">
    <img src="docs/brand/logo/relnet-lockup-claro.svg" alt="relnet" height="56">
  </picture>
</p>

<p align="center">Private access for your AI agents, your team and your machines, on a server you run. Built on WireGuard.</p>

<p align="center">
  <a href="https://docs.relnet.dev">Documentation</a> ·
  <a href="https://docs.relnet.dev/quickstart">Quickstart</a> ·
  <a href="https://relnet.dev/changelog/">Changelog</a>
</p>

Your AI agents ask for the access they need, you approve it, and it ends on its own: the database for two hours, not the
whole network. People and machines use the same private network, with permanent rules.

WireGuard encrypts and moves the packets. relnet does everything around it: keys, IP addresses, NAT traversal,
DNS, access rules, and access that expires on its own. You run one server, install one binary on each machine, and
manage it all from a web panel, a CLI or an API.

> **Status: beta.** Expect rough edges and breaking changes between versions. Not ready for production yet.
> See the [changelog](https://relnet.dev/changelog).

## How it fits together

An example company, **acme**, with a few cloud servers, an office, and people who work remotely:

```mermaid
flowchart TB
    control["<b>relnet control</b><br/>relnet.example.com<br/>panel, API, rules, relay"]

    subgraph network["acme's private network"]
        laptop["<b>Developer laptop</b><br/>group:dev"]
        ci["<b>CI runner</b><br/>tag:ci"]
        agent["<b>AI agent</b><br/>agent:migrations"]
        app["<b>app1</b><br/>tag:app"]
        db[("<b>db1</b><br/>tag:db")]
        exit["<b>exit1</b><br/>exit node"]
        router["<b>office-router</b><br/>subnet router"]
    end

    printer["<b>Office printer</b><br/>10.20.0.7, no relnet"]
    internet(("Internet"))

    control -.->|"keys, peers and rules"| network

    laptop -->|"22, 443"| app
    ci -->|"22"| app
    app -->|"5432"| db
    agent -->|"5432, for 2 hours"| db
    laptop -->|"631"| router
    laptop -->|"optional"| exit
    router --> printer
    exit ---> internet
```

**Solid lines** inside the box are encrypted WireGuard connections, and only the ones the policy allows. The numbers
are ports. The two lines that leave the box, to the printer and to the Internet, are ordinary traffic. **The dotted
line** is the control server telling each machine who it may talk to. Traffic goes straight from machine to machine when it can. When both ends are behind
difficult NATs it goes through the control's relay, still encrypted end to end.

| Piece | What it is | In the example |
|---|---|---|
| **Control server** | One per installation: web panel, API, rules and relay | `relnet.example.com`, a small VPS |
| **Node** | A machine running `relnet up`, with its own private IP and DNS name | `app1`, `db1`, the developer laptop |
| **Tag** | A label for machines that do the same job; rules use it instead of names | `tag:app`, `tag:db` |
| **Policy** | The permanent rules: who reaches what, on which ports | "`tag:app` reaches `tag:db` on 5432" |
| **Temporary access** | One permission that expires by itself | An AI agent gets the database for 2 hours |
| **Subnet router** | A node that gives access to a network where relnet is not installed | The office printer |
| **Exit node** | A node others can use to go out to the Internet | A developer on hotel Wi-Fi |

### The policy behind it

This is the whole policy for the diagram. In a network with the `grants` policy, anything not listed is blocked:

```jsonc
{
  "groups":     {"group:dev": ["user:dev1@example.com", "user:dev2@example.com"]},
  "members":    ["group:dev"],
  "tag_owners": {"tag:app": [], "tag:db": [], "tag:ci": [], "tag:router": [], "tag:exit": []},
  "hosts":      {"host:printer": "10.20.0.7/32"},

  // Routes these machines may offer without an admin approving them by hand
  "auto_approvers": {"routes": {"10.20.0.0/24": ["tag:router"]}, "exit_node": ["tag:exit"]},

  "rules": [
    {"id": "dev-app",      "src": ["group:dev"], "dst": ["tag:app"],            "ports": [22, 443]},
    {"id": "app-db",       "src": ["tag:app"],   "dst": ["tag:db"],             "ports": [5432]},
    {"id": "ci-deploy",    "src": ["tag:ci"],    "dst": ["tag:app"],            "ports": [22]},
    {"id": "dev-printer",  "src": ["group:dev"], "dst": ["host:printer"],       "ports": [631]},
    {"id": "dev-internet", "src": ["group:dev"], "dst": ["autogroup:internet"], "all_ports": true}
  ],

  // Checked on every change: if one fails, the change is rejected
  "tests": [
    {"from": "tag:app", "to": "tag:db", "port": 5432, "expect": "allow"},
    {"from": "tag:ci",  "to": "tag:db", "port": 5432, "expect": "deny"}
  ]
}
```

The AI agent is not in the policy: its access is temporary, so it is created on demand
([step 5](#5-give-temporary-access)).

## Quickstart

You need a Linux server with systemd (amd64 or arm64), a domain pointing at it, and ports `80/tcp`, `443/tcp` and
`3478/udp` open.

### 1. Install the control server

```sh
curl -fsSL https://relnet.dev/install | sh
```

It asks for the domain, gets a certificate from Let's Encrypt and prints a link. Open the link to create the first
admin account, then create your network in the panel. Choose `grants` to start with everything closed, or `open` to
let every machine see every other.

Behind your own reverse proxy use `--tls proxy`; with your own certificate, `--tls own --cert FILE --key FILE`.

Without a domain, use the server's IP address and a port:

```sh
curl -fsSL https://relnet.dev/install | sh -s -- --tls none --domain 203.0.113.10 --port 7070 --yes
```

The panel is then at `http://203.0.113.10:7070`, **without encryption**: passwords, keys and tokens can be read on the
way, and whoever can change that traffic controls the network. Use it for tests or inside a private network. Open the
port you chose and `3478/udp`.

### 2. Add machines

In the panel, **Add machine** gives you a command and a one-time key. Run the command and paste the key when it asks:

```sh
curl -fsSL https://relnet.example.com/install.sh | sudo sh -s -- --ask-key --name app1
```

It works on Linux and macOS and sets relnet up as a service. Teammates get an invitation link from **Users** and add
their own laptops.

### 3. Connect

```sh
relnet status          # your IP, the machines you can see, and whether the path is direct or relayed
ssh app1.relnet        # every machine has a DNS name
```

### 4. Write the rules

Edit the policy in the panel (**Access → Policy**), or keep it in a file and use the CLI. Create an API token in
**Settings → API tokens** first:

```sh
export RELNET_API=https://relnet.example.com                 # keep it in your shell profile
relnet login -token-stdin                                    # paste the token
relnet acl validate -f policy.jsonc                          # runs the tests and shows who gains or loses access
relnet acl set -f policy.jsonc
relnet access check -from node:app1 -to node:db1 -port 5432  # allowed (exit 0) or denied (exit 1)
```

### 5. Give temporary access

```sh
relnet access create -subject agent:migrations -target tag:db -ports 5432 -ttl 2h
```

This prints a single-use join key. The machine that joins with it sees only the database, only on port 5432, and is
removed when the time is up. Open connections are cut too. The same call exists in the API, so your own software can
ask for access and let it expire.

Somebody who may not grant access can ask for it, and somebody who may decides. People ask in the panel, in
**My access**. Software asks with an agent token (see the next section):

```sh
RELNET_API_TOKEN=$(cat ~/.relnet-agent-token) relnet access request -target node:db1 -ports 5432 -ttl 2h -reason "Check the orders migration"
```

Whoever decides uses their own token, or **Temporary access** in the panel:

```sh
relnet access requests -status pending
relnet access approve <id> -ttl 30m      # as asked for or narrower, never wider
relnet access deny <id> -reason "Use the replica"
```

The policy can approve some requests at once: every port and the
duration must fit one rule of `auto_approvers.access`.

```jsonc
"auto_approvers": {
  "access": [{"src": ["agent:helper", "group:dev"], "dst": ["tag:staging"], "ports": [5432], "max_ttl": "1h"}]
}
```

To hear about new requests in Slack, create a webhook whose URL is a Slack incoming webhook
(`https://hooks.slack.com/...`) for the event `access_request.created`.

### 6. Let an AI agent ask for access

`relnet mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server that an AI agent runs over stdin and
stdout; it listens on no port. Give it an **agent token**, which can only ask for access, for one identity:

```sh
(umask 077; relnet token create -network lab -subject agent:helper > ~/.relnet-agent-token)
```

```json
{
  "mcpServers": {
    "relnet": {
      "command": "relnet",
      "args": ["mcp", "-api", "https://relnet.example.com", "-token-file", "/home/alice/.relnet-agent-token"]
    }
  }
}
```

The token can also come from `RELNET_API_TOKEN`, but never from an argument. The agent can list machines, check whether
it reaches one, ask for access, see what came of it and cancel. It cannot approve anything. Once a request is approved,
the join key is saved in a file that only that user can read; the agent gets the file's path and the `relnet up`
command that uses it, not the key. That command needs root. The file belongs to the user the agent runs as, so an agent
that may read any file of that user can read the key too: it works once and ends with the access.

Revoking the agent token also revokes the access it got by asking, with its join keys and machines.

### Office networks and exit nodes

Arguments after `--` go to the agent. On a machine in the office, and on the server you want to go out through:

```sh
curl -fsSL https://relnet.example.com/install.sh | sudo sh -s -- --ask-key --name office-router -- -advertise-routes 10.20.0.0/24
curl -fsSL https://relnet.example.com/install.sh | sudo sh -s -- --ask-key --name exit1 -- -advertise-exit-node
```

An admin approves them in **Routing → Routes**, or `auto_approvers` does if the machine's key has the right tag. Then,
on a laptop:

```sh
sudo relnet set -accept-routes       # reach the office LAN
sudo relnet set -exit-node exit1     # go out to the Internet through exit1 (off to stop)
```

## What it does

- **Connects machines behind NAT**, with no open ports: STUN, hole punching and a built-in relay as a fallback.
- **Access rules** with tags, groups, tests, version history and rollback, plus temporary access that expires.
- **Access requests**: people and AI agents ask, somebody approves. AI agents do it through `relnet mcp`.
- **Private DNS**: `app1.relnet`, aliases, and your office's DNS for its own domains.
- **Key rotation** without dropping connections, and optional key expiry.
- **People**: local accounts with invitations and roles, or single sign-on with any OIDC provider, including its
  groups.
- **Subnet routers, exit nodes and site-to-site**, even between offices that use the same address range.
- **IPv6** inside the network, optional.
- **Events and signed webhooks** for every change.
- **High availability** with PostgreSQL and several control servers. SQLite is the default and needs no setup.

## Platforms and limits

| | Linux | macOS | Windows |
|---|---|---|---|
| Control server | ✅ | for development | — |
| Machines | ✅ | ✅ | not yet |
| Subnet router and exit node | ✅ | beta, IPv4 only | — |

- One network per control server.
- The agent needs root, because it creates a network interface.
- The installer uses the `userspace` backend, which does NAT traversal. The Linux kernel backend
  (`-- -backend kernel`) only connects directly.
- The installer sets the server to ask GitHub for new versions once an hour. An admin can turn it off in
  **Settings → Server**, or install with `--no-update-check`.

## Security

- Each machine creates its own private key, and the key never leaves it.
- Every machine applies the rules itself, so an expired access stays closed even if the control server is down.
- The control server decides who is in the network, so **protect it**: whoever controls it can add machines and
  change the rules. It cannot read the traffic it relays.
- Accounts can turn on two-factor sign-in in the panel (your name → *Account*). Lost the phone and the recovery codes?
  An admin resets it from *Users*; for an admin account, run `relnet control reset-2fa EMAIL` on the server.
- Back up the control server ([below](#backups)): without `relnet.key`, next to the database, the stored secrets cannot
  be decrypted.

Found a vulnerability? See [SECURITY.md](SECURITY.md).

Threat models and design notes, in Spanish for now: [routers and high availability](docs/SECURITY-M5.md),
[DNS, relay and IPv6](docs/SECURITY-M6.md), [site-to-site](docs/SECURITY-M7.md) and
[updates](docs/SECURITY-M8.md).

## Backups

One file with the database, the master key and the installer's settings, made while the server runs:

```sh
sudo relnet control backup -o /root/relnet.backup \
  -db /var/lib/relnet-control/relnet.db -passphrase-file /root/backup-passphrase
```

Whoever reads that file controls the network. Without `-passphrase-file` it is not encrypted. Keep it, and the
passphrase, somewhere other than the server. TLS certificates are not in it.

To restore it, on the same server or on a new one with relnet installed (the same version or later):

```sh
sudo systemctl stop relnet-control
sudo relnet control restore /root/relnet.backup \
  -db /var/lib/relnet-control/relnet.db -passphrase-file /root/backup-passphrase
sudo systemctl start relnet-control
```

The backup is checked before anything changes, and the files it replaces are renamed to `*.before-restore-<date>`, not
deleted: delete them once all is well. The old `control.env` is left next to the database for you to compare with
`/etc/relnet/control.env`. Changes made after the backup are lost: machines added since then have to join again.

This is for SQLite. With PostgreSQL, use `pg_dump` and `pg_restore`, and keep a copy of the `-secret-key-file` with the
dump.

## Build from source

You need Go (the version in [`go.mod`](go.mod)) and Node.js.

```sh
scripts/build.sh        # bin/relnet, with the web panel inside
```

To try it on your computer:

```sh
bin/relnet control      # http://localhost:7070; prints the link to create the admin account
```

To install your own build, copy the binary and `internal/installer/install.sh` to the machine:

```sh
sudo sh install.sh --binary ./relnet --domain relnet.example.com                                     # control server
sudo sh install.sh --binary ./relnet --control https://relnet.example.com --ask-key --name app1      # a machine
```

For another platform, `GOOS=linux GOARCH=arm64 scripts/build.sh bin/relnet-linux-arm64`.

## Documentation

**[docs.relnet.dev](https://docs.relnet.dev)** has the guides, how to run the server, and the
[API reference](https://docs.relnet.dev/api).

- `relnet help`, and `-h` on any command
- [`api/openapi.yaml`](api/openapi.yaml) (OpenAPI 3.1), also served by your own server at `/v1/openapi.yaml`
- [Webhook receiver example](examples/webhook-receiver)

## Development

```sh
go test ./...                  # no root needed: agents run on an in-process network
scripts/dev-dashboard.sh       # control server with demo data, and the panel with hot reload
scripts/dev-linux.sh test      # tests that need root, in Docker
git config core.hooksPath .githooks   # once: run the quick checks of CI before every push
```

The server is in `internal/control`, the agent in `internal/agent`, the rules engine in `internal/policy`, the CLI in
`cmd/relnet` and the web panel in `dashboard`.

## License

[Apache License 2.0](LICENSE). The licenses of the software and fonts in the binary are in
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
