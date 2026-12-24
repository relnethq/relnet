# Security policy

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead: the repository's **Security** tab,
then **Report a vulnerability**. Only the maintainers can see the report.

It helps to include the relnet version (`relnet version`), the operating system, what an attacker needs to start
with (nothing, a machine in the network, an API token, root on a router...) and the steps to reproduce it.

relnet is in beta. Only the latest release, or the main branch while there is none, gets security fixes.

## What relnet trusts

- **The control server** decides who is in the network and what each machine may reach. Whoever controls it, or its
  database together with `relnet.key`, can add machines and change the rules. It cannot read the traffic between
  machines, which WireGuard encrypts end to end, and it cannot make an agent install a binary that is not signed
  with the release key. It can hold updates back or order an older signed version.
- **The release key** signs every release. Its private half is kept offline and never enters this repository.
  Whoever has it can run code as root on every machine that updates itself.
- **The owner of a subnet router** sees the traffic it forwards in clear, unless it is encrypted end to end (HTTPS,
  SSH). An exit node sees the destinations of the Internet traffic that goes through it.
- **A local network behind a router** is one trust boundary: relnet cannot tell apart the devices without an agent
  that share it, and one can use the address of another.
- **The identity provider** is trusted for who a person is and for their groups.

A way to cross one of these lines is a vulnerability: for example, reaching a machine or a port that no rule or
access allows, reading somebody else's traffic, using a node's identity without its key, or getting an agent to run
an unsigned binary.

## More detail

Threat models with the defense and the tests of each threat, in Spanish for now:
[routers, exit nodes and high availability](docs/SECURITY-M5.md), [DNS, relay and IPv6](docs/SECURITY-M6.md),
[site-to-site](docs/SECURITY-M7.md) and [updates and 4via6](docs/SECURITY-M8.md).
