package agent

// lan6Capabilities (M8, stream F; signature frozen in run.go): "lan_src6",
// this agent takes IPv6 prefixes in Rule.src_lan, Peer.return_routes and
// Peer.site_routes (translate.go) on every system: a plain node only
// installs the routes and filters by them. What a router does with them
// (router_glue.go) is Linux only, as in M7.
func lan6Capabilities(o *Options, d *Deps) []string { return []string{"lan_src6"} }
