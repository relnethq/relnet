package acl

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"relnet/internal/ttl"
)

// auto_approvers.access, the access requests approved without a person.

// maxAccessTTL is the longest an access grant lasts.
const maxAccessTTL = 90 * 24 * time.Hour

// agentNameRe is the name of an identity subject (subjectRe of the
// control), with a letter or digit somewhere.
var agentNameRe = regexp.MustCompile(`^[._@+-]*[A-Za-z0-9][A-Za-z0-9._@+-]*$`)

const maxAgentName = 128

// checkAccessApprovers validates auto_approvers.access.
func (c *checker) checkAccessApprovers(d *Doc) {
	if d.AutoApprovers == nil {
		return
	}
	for i, r := range d.AutoApprovers.Access {
		path := fmt.Sprintf("auto_approvers.access[%d]", i)
		if len(r.Src) == 0 {
			c.add(path+".src", "at least one of user:, group: or agent:")
		}
		for j, s := range r.Src {
			p := fmt.Sprintf("%s.src[%d]", path, j)
			if name, ok := strings.CutPrefix(s, "agent:"); ok {
				if len(name) > maxAgentName || !agentNameRe.MatchString(name) {
					c.add(p, "an agent is agent:<name>, e.g. agent:deploy-bot")
				}
				continue
			}
			c.checkSel(d, p, s, selUser|selGroup)
		}
		if len(r.Dst) == 0 {
			c.add(path+".dst", "at least one target")
		}
		for j, s := range r.Dst {
			p := fmt.Sprintf("%s.dst[%d]", path, j)
			if prefix, ok := strings.CutPrefix(s, "cidr:"); ok {
				if _, err := ParseRoutePrefix(prefix, false); err != nil {
					c.add(p, "%v", err)
				}
				continue
			}
			if strings.HasPrefix(s, HostPrefix) {
				if d.Hosts[s] == "" {
					c.add(p, "undefined host %q (hosts)", s)
				}
				continue
			}
			c.checkSel(d, p, s, selTag|selNode)
		}
		if len(r.Ports) == 0 || len(r.Ports) > maxPorts {
			c.add(path+".ports", "between 1 and %d ports", maxPorts)
		}
		for j, p := range r.Ports {
			switch {
			case p < 1 || p > 65535:
				c.add(fmt.Sprintf("%s.ports[%d]", path, j), "%d is not a port (1-65535)", p)
			case slices.Contains(r.Ports[:j], p):
				c.add(fmt.Sprintf("%s.ports[%d]", path, j), "port %d is repeated", p)
			}
		}
		if longest, err := ttl.Parse(r.MaxTTL); err != nil {
			c.add(path+".max_ttl", "%v", err)
		} else if longest > maxAccessTTL {
			c.add(path+".max_ttl", "at most 90d")
		}
	}
}

// ApprovesAccess reports whether one single rule of d's
// auto_approvers.access covers the whole request: subject (user:<email> or
// agent:<name>) asking for target on ports during asked. tags are the bare
// tags the machine carries now when target is node:<name>. d must be
// resolved (Resolve).
func ApprovesAccess(d *Doc, subject, target string, tags []string, ports []int, asked time.Duration) bool {
	if d == nil || d.AutoApprovers == nil || len(ports) == 0 || asked <= 0 {
		return false
	}
	who := func(s string) bool {
		return s == subject || (strings.HasPrefix(s, "group:") && slices.Contains(d.Groups[s], subject))
	}
	covers := func(s string) bool {
		if s == target {
			return true
		}
		tag, ok := strings.CutPrefix(s, "tag:")
		return ok && strings.HasPrefix(target, "node:") && slices.Contains(tags, tag)
	}
	for _, r := range d.AutoApprovers.Access {
		longest, err := ttl.Parse(r.MaxTTL)
		if err != nil || asked > longest || !slices.ContainsFunc(r.Src, who) || !slices.ContainsFunc(r.Dst, covers) {
			continue
		}
		if !slices.ContainsFunc(ports, func(p int) bool { return !slices.Contains(r.Ports, p) }) {
			return true
		}
	}
	return false
}
