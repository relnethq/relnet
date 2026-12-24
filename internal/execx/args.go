package execx

import "fmt"

// CheckIfname rejects interface names that are unsafe in argv of
// ip/ifconfig/route/wg/nft: it allows 1-15 chars of [A-Za-z0-9_.-], not
// starting with '-' (no option injection) and not "." or "..".
func CheckIfname(name string) error {
	if len(name) == 0 || len(name) > 15 || name[0] == '-' || name == "." || name == ".." {
		return fmt.Errorf("invalid interface name %q", name)
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-'
		if !ok {
			return fmt.Errorf("invalid interface name %q", name)
		}
	}
	return nil
}
