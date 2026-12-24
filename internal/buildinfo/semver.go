package buildinfo

// Compare orders two versions: -1, 0 or +1 as a < b, a == b, a > b, and
// ok = both are release versions "vX.Y.Z" (decimal, no leading zeros, no
// prerelease or build suffix). When !ok the order means nothing: "dev",
// "dev+abc", "m6", "v0.7.0-rc1" are never comparable (PROTOCOL-M7
// "Release": only vX.Y.Z tags count; such an agent is never marked).
func Compare(a, b string) (int, bool) {
	va, oka := parse(a)
	vb, okb := parse(b)
	if !oka || !okb {
		return 0, false
	}
	for i := range va {
		switch {
		case va[i] < vb[i]:
			return -1, true
		case va[i] > vb[i]:
			return 1, true
		}
	}
	return 0, true
}

// parse reads "vX.Y.Z": three ASCII decimal numbers without leading zeros
// (at most 9 digits each, so no overflow), nothing else.
func parse(s string) ([3]int, bool) {
	var v [3]int
	if len(s) < 6 || s[0] != 'v' {
		return v, false
	}
	i, part := 1, 0
	for {
		start, n := i, 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			n = n*10 + int(s[i]-'0')
			i++
		}
		digits := i - start
		if digits == 0 || digits > 9 || (digits > 1 && s[start] == '0') {
			return v, false
		}
		v[part] = n
		part++
		if part == 3 {
			return v, i == len(s)
		}
		if i == len(s) || s[i] != '.' {
			return v, false
		}
		i++
	}
}
