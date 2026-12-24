//go:build !linux && !darwin

package agent

func sp6Platform() (distro, kernel string) { return "", "" }
