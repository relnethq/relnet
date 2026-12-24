package selfupdate

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"relnet/internal/execx"
)

// launchd is the manager of macOS.
type launchd struct {
	x execx.Runner
	p Paths
}

const launchdTarget = "system/" + LaunchdLabel

func (l launchd) check(ctx context.Context) error { return nil }

// unit: without ThrottleInterval launchd waits 10 s between starts.
// launchd has nothing like RestartPreventExitStatus (known limitation).
func (l launchd) unit(p Paths) []byte {
	var b bytes.Buffer
	str := func(s string) string {
		var e bytes.Buffer
		_ = xml.EscapeText(&e, []byte(s))
		return "<string>" + e.String() + "</string>"
	}
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Written by relnet service install; changes are lost when it runs again. -->
<plist version="1.0">
<dict>
`)
	fmt.Fprintf(&b, "\t<key>Label</key>%s\n", str(LaunchdLabel))
	fmt.Fprintf(&b, "\t<key>ProgramArguments</key>\n\t<array>%s%s</array>\n", str("/bin/sh"), str(p.Launcher))
	b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n")
	for _, e := range launcherEnv(p) {
		fmt.Fprintf(&b, "\t\t<key>%s</key>%s\n", e[0], str(e[1]))
	}
	b.WriteString("\t</dict>\n")
	b.WriteString("\t<key>RunAtLoad</key><true/>\n\t<key>KeepAlive</key><true/>\n")
	b.WriteString("\t<key>ThrottleInterval</key><integer>1</integer>\n\t<key>ExitTimeOut</key><integer>15</integer>\n")
	if p.Log != "" {
		fmt.Fprintf(&b, "\t<key>StandardOutPath</key>%s\n\t<key>StandardErrorPath</key>%s\n", str(p.Log), str(p.Log))
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.Bytes()
}

func (l launchd) loaded(ctx context.Context) ([]byte, bool) {
	out, err := l.x.Run(ctx, "launchctl", "print", launchdTarget)
	return out, err == nil
}

// start: launchd reads the plist only when it loads it, so an old one is
// taken out first.
func (l launchd) start(ctx context.Context) error {
	if err := l.stop(ctx); err != nil {
		return err
	}
	// Undoes a `launchctl disable`, which would make bootstrap fail.
	if _, err := l.x.Run(ctx, "launchctl", "enable", launchdTarget); err != nil {
		return err
	}
	// Right after a bootout, bootstrap can fail for a moment.
	var err error
	poll(ctx, 5*time.Second, func() bool {
		_, err = l.x.Run(ctx, "launchctl", "bootstrap", "system", l.p.Unit)
		return err == nil
	})
	return err
}

func (l launchd) stop(ctx context.Context) error {
	if _, ok := l.loaded(ctx); !ok {
		return nil
	}
	_, err := l.x.Run(ctx, "launchctl", "bootout", launchdTarget)
	// bootout may return before the agent has finished (ExitTimeOut).
	if poll(ctx, 20*time.Second, func() bool { _, ok := l.loaded(ctx); return !ok }) {
		return nil
	}
	return errors.Join(errors.New(LaunchdLabel+" is still loaded"), err)
}

func (l launchd) removed(ctx context.Context) error { return nil }

func (l launchd) pid(ctx context.Context) (int, error) {
	out, ok := l.loaded(ctx)
	if !ok {
		return 0, nil
	}
	for line := range strings.Lines(string(out)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "pid = "); ok {
			return strconv.Atoi(v)
		}
	}
	return 0, nil
}

// dropInterface: a utun goes with the process that opened it.
func (l launchd) dropInterface(ctx context.Context, ifname string) error { return nil }
