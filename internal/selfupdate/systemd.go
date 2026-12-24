package selfupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"relnet/internal/execx"
)

// systemd is the manager of Linux.
type systemd struct {
	x execx.Runner
	p Paths
}

func (s systemd) check(ctx context.Context) error {
	if _, err := s.x.Run(ctx, "systemctl", "show", "-p", "Version", "--value"); err != nil {
		return fmt.Errorf("relnet service needs systemd: %w", err)
	}
	return nil
}

// unit. The launcher is
// ExecStart, not ExecStartPre; with systemd's default start limit a binary
// that crashes would leave the unit stopped for good; 3 and 4 (agent.ExitKicked
// and ExitKeyReused) do not get better by retrying.
func (s systemd) unit(p Paths) []byte {
	var b bytes.Buffer
	b.WriteString(`# Written by relnet service install; changes are lost when it runs again.
[Unit]
Description=relnet agent
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
`)
	for _, e := range launcherEnv(p) {
		fmt.Fprintf(&b, "Environment=%s\n", strconv.Quote(e[0]+"="+e[1]))
	}
	fmt.Fprintf(&b, `ExecStart=%s
Restart=always
RestartSec=1
RestartForceExitStatus=%d
SuccessExitStatus=%d
RestartPreventExitStatus=3 4
KillMode=control-group
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
`, p.Launcher, ExitRestart, ExitRestart)
	return b.Bytes()
}

func (s systemd) start(ctx context.Context) error {
	for _, args := range [][]string{{"daemon-reload"}, {"enable", SystemdUnit}, {"restart", SystemdUnit}} {
		if _, err := s.x.Run(ctx, "systemctl", args...); err != nil {
			return err
		}
	}
	return nil
}

func (s systemd) stop(ctx context.Context) error {
	if !exists(s.p.Unit) {
		return nil
	}
	_, err := s.x.Run(ctx, "systemctl", "disable", "--now", SystemdUnit)
	return err
}

func (s systemd) removed(ctx context.Context) error {
	_, err := s.x.Run(ctx, "systemctl", "daemon-reload")
	// Forgets a failed unit; it complains when there is nothing to forget.
	_, _ = s.x.Run(ctx, "systemctl", "reset-failed", SystemdUnit)
	return err
}

func (s systemd) pid(ctx context.Context) (int, error) {
	out, err := s.x.Run(ctx, "systemctl", "show", "-p", "MainPID", "--value", SystemdUnit)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(out)))
}

// dropInterface: a kernel WireGuard interface outlives an agent that had to
// be killed; relnet up removes it on a clean stop.
func (s systemd) dropInterface(ctx context.Context, ifname string) error {
	if ifname == "" {
		ifname = "relnet0"
	}
	if err := execx.CheckIfname(ifname); err != nil {
		return err
	}
	if _, err := s.x.Run(ctx, "ip", "link", "show", "dev", ifname); err != nil {
		return nil // gone
	}
	if _, err := s.x.Run(ctx, "ip", "link", "del", "dev", ifname); err != nil {
		return errors.Join(errors.New("the interface is still up"), err)
	}
	return nil
}
