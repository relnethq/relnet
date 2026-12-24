// Package selfupdate replaces the running relnet binary with a verified one
// and runs relnet as a service (docs/PROTOCOL-M8.md "Cambio de binario y
// vuelta atrás" and "relnet service").
//
// Frozen in M8 F0: types, interfaces, paths and signatures here; apply.go,
// service_*.go and launch.sh are stream U's. Test double: selfupdate/fake.
//
// Who does what: the agent (agent/update_glue.go) decides and reports; an
// Applier downloads, verifies and swaps; the launcher (launch.sh), which no
// update ever replaces, counts starts and rolls back.
package selfupdate

import (
	"context"
	_ "embed"
	"errors"
	"io"
	"time"

	"relnet/internal/execx"
	"relnet/internal/releasesig"
)

const (
	// ExitRestart is how `relnet up` exits to be started again by its
	// supervisor with the new binary (or the old one after a rollback).
	ExitRestart = 75
	// HealthyWithin is the deadline to confirm an update; MaxStarts how
	// many times the launcher starts an unconfirmed binary.
	HealthyWithin = 60 * time.Second
	MaxStarts     = 3
)

// Service names.
const (
	SystemdUnit  = "relnet.service"
	LaunchdLabel = "com.relnet.agent"
)

// Paths are where the service and its updates live (DefaultPaths; tests use a
// temporary directory).
type Paths struct {
	Binary   string // /usr/local/libexec/relnet/relnet (.old, .new and .new.tmp next to it)
	Link     string // /usr/local/bin/relnet: a symlink to Binary for the CLI ("" = none)
	Launcher string // /usr/local/libexec/relnet/launch
	Args     string // /etc/relnet/up.args: one argument of relnet up per line, 0600
	AuthKey  string // /etc/relnet/authkey, 0600
	State    string // /var/lib/relnet (macOS: /Library/Application Support/relnet)
	Unit     string // the systemd unit or the launchd plist
	Log      string // macOS: /var/log/relnet.log ("" = the journal)
}

// Files of Paths.State, shared with the launcher.
const (
	// PendingFile is "<deadline epoch> <starts>": an update waits for
	// Confirm. Written before the swap; unlinking it confirms.
	PendingFile = "update.pending"
	// ResultFile is "rolled_back crash_loop|deadline <epoch>" or
	// "interrupted no_swap <epoch>", written by the launcher.
	ResultFile = "update.result"
	// InfoFile is Info as JSON: what the pending update is.
	InfoFile = "update.json"
)

// Launcher is launch.sh, as Service.Install writes it.
//
//go:embed launch.sh
var Launcher []byte

// Info is the last update this machine started (InfoFile).
type Info struct {
	Order    string    `json:"order,omitempty"` // Order.ID
	From     string    `json:"from"`
	To       string    `json:"to"`
	SHA256   string    `json:"sha256"`
	At       time.Time `json:"at"`
	Deadline time.Time `json:"deadline"`
}

// Outcome is what the launcher left for the agent to report.
type Outcome struct {
	Info
	Reason string // crash_loop | deadline | no_swap
}

// Order is an update to install: NetMap.update without what only informs.
type Order struct {
	ID            string // NetMap.update.order: kept in Info, for the report of a rollback
	Version       string
	Manifest, Sig []byte
	Downgrade     bool // an admin named this older version
}

// Fetch opens the binary from byte offset on; resumed false = it starts
// from 0 whatever the offset (controlclient.UpdateBinary).
type Fetch func(ctx context.Context, offset int64) (body io.ReadCloser, resumed bool, err error)

// Errors of an Applier (wrapped); the rest are releasesig's and I/O.
var (
	// ErrNotSupervised: nobody would start the new binary (Supervised says
	// what is missing).
	ErrNotSupervised = errors.New("selfupdate: not run by relnet service")
	// ErrDowngrade: older than, or the same as, the running version, and
	// not Order.Downgrade.
	ErrDowngrade = errors.New("selfupdate: not newer than the running version")
	// ErrNoAsset: the manifest has no binary for this platform.
	ErrNoAsset = errors.New("selfupdate: no binary for this platform")
	// ErrPending: an update is still waiting for Confirm.
	ErrPending = errors.New("selfupdate: another update is not confirmed yet")
	// ErrNotInstalled: there is no service to change (Service.SetArgs).
	ErrNotInstalled = errors.New("relnet is not installed as a service on this machine")
)

// Applier replaces this process's binary. Safe for concurrent use.
type Applier interface {
	// Supervised is nil when an update would be started again and rolled
	// back if bad: run by relnet's service, from Paths.Binary, which only
	// root can write, with the launcher installed. Only then does the agent
	// announce "self_update".
	Supervised() error
	// Apply verifies o's signature with the compiled keys BEFORE asking
	// fetch for anything, downloads the binary, checks size and sha256
	// against the manifest, arms the rollback (PendingFile) and swaps. nil =
	// swapped: the caller exits with ExitRestart. On any error the running
	// binary stays, nothing is pending and nothing downloaded was executed.
	// progress(applying) is called once, before the swap.
	Apply(ctx context.Context, o Order, fetch Fetch, progress func(state string)) error
	// Pending is the update this process must confirm (nil = none).
	Pending() (*Info, error)
	// Confirm makes the running binary final. false = too late, the
	// launcher already took it back (or there was nothing to confirm).
	Confirm() (bool, error)
	// Outcome is the last rollback or interrupted update not yet
	// forgotten (nil = none); Forget removes it once reported.
	Outcome() (*Outcome, error)
	Forget() error
}

// ServiceConfig is what relnet service install writes.
type ServiceConfig struct {
	UpArgs  []string // arguments of relnet up, without -authkey-file
	AuthKey string   // "" = none (or already enrolled)
	Binary  string   // the binary to install ("" = os.Executable)
}

// ServiceStatus is relnet service status (-json).
type ServiceStatus struct {
	Installed bool     `json:"installed"`
	Running   bool     `json:"running"`
	PID       int      `json:"pid,omitempty"`
	Version   string   `json:"version,omitempty"` // of Paths.Binary
	Args      []string `json:"args,omitempty"`
	Pending   *Info    `json:"pending_update,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// Service is relnet as a service of the OS: one per machine.
type Service interface {
	// Install copies the binary, writes the launcher, the arguments and the
	// unit, and starts it. Again = new arguments, restarted.
	Install(ctx context.Context, c ServiceConfig) error
	// Uninstall stops it, takes the interface down and removes the unit,
	// the launcher and the arguments; the binary and the node's state stay
	// unless purge.
	Uninstall(ctx context.Context, purge bool) error
	// SetArgs replaces the saved arguments of relnet up (as Status gives
	// them, -authkey-file included) and restarts the service. ready, if not
	// nil, says that the agent with that pid works; without an answer it is
	// enough that it keeps running. If it does not, the previous arguments
	// are put back and the service is started with them. ErrNotInstalled
	// without a service.
	SetArgs(ctx context.Context, args []string, ready func(pid int) bool) error
	Status(ctx context.Context) (*ServiceStatus, error)
}

// Frozen signatures (stream U): NewApplier (apply.go) with the keys v
// trusts and current, the running version; DefaultPaths and NewService
// (service_*.go; elsewhere NewService's methods fail).
var (
	_ func(p Paths, v releasesig.Verifier, current string) Applier = NewApplier
	_ func() Paths                                                 = DefaultPaths
	_ func(x execx.Runner, p Paths) Service                        = NewService
)
