package agent

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
)

// State is what a node keeps between runs (P15): its WireGuard private key
// and node key never leave this file (0600, in a 0700 directory) and are
// never logged (String redacts them).
type State struct {
	ControlURL string `json:"control_url"`
	PrivateKey string `json:"private_key"` // base64, 32 bytes (X25519)
	NodeKey    string `json:"node_key"`    // rln_…
	NodeID     string `json:"node_id"`
	NetworkID  string `json:"network_id"`
	Name       string `json:"name"`
	IP         string `json:"ip"`
	Ephemeral  bool   `json:"ephemeral"`
	// M4 key rotation: the next private key (base64), saved before calling
	// POST /v1/self/rotate so a crash mid-rotation can finish it
	// (PROTOCOL-M4 "Rotation", step 5). Empty outside a rotation.
	NextPrivateKey string `json:"next_private_key,omitempty"`
	// Owner is "user:<email>" for a machine enrolled through SSO: an
	// expired key then reauthenticates by URL instead of waiting for an
	// admin.
	Owner string `json:"owner,omitempty"`
}

// String never prints secrets.
func (s State) String() string {
	return fmt.Sprintf("{node %s %s ip %s network %s control %s}", s.NodeID, s.Name, s.IP, s.NetworkID, s.ControlURL)
}

// GoString keeps %#v from printing secrets too.
func (s State) GoString() string { return s.String() }

const (
	stateFile  = "state.json"
	statusFile = "status.json"
	// DefaultIfaceKey names the state directory when no -iface is given.
	DefaultIfaceKey = "relnet0"
)

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

// DefaultStateDir is the per-interface state directory of P15: Linux
// /var/lib/relnet/<iface>, macOS /Library/Application Support/relnet/<iface>.
// An empty iface uses DefaultIfaceKey (macOS utun names change every run, so
// the directory is keyed by what the user asked for, not the real name).
func DefaultStateDir(iface string) (string, error) {
	if iface == "" {
		iface = DefaultIfaceKey
	}
	if !ifaceRe.MatchString(iface) {
		return "", fmt.Errorf("invalid interface name %q", iface)
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join("/Library/Application Support/relnet", iface), nil
	}
	return filepath.Join("/var/lib/relnet", iface), nil
}

// StateDir returns o.StateDir, or the default one for o.Iface.
func StateDir(o Options) (string, error) {
	if o.StateDir != "" {
		return o.StateDir, nil
	}
	return DefaultStateDir(o.Iface)
}

// LoadState reads dir/state.json; (nil, nil) if there is none.
func LoadState(dir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, stateFile), err)
	}
	if _, err := s.privateKey(); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, stateFile), err)
	}
	if s.NodeKey == "" || s.NodeID == "" {
		return nil, fmt.Errorf("%s: incomplete state", filepath.Join(dir, stateFile))
	}
	return &s, nil
}

// SaveState writes dir/state.json atomically with mode 0600, creating dir
// with mode 0700 (and tightening it if it already exists).
func SaveState(dir string, s *State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(dir, stateFile, append(b, '\n'))
}

// RemoveState deletes the node's files from dir (the directory stays).
func RemoveState(dir string) error {
	var errs []error
	for _, f := range []string{stateFile, statusFile} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func writePrivate(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after the rename
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

// newPrivateKey generates an X25519 (WireGuard) key pair.
func newPrivateKey() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

func (s *State) privateKey() (*ecdh.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(s.PrivateKey)
	if err != nil || len(b) != 32 {
		return nil, errors.New("private_key must be 32 bytes of base64")
	}
	return ecdh.X25519().NewPrivateKey(b)
}
