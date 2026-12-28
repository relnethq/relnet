package control

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"relnet/internal/buildinfo"
)

// The update of the control server itself, ordered from the panel. The
// control does not run as root and never installs anything: it only leaves
// the version in Config.UpdateRequest. The updater the installer sets up
// (internal/installer/install.sh, --from-panel), which does, checks the
// release's signature, installs it, goes back if it does not start, and says
// how it goes in Config.UpdateStatus.

const (
	// selfUpdateStart is how long the updater may take to pick the request
	// up; selfUpdateStall, to say something new.
	selfUpdateStart = time.Minute
	selfUpdateStall = 20 * time.Minute

	selfPending     = "pending"
	selfDownloading = "downloading"
	selfInstalling  = "installing"
	selfDone        = "done"
	selfFailed      = "failed"
)

// selfUpdateJSON is the SelfUpdate schema: the last update ordered from the
// panel (state none: there has not been any).
type selfUpdateJSON struct {
	State   string     `json:"state"`
	Version *string    `json:"version"`
	Percent int        `json:"percent"`
	Error   *string    `json:"error"`
	At      *time.Time `json:"at"`
}

func (u *selfUpdateJSON) busy() bool {
	return u.State == selfPending || u.State == selfDownloading || u.State == selfInstalling
}

func (u *selfUpdateJSON) fail(why string) { u.State, u.Percent, u.Error = selfFailed, 0, &why }

// selfUpdate is Release.self_update: nil when this server has no updater
// (not installed with the installer, or one of several instances).
func (s *Server) selfUpdate() *selfUpdateJSON {
	if s.updateRequest == "" || s.updateStatus == "" || s.cluster.pg {
		return nil
	}
	now := time.Now() // the files' clock, not the domain's
	if fi, err := os.Lstat(s.updateRequest); err == nil {
		at := fi.ModTime().UTC()
		out := &selfUpdateJSON{State: selfPending, At: &at}
		if v := strings.TrimSpace(readSmall(s.updateRequest)); isRelease(v) {
			out.Version = &v
		}
		if now.Sub(at) > selfUpdateStart {
			out.fail("the updater did not start: systemctl status relnet-control-update.path")
		}
		return out
	}
	return parseSelfUpdate(readSmall(s.updateStatus), now)
}

// parseSelfUpdate reads the updater's status: "key value" lines.
func parseSelfUpdate(text string, now time.Time) *selfUpdateJSON {
	out := &selfUpdateJSON{State: "none"}
	for line := range strings.Lines(text) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch k {
		case "state":
			switch v {
			case selfDownloading, selfInstalling, selfDone, selfFailed:
				out.State = v
			}
		case "version":
			if isRelease(v) {
				out.Version = &v
			}
		case "percent":
			if n, err := strconv.Atoi(v); err == nil {
				out.Percent = min(max(n, 0), 100)
			}
		case "at":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				t := time.Unix(n, 0).UTC()
				out.At = &t
			}
		case "error":
			if v != "" {
				out.Error = &v
			}
		}
	}
	if out.busy() && (out.At == nil || now.Sub(*out.At) > selfUpdateStall) {
		out.fail("it stopped halfway: journalctl -u relnet-control-update")
	}
	return out
}

func isRelease(v string) bool {
	_, ok := buildinfo.Compare(v, v)
	return ok
}

// readSmall is the start of a file ("" = it cannot be read).
func readSmall(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 4096))
	return string(b)
}

// serverUpdateEvent is the data of server.update_requested.
type serverUpdateEvent struct {
	Version  string `json:"version"`
	Previous string `json:"previous_version"`
	By       string `json:"by"`
}

// updateServer is POST /v1/server/update (server admins; 202 Release): asks
// the updater to install the latest release.
func (s *Server) updateServer(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	rel, err := s.releaseNow(ctx)
	if err != nil {
		return 0, nil, err
	}
	switch {
	case rel.SelfUpdate == nil:
		return 0, nil, updateUnavailable("this server cannot update itself: run the installer on it")
	case rel.SelfUpdate.busy():
		return 0, nil, errf(http.StatusConflict, "conflict", "an update is already under way")
	case !rel.UpdateAvailable || rel.Latest == nil:
		return 0, nil, updateUnavailable("there is no newer release than %s", rel.Current)
	}
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		ch.emit(nil, EventServerUpdateRequested, serverUpdateEvent{*rel.Latest, rel.Current, c.aclAuthor()})
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	if err := writeRequest(s.updateRequest, *rel.Latest); err != nil {
		return 0, nil, err
	}
	rel.SelfUpdate = s.selfUpdate()
	return http.StatusAccepted, rel, nil
}

// writeRequest puts version in path at once: the updater starts as soon as
// the file is there.
func writeRequest(path, version string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".update-*")
	if err != nil {
		return err
	}
	_, err = f.WriteString(version + "\n")
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// releaseNow is what GET /v1/server/release answers.
func (s *Server) releaseNow(ctx context.Context) (releaseJSON, error) {
	out, err := s.releaseInfo(ctx)
	out.SelfUpdate = s.selfUpdate()
	return out, err
}

// releasePage is the page of a version when the source is the releases of a
// GitHub repository ("" = unknown).
func releasePage(source, version string) string {
	repo, _, ok := strings.Cut(source, "/releases/")
	if !ok || !strings.HasPrefix(repo, "https://github.com/") {
		return ""
	}
	return repo + "/releases/tag/" + version
}

// updateCheckEvent is the data of server.update_check_changed.
type updateCheckEvent struct {
	Enabled bool   `json:"enabled"`
	By      string `json:"by"`
}

// setUpdateCheck is PATCH /v1/server/release ({enabled}; server admins):
// whether this server looks for new releases. It cannot turn on what whoever
// runs the server turned off (-update-check=false), nor without a source.
func (s *Server) setUpdateCheck(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	if req.Enabled == nil {
		var v validation
		v.add("enabled", "is required")
		return 0, nil, v.err()
	}
	if s.updateSource == "" {
		return 0, nil, errf(http.StatusConflict, "update_check_locked", "this server has no source of releases, or it was started with -update-check=false")
	}
	ctx := r.Context()
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		on := true
		if _, err := readMeta(ctx, tx, metaUpdateCheck, &on); err != nil || on == *req.Enabled {
			return err
		}
		ch.emit(nil, EventServerUpdateCheckChanged, updateCheckEvent{*req.Enabled, c.aclAuthor()})
		return putMetaTx(ctx, tx, metaUpdateCheck, *req.Enabled)
	})
	if err != nil {
		return 0, nil, err
	}
	out, err := s.releaseNow(ctx) // also refreshes the cache runUpdates looks at
	if err != nil {
		return 0, nil, err
	}
	select {
	case s.updates.wake <- struct{}{}:
	default:
	}
	return http.StatusOK, out, nil
}
