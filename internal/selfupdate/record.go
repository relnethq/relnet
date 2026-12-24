package selfupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The files of Paths.State, shared with the launcher (iface.go).

// readPending is the update waiting for Confirm (nil = none). The launcher
// only trusts PendingFile, so a missing or damaged InfoFile is not an error:
// To is then empty, and such an update is never confirmed.
func readPending(p Paths) (*Info, error) {
	b, err := os.ReadFile(filepath.Join(p.State, PendingFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	i := readInfo(p)
	first, _, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	epoch, _ := strconv.ParseInt(first, 10, 64) // garbage = 0 = late, as in the launcher
	if i.Deadline.Unix() != epoch {
		i.Deadline = time.Unix(epoch, 0)
	}
	return &i, nil
}

func readInfo(p Paths) (i Info) {
	b, err := os.ReadFile(filepath.Join(p.State, InfoFile))
	if err != nil || json.Unmarshal(b, &i) != nil {
		return Info{}
	}
	return i
}

// readOutcome is what the launcher wrote and nobody has reported yet.
func readOutcome(p Paths) (*Outcome, error) {
	b, err := os.ReadFile(filepath.Join(p.State, ResultFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	o := &Outcome{Info: readInfo(p), Reason: "unknown"}
	if f := strings.Fields(string(b)); len(f) >= 2 {
		o.Reason = f[1]
	}
	return o, nil
}

// writePending arms the rollback of i: InfoFile first, because PendingFile
// is what makes the launcher act.
func writePending(p Paths, i Info) error {
	b, err := json.Marshal(i)
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(p.State, InfoFile), append(b, '\n'), 0o600); err != nil {
		return err
	}
	return writeFile(filepath.Join(p.State, PendingFile), fmt.Appendf(nil, "%d 0\n", i.Deadline.Unix()), 0o600)
}
