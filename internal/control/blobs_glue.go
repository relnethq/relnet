package control

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"relnet/internal/buildinfo"
	"relnet/internal/releasesig"
)

// Release binaries in the database (M8, stream R; docs/PROTOCOL-M8.md
// "Binarios en la base de datos"). Rules measured in
// SP4:
//
//   - chunks of blobChunk bytes, one autocommit INSERT each, NEVER inside
//     Server.tx (on PostgreSQL its queue is a cluster-wide advisory lock);
//     no bump, no event;
//   - which instance downloads is decided by a claim on release_files
//     (claimed_by, claimed_at), not by the writers' queue;
//   - verified_at is written last, once size and sha256 match the signed
//     manifest: only then is a file served;
//   - one query per chunk and the connection released before writing to the
//     network, at most blobReads chunk reads at once and maxDownloads
//     downloads at once per instance.

const (
	blobChunk    = 256 << 10
	blobReads    = 2
	maxDownloads = 50

	// claimTTL is when the claim of an instance that stopped renewing it
	// may be taken over; claimRenew how often a download renews its own.
	claimTTL   = 10 * time.Minute
	claimRenew = time.Minute
	// binaryTimeout bounds one binary, from the source or to an agent (real
	// time).
	binaryTimeout = 30 * time.Minute
	// keepReleases is how many versions stay stored besides those some
	// node is moving to.
	keepReleases = 2
)

// blobPool holds the chunk buffers of the downloads in flight.
var blobPool = sync.Pool{New: func() any { b := make([]byte, blobChunk); return &b }}

// blobReader is an io.ReadSeeker over the chunks of one verified file, so
// http.ServeContent gives Range for free.
type blobReader struct {
	ctx                   context.Context
	db                    *sql.DB
	sem                   chan struct{} // capacity blobReads
	version, goos, goarch string
	size, off             int64
	buf                   []byte // blobChunk bytes, from blobPool
	cur                   int    // chunk in buf, -1 = none
	n                     int    // its length
}

func (r *blobReader) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		off += r.off
	case io.SeekEnd:
		off += r.size
	default:
		return 0, errors.New("blob: bad whence")
	}
	if off < 0 {
		return 0, errors.New("blob: negative seek")
	}
	r.off = off
	return off, nil
}

func (r *blobReader) fetch(c int) error {
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-r.ctx.Done():
		return r.ctx.Err()
	}
	rows, err := r.db.QueryContext(r.ctx, `SELECT data FROM release_blobs
		WHERE version = ? AND goos = ? AND goarch = ? AND chunk = ?`, r.version, r.goos, r.goarch, c)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return fmt.Errorf("blob: %s %s/%s: chunk %d missing", r.version, r.goos, r.goarch, c)
	}
	var raw sql.RawBytes
	if err := rows.Scan(&raw); err != nil {
		return err
	}
	if want := min(int64(blobChunk), r.size-int64(c)*blobChunk); int64(len(raw)) != want {
		return fmt.Errorf("blob: %s %s/%s: chunk %d has %d bytes, want %d", r.version, r.goos, r.goarch, c, len(raw), want)
	}
	r.cur, r.n = c, copy(r.buf, raw)
	return nil
}

func (r *blobReader) Read(p []byte) (int, error) {
	if r.off >= r.size {
		return 0, io.EOF
	}
	c := int(r.off / blobChunk)
	if c != r.cur {
		r.cur = -1
		if err := r.fetch(c); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.buf[r.off-int64(c)*blobChunk:r.n])
	r.off += int64(n)
	return n, nil
}

// ---- the source (-update-source) ----

// updateSrc is a parsed -update-source.
type updateSrc struct {
	dir    string   // dir:/path
	base   *url.URL // https://host/path/ (of manifest.json)
	client *http.Client
}

// parseUpdateSource reads "dir:/path" or "https://host/…/manifest.json".
func parseUpdateSource(v string, c *http.Client) (*updateSrc, error) {
	if dir, ok := strings.CutPrefix(v, "dir:"); ok {
		if !filepath.IsAbs(dir) {
			return nil, errors.New("-update-source: dir: needs an absolute path")
		}
		return &updateSrc{dir: dir}, nil
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!strings.HasSuffix(u.Path, "/"+releasesig.ManifestName) {
		return nil, errors.New("-update-source: want dir:/path or https://host/…/" + releasesig.ManifestName)
	}
	return &updateSrc{base: u.JoinPath(".."), client: sourceClient(c)}, nil
}

// sourceClient is c (nil = a default one) for the source: no cookies, no
// timeout of its own (the context bounds every request: a binary takes
// longer than a manifest), https only, and no redirect to another host but
// GitHub's to the store of its release assets.
func sourceClient(c *http.Client) *http.Client {
	var out http.Client
	if c != nil {
		out = *c
	}
	out.Jar, out.Timeout = nil, 0
	out.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		first, to := via[0].URL, req.URL
		switch {
		case len(via) >= 5:
			return errors.New("too many redirects")
		case to.Scheme != "https":
			return errors.New("redirect out of https refused")
		case to.Host != first.Host && (first.Host != "github.com" || !strings.HasSuffix(to.Host, ".githubusercontent.com")):
			return fmt.Errorf("redirect to another host (%s) refused", to.Host)
		}
		return nil
	}
	return &out
}

// open opens a file of the source by its flat name.
func (u *updateSrc) open(ctx context.Context, name, userAgent string) (io.ReadCloser, error) {
	if u.dir != "" {
		p := filepath.Join(u.dir, name)
		if fi, err := os.Stat(p); err != nil {
			return nil, err
		} else if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a file", p)
		}
		return os.Open(p)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.base.JoinPath(name).String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: HTTP %s", name, resp.Status)
	}
	return resp.Body, nil
}

// read is a whole small file of the source, at most max+1 bytes: whoever
// verifies it refuses the extra one.
func (u *updateSrc) read(ctx context.Context, name, userAgent string, max int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()
	r, err := u.open(ctx, name, userAgent)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, max+1))
}

// ---- storing ----

// errClaimed: another instance is downloading the file.
var errClaimed = errors.New("another instance is downloading it")

// storeRelease downloads what is missing of m and then drops old versions.
// An error means something is still missing (try again in claimTTL).
func (s *Server) storeRelease(ctx context.Context, m *releasesig.Manifest) error {
	var errs []error
	for _, f := range m.Files {
		if err := s.storeFile(ctx, m.Version, f); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			errs = append(errs, fmt.Errorf("%s %s/%s: %w", m.Version, f.GOOS, f.GOARCH, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if err := s.pruneReleases(ctx, m.Version); err != nil {
		return fmt.Errorf("dropping old releases: %w", err)
	}
	return nil
}

// storeFile stores one binary of a verified manifest unless it already is:
// claim, download, check size and sha256, and only then verified_at.
func (s *Server) storeFile(ctx context.Context, version string, f releasesig.File) (err error) {
	const file = ` WHERE version = ? AND goos = ? AND goarch = ?`
	key := []any{version, f.GOOS, f.GOARCH}
	mine := file + ` AND claimed_by = ? AND verified_at IS NULL AND size = ? AND sha256 = ?`
	mineArgs := append(slices.Clone(key), s.instanceID(), f.Size, f.SHA256)

	now := s.now()
	stale := now.Add(-claimTTL)
	if s.dialect != dialectPostgres {
		stale = now // one instance: an old claim is of a process that died
	}
	// The row of a new file, of one that was published again with other
	// contents, or whose claim is free, ours or abandoned.
	n, err := s.execStmt(ctx, `INSERT INTO release_files (version, goos, goarch, size, sha256, claimed_by, claimed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (version, goos, goarch) DO UPDATE SET size = excluded.size, sha256 = excluded.sha256,
			claimed_by = excluded.claimed_by, claimed_at = excluded.claimed_at, verified_at = NULL
		WHERE release_files.size <> excluded.size OR release_files.sha256 <> excluded.sha256
			OR (release_files.verified_at IS NULL AND (release_files.claimed_by IS NULL
				OR release_files.claimed_by = excluded.claimed_by OR release_files.claimed_at <= ?))`,
		append(slices.Clone(key), f.Size, f.SHA256, s.instanceID(), ms(now), ms(stale))...)
	if err != nil {
		return err
	}
	if n == 0 {
		var verified sql.NullInt64
		if err := s.db.QueryRowContext(ctx, `SELECT verified_at FROM release_files`+file, key...).Scan(&verified); err != nil {
			return err
		}
		if verified.Valid {
			return nil
		}
		return errClaimed
	}
	defer func() {
		if err == nil {
			return
		}
		// Give the claim back, also when shutting down. What was written
		// goes away with the next claim.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, _ = s.execStmt(ctx, `UPDATE release_files SET claimed_by = NULL, claimed_at = NULL`+mine, mineArgs...)
	}()
	if _, err := s.execStmt(ctx, `DELETE FROM release_blobs`+file, key...); err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(ctx, binaryTimeout)
	defer cancel()
	r, err := s.updates.src.open(dctx, f.Name, "relnet/"+s.currentVersion())
	if err != nil {
		return err
	}
	defer r.Close()
	renewed := now
	w := &chunkWriter{put: func(chunk int, data []byte) error {
		if now := s.now(); now.Sub(renewed) >= claimRenew {
			n, err := s.execStmt(dctx, `UPDATE release_files SET claimed_at = ?`+mine, append([]any{ms(now)}, mineArgs...)...)
			if err != nil {
				return err
			}
			if n == 0 {
				return errClaimed
			}
			renewed = now
		}
		// A plain INSERT: if another instance took the claim over, one of
		// the two hits the primary key and nobody verifies a mix.
		_, err := s.execStmt(dctx, `INSERT INTO release_blobs (version, goos, goarch, chunk, data) VALUES (?, ?, ?, ?, ?)`,
			append(slices.Clone(key), chunk, data)...)
		return err
	}}
	if err := releasesig.CopyVerified(w, r, f); err != nil {
		return err
	}
	if err := w.flush(); err != nil {
		return err
	}
	n, err = s.execStmt(ctx, `UPDATE release_files SET verified_at = ?, claimed_by = NULL, claimed_at = NULL`+mine,
		append([]any{ms(s.now())}, mineArgs...)...)
	if err == nil && n == 0 {
		err = errClaimed
	}
	return err
}

// execStmt is one autocommit statement outside Server.tx, run again when it
// loses a conflict; it returns the rows it touched.
func (s *Server) execStmt(ctx context.Context, q string, args ...any) (n int64, err error) {
	err = retryStmt(ctx, func() error {
		res, err := s.db.ExecContext(ctx, q, args...)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

// chunkWriter cuts a stream into chunks of blobChunk bytes; flush writes
// the last, shorter one.
type chunkWriter struct {
	put   func(chunk int, data []byte) error
	buf   []byte
	chunk int
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		if w.buf == nil {
			w.buf = make([]byte, 0, blobChunk)
		}
		n := min(len(p), blobChunk-len(w.buf))
		w.buf, p = append(w.buf, p[:n]...), p[n:]
		if len(w.buf) == blobChunk {
			if err := w.flush(); err != nil {
				return 0, err
			}
		}
	}
	return total, nil
}

func (w *chunkWriter) flush() error {
	if len(w.buf) == 0 {
		return nil
	}
	err := w.put(w.chunk, w.buf)
	w.chunk, w.buf = w.chunk+1, w.buf[:0]
	return err
}

// fileStored reports whether f of version is stored and verified, with the
// size and sha256 of the signed manifest.
func fileStored(ctx context.Context, q querier, version string, f releasesig.File) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM release_files WHERE version = ? AND goos = ? AND goarch = ?
		AND size = ? AND sha256 = ? AND verified_at IS NOT NULL`, version, f.GOOS, f.GOARCH, f.Size, f.SHA256).Scan(&n)
	return n > 0, err
}

// pruneReleases keeps latest, the keepReleases newest versions and those
// some node is moving to. The rows go first, in a short transaction (with
// the orders: nobody can order a version while it goes); the bytes after,
// a file at a time and outside it.
func (s *Server) pruneReleases(ctx context.Context, latest string) error {
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		stored, err := queryStrings(ctx, tx, `SELECT DISTINCT version FROM release_files`)
		if err != nil {
			return err
		}
		slices.SortFunc(stored, func(a, b string) int { c, _ := buildinfo.Compare(b, a); return c })
		keep, err := queryStrings(ctx, tx, `SELECT DISTINCT update_target FROM nodes WHERE update_target IS NOT NULL
			AND update_state IN ('pending', 'downloading', 'applying')`)
		if err != nil {
			return err
		}
		keep = append(append(keep, latest), stored[:min(keepReleases, len(stored))]...)
		for _, v := range stored {
			if slices.Contains(keep, v) {
				continue
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM release_files WHERE version = ?`, v); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, metaReleaseManifest+v); err != nil {
				return err
			}
			s.log.Printf("release %s dropped from the database", v)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Bytes without a row: what was just dropped, or an earlier drop cut
	// half way.
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT version, goos, goarch FROM release_blobs b WHERE NOT EXISTS
		(SELECT 1 FROM release_files f WHERE f.version = b.version AND f.goos = b.goos AND f.goarch = b.goarch)`)
	if err != nil {
		return err
	}
	var orphans [][]any
	for rows.Next() {
		var v, goos, goarch string
		if err := rows.Scan(&v, &goos, &goarch); err != nil {
			rows.Close()
			return err
		}
		orphans = append(orphans, []any{v, goos, goarch})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range orphans {
		if _, err := s.execStmt(ctx, `DELETE FROM release_blobs WHERE version = ? AND goos = ? AND goarch = ?`, o...); err != nil {
			return err
		}
	}
	return nil
}

// queryStrings is a one-column query.
func queryStrings(ctx context.Context, q querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
