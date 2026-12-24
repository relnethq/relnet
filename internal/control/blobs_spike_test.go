package control_test

// M8 SP4: release binaries
// stored in the control's database (Q4 (a)), chunked in rows, on the
// real control database (SQLite, or PostgreSQL with RELNET_TEST_PG).
// Chunks of 1 MiB (the plan) and 256 KiB (the recommendation).
// Measures:
//   - p99 latency of an API write (POST auth-keys) while 4 × ~15 MB are
//     written, per chunk (autocommit, outside the writer queue) and as one
//     transaction per file;
//   - 50 concurrent downloads streamed from the database (one chunk per
//     query, never a connection held while writing to the network), and the
//     API p99 meanwhile;
//   - memory of the process (control + in-process clients) over baseline;
//   - the same downloads from a file on disk (Q4 (b), for comparison).
// The table and the streaming reader are the spike's prototypes; stream R
// writes the real ones (blobs_glue.go, schema v11).
//
//	RELNET_SPIKE=1 go test ./internal/control -run SP4 -v
//	RELNET_SPIKE=1 scripts/pg-test.sh go test ./internal/control -run SP4 -v

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
)

const (
	sp4FileSize  = 15_850_000 // ~15.1 MiB: 16 chunks of 1 MiB (63 of 256 KiB), the last one partial
	sp4Files     = 4
	sp4Clients   = 50
	sp4APIWriter = 2 // concurrent API callers measuring latency
)

var sp4Targets = [sp4Files][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"}}

// sp4Stream is file f: deterministic pseudo-random bytes, so nothing holds
// the 60 MB in memory and every reader can recompute them.
func sp4Stream(f int) io.Reader {
	var seed [32]byte
	copy(seed[:], fmt.Appendf(nil, "sp4-%d", f))
	return io.LimitReader(rand.NewChaCha8(seed), sp4FileSize)
}

func sp4CreateTable(t *testing.T, db *sql.DB) {
	blob := "BLOB"
	if pgdbtest.Enabled() {
		blob = "BYTEA"
	}
	for _, q := range []string{
		`DROP TABLE IF EXISTS spike_release_blobs`,
		`CREATE TABLE spike_release_blobs (
			version TEXT NOT NULL, goos TEXT NOT NULL, goarch TEXT NOT NULL,
			chunk INTEGER NOT NULL, data ` + blob + ` NOT NULL,
			PRIMARY KEY (version, goos, goarch, chunk))`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

// sp4Write stores the 4 files under version in chunks of size chunk and
// returns their sha256. perFileTx: one transaction per file (15 MB);
// otherwise one autocommit INSERT per chunk. Never through Server.tx (on
// PostgreSQL that queue is a cluster-wide advisory lock).
func sp4Write(t *testing.T, db *sql.DB, version string, chunk int, perFileTx bool) [sp4Files][32]byte {
	ctx := context.Background()
	var sums [sp4Files][32]byte
	buf := make([]byte, chunk)
	const ins = `INSERT INTO spike_release_blobs (version, goos, goarch, chunk, data) VALUES (?, ?, ?, ?, ?)`
	for f, tg := range sp4Targets {
		h := sha256.New()
		var tx *sql.Tx
		exec := db.ExecContext
		if perFileTx {
			var err error
			if tx, err = db.BeginTx(ctx, nil); err != nil {
				t.Fatal(err)
			}
			exec = tx.ExecContext
		}
		src := sp4Stream(f)
		for i := 0; ; i++ {
			n, err := io.ReadFull(src, buf)
			if n == 0 {
				break
			}
			if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatal(err)
			}
			h.Write(buf[:n])
			if _, err := exec(ctx, ins, version, tg[0], tg[1], i, buf[:n]); err != nil {
				t.Fatal(err)
			}
		}
		if tx != nil {
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		copy(sums[f][:], h.Sum(nil))
	}
	return sums
}

// blobReader is an io.ReadSeeker over the chunks of one file, so
// http.ServeContent gives Range for free. Each chunk is one query, under
// sem (if any) so at most cap(sem) chunk reads wait on the database at
// once; the connection is released before the bytes go to the network.
type blobReader struct {
	ctx                   context.Context
	db                    *sql.DB
	sem                   chan struct{}
	version, goos, goarch string
	chunk                 int
	size, off             int64
	buf                   []byte // len chunk
	cur                   int    // chunk in buf, -1 = none
	n                     int
}

func (r *blobReader) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		off += r.off
	case io.SeekEnd:
		off += r.size
	}
	if off < 0 {
		return 0, errors.New("negative seek")
	}
	r.off = off
	return off, nil
}

func (r *blobReader) fetch(c int) error {
	if r.sem != nil {
		select {
		case r.sem <- struct{}{}:
			defer func() { <-r.sem }()
		case <-r.ctx.Done():
			return r.ctx.Err()
		}
	}
	rows, err := r.db.QueryContext(r.ctx, `SELECT data FROM spike_release_blobs WHERE version = ? AND goos = ? AND goarch = ? AND chunk = ?`,
		r.version, r.goos, r.goarch, c)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		return fmt.Errorf("chunk %d missing", c)
	}
	var raw sql.RawBytes
	if err := rows.Scan(&raw); err != nil {
		return err
	}
	r.n = copy(r.buf, raw)
	r.cur = c
	return nil
}

func (r *blobReader) Read(p []byte) (int, error) {
	if r.off >= r.size {
		return 0, io.EOF
	}
	c := int(r.off / int64(r.chunk))
	if c != r.cur {
		if err := r.fetch(c); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.buf[r.off-int64(c)*int64(r.chunk):r.n])
	r.off += int64(n)
	return n, nil
}

type sp4Config struct {
	chunk int // bytes per row
	sem   int // concurrent chunk reads; 0 = unlimited
}

func (c sp4Config) String() string {
	sem := "unlimited"
	if c.sem > 0 {
		sem = strconv.Itoa(c.sem)
	}
	return fmt.Sprintf("chunk=%dKiB fetch=%s", c.chunk>>10, sem)
}

func sp4Handler(db *sql.DB, version string, cfg sp4Config) http.Handler {
	pool := sync.Pool{New: func() any { b := make([]byte, cfg.chunk); return &b }}
	var sem chan struct{}
	if cfg.sem > 0 {
		sem = make(chan struct{}, cfg.sem)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		bp := pool.Get().(*[]byte)
		defer pool.Put(bp)
		r := &blobReader{ctx: req.Context(), db: db, sem: sem, version: version, goos: req.PathValue("goos"), goarch: req.PathValue("goarch"),
			chunk: cfg.chunk, size: sp4FileSize, buf: *bp, cur: -1}
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, req, "", time.Time{}, r)
	})
}

// memSampler tracks the peak of Go's mapped-and-not-released memory (what
// the OS sees, ≈ RSS of the Go heap and runtime) and of heap objects.
type memSampler struct {
	stop       chan struct{}
	done       chan struct{}
	base, peak [2]uint64 // [0] = mapped-released, [1] = heap objects
}

func sp4Mem() [2]uint64 {
	s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}, {Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(s)
	return [2]uint64{s[0].Value.Uint64() - s[1].Value.Uint64(), s[2].Value.Uint64()}
}

func startMem() *memSampler {
	runtime.GC()
	debug.FreeOSMemory()
	m := &memSampler{stop: make(chan struct{}), done: make(chan struct{}), base: sp4Mem()}
	m.peak = m.base
	go func() {
		defer close(m.done)
		tk := time.NewTicker(5 * time.Millisecond)
		defer tk.Stop()
		for {
			v := sp4Mem()
			m.peak[0], m.peak[1] = max(m.peak[0], v[0]), max(m.peak[1], v[1])
			select {
			case <-m.stop:
				return
			case <-tk.C:
			}
		}
	}()
	return m
}

func (m *memSampler) end() string {
	close(m.stop)
	<-m.done
	return fmt.Sprintf("mem +%.1f MB mapped (base %.1f), heap objects peak +%.1f MB",
		mb(m.peak[0]-m.base[0]), mb(m.base[0]), mb(m.peak[1]-min(m.peak[1], m.base[1])))
}

func mb(v uint64) float64 { return float64(v) / 1e6 }

// apiLoad runs sp4APIWriter callers of an API write until stop; returns
// the latencies.
type apiLoad struct {
	stop chan struct{}
	wg   sync.WaitGroup
	mu   sync.Mutex
	lat  []time.Duration
	errs atomic.Int64
}

func startAPI(e *env) *apiLoad {
	a := &apiLoad{stop: make(chan struct{})}
	for range sp4APIWriter {
		a.wg.Go(func() {
			for {
				select {
				case <-a.stop:
					return
				default:
				}
				t0 := time.Now()
				_, err := e.admin.CreateAuthKey(context.Background(), "lab", cc.AuthKeyCreate{Description: "sp4"})
				d := time.Since(t0)
				if err != nil {
					a.errs.Add(1)
				}
				a.mu.Lock()
				a.lat = append(a.lat, d)
				a.mu.Unlock()
			}
		})
	}
	return a
}

func (a *apiLoad) end() (p50, p99, maxd time.Duration, n int, errs int64) {
	close(a.stop)
	a.wg.Wait()
	slices.Sort(a.lat)
	if len(a.lat) == 0 {
		return 0, 0, 0, 0, a.errs.Load()
	}
	q := func(p float64) time.Duration { return a.lat[min(len(a.lat)-1, int(float64(len(a.lat))*p))] }
	return q(0.50), q(0.99), a.lat[len(a.lat)-1], len(a.lat), a.errs.Load()
}

func (a *apiLoad) report(t *testing.T, label string) time.Duration {
	p50, p99, mx, n, errs := a.end()
	t.Logf("SP4 %-28s API POST auth-keys: n=%d p50=%v p99=%v max=%v errors=%d", label, n, p50.Round(time.Microsecond), p99.Round(time.Microsecond), mx.Round(time.Microsecond), errs)
	return p99
}

// download runs sp4Clients concurrent GETs of base+path(i) and checks each
// body's sha256; returns the aggregate throughput.
func sp4Download(t *testing.T, base string, sums [sp4Files][32]byte) float64 {
	tr := &http.Transport{MaxIdleConnsPerHost: sp4Clients, MaxConnsPerHost: sp4Clients}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 2 * time.Minute}
	var total atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	errc := make(chan error, sp4Clients)
	for c := range sp4Clients {
		wg.Go(func() {
			f := c % sp4Files
			resp, err := hc.Get(base + "/" + sp4Targets[f][0] + "/" + sp4Targets[f][1])
			if err != nil {
				errc <- err
				return
			}
			defer resp.Body.Close()
			h := sha256.New()
			n, err := io.Copy(h, resp.Body)
			total.Add(n)
			if err != nil || resp.StatusCode != 200 || n != sp4FileSize || [32]byte(h.Sum(nil)) != sums[f] {
				errc <- fmt.Errorf("client %d: status %d, %d bytes, %v, hash ok %v", c, resp.StatusCode, n, err, [32]byte(h.Sum(nil)) == sums[f])
			}
		})
	}
	wg.Wait()
	el := time.Since(start)
	close(errc)
	for err := range errc {
		t.Error(err)
	}
	return float64(total.Load()) / 1e6 / el.Seconds()
}

func TestSP4_BlobsInDB(t *testing.T) {
	if os.Getenv("RELNET_SPIKE") == "" {
		t.Skip("spike: RELNET_SPIKE=1")
	}
	engine := "sqlite"
	if pgdbtest.Enabled() {
		engine = "postgres"
	}
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	sp4CreateTable(t, e.db)
	t.Logf("SP4 engine=%s GOMAXPROCS=%d, %d files × %d B", engine, runtime.GOMAXPROCS(0), sp4Files, sp4FileSize)

	// Baseline: API alone.
	a := startAPI(e)
	time.Sleep(2 * time.Second)
	base99 := a.report(t, "baseline")

	// (a) writes of the 60 MB while the API runs.
	var sums [sp4Files][32]byte
	for _, mode := range []struct {
		name      string
		chunk     int
		perFileTx bool
	}{{"write 1MiB tx-per-file", 1 << 20, true}, {"write 256KiB per-chunk", 256 << 10, false}, {"write 1MiB per-chunk", 1 << 20, false}} {
		if _, err := e.db.Exec(`DELETE FROM spike_release_blobs`); err != nil {
			t.Fatal(err)
		}
		m := startMem()
		a := startAPI(e)
		time.Sleep(200 * time.Millisecond) // the API load is running first
		t0 := time.Now()
		sums = sp4Write(t, e.db, "vtmp", mode.chunk, mode.perFileTx)
		wd := time.Since(t0)
		time.Sleep(200 * time.Millisecond)
		p99 := a.report(t, mode.name)
		t.Logf("SP4 %-28s 60 MB in %v (%.0f MB/s); %s; criterion p99 ≤ 200ms: %s (baseline p99 %v)",
			mode.name, wd.Round(time.Millisecond), float64(sp4Files*sp4FileSize)/1e6/wd.Seconds(), m.end(), verdict(p99 <= 200*time.Millisecond), base99.Round(time.Microsecond))
	}
	// Both chunkings stay for the downloads.
	if _, err := e.db.Exec(`DELETE FROM spike_release_blobs`); err != nil {
		t.Fatal(err)
	}
	sums = sp4Write(t, e.db, "v1m", 1<<20, false)
	sp4Write(t, e.db, "v256k", 256<<10, false)

	// Range across a chunk boundary.
	mux := http.NewServeMux()
	mux.Handle("GET /blob/v1m/{goos}/{goarch}", sp4Handler(e.db, "v1m", sp4Config{1 << 20, 2}))
	hs := httptest.NewServer(mux)
	req, _ := http.NewRequest("GET", hs.URL+"/blob/v1m/linux/arm64", nil)
	req.Header.Set("Range", "bytes=1048566-1048585")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	hs.Close()
	whole, _ := io.ReadAll(sp4Stream(1))
	if resp.StatusCode != http.StatusPartialContent || !slices.Equal(got, whole[1048566:1048586]) {
		t.Fatalf("range: %d %d bytes", resp.StatusCode, len(got))
	}
	whole = nil

	// (a) 50 concurrent downloads from the database, API under load.
	for _, cfg := range []sp4Config{{1 << 20, 0}, {1 << 20, 2}, {256 << 10, 0}, {256 << 10, 2}} {
		version := "v1m"
		if cfg.chunk != 1<<20 {
			version = "v256k"
		}
		mux := http.NewServeMux()
		mux.Handle("GET /blob/{goos}/{goarch}", sp4Handler(e.db, version, cfg))
		hs := httptest.NewServer(mux)
		for round := range 2 {
			label := fmt.Sprintf("dl %s #%d", cfg, round+1)
			m := startMem()
			a := startAPI(e)
			thr := sp4Download(t, hs.URL+"/blob", sums)
			p99 := a.report(t, label)
			t.Logf("SP4 %-28s %d clients: %.0f MB/s (≥ 100: %s); %s; API p99 %v (≤ 200ms: %s)",
				label, sp4Clients, thr, verdict(thr >= 100), m.end(), p99.Round(time.Microsecond), verdict(p99 <= 200*time.Millisecond))
		}
		hs.Close()
	}

	// (b) for comparison: the same files on this instance's disk.
	dir := t.TempDir()
	for f, tg := range sp4Targets {
		out, err := os.Create(filepath.Join(dir, tg[0]+"_"+tg[1]))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(out, sp4Stream(f))
		out.Close()
	}
	dmux := http.NewServeMux()
	dmux.HandleFunc("GET /disk/{goos}/{goarch}", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(dir, r.PathValue("goos")+"_"+r.PathValue("goarch")))
	})
	ds := httptest.NewServer(dmux)
	defer ds.Close()
	m := startMem()
	a = startAPI(e)
	thr := sp4Download(t, ds.URL+"/disk", sums)
	p99 := a.report(t, "dl disk (b)")
	t.Logf("SP4 %-28s %d clients: %.0f MB/s; %s; API p99 %v", "dl disk (b)", sp4Clients, thr, m.end(), p99.Round(time.Microsecond))
}

func verdict(ok bool) string {
	if ok {
		return "PASA"
	}
	return "FALLA"
}
