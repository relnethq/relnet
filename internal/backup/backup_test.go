package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// server is a control database with a sealed secret (a webhook's), its key
// and a control.env.
type server struct {
	db, key, env string
	secret       []byte
	conn         *sql.DB
}

func newServer(t *testing.T) *server {
	t.Helper()
	dir := t.TempDir()
	s := &server{db: filepath.Join(dir, "relnet.db"), key: filepath.Join(dir, "relnet.key"),
		env: filepath.Join(t.TempDir(), "control.env"), secret: make([]byte, 32)}
	_, _ = rand.Read(s.secret)
	write(t, s.key, base64.StdEncoding.EncodeToString(s.secret)+"\n")
	write(t, s.env, "RELNET_ARGS=\"-db x\"\n")
	var err error
	if s.conn, err = control.OpenDB(s.db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.conn.Close() })
	srv := control.New(control.Config{DB: s.conn, SecretKey: s.secret, Logger: log.New(io.Discard, "", 0), WebhookAllowPrivate: true})
	hs := httptest.NewServer(srv.Handler())
	defer hs.Close()
	ctx := context.Background()
	tok, err := srv.Bootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := &cc.Client{BaseURL: hs.URL, Token: tok}
	if _, err := c.CreateNetwork(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(ctx, "POST", "/v1/networks/lab/webhooks", map[string]any{"url": "http://127.0.0.1:1/", "enabled": false}, nil, nil); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *server) create(t *testing.T, passphrase string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "relnet.backup")
	if _, _, err := Create(context.Background(), s.options(passphrase), out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (s *server) options(passphrase string) CreateOptions {
	o := CreateOptions{DB: s.db, KeyFile: s.key, EnvFile: s.env, Version: "v1.2.3"}
	if passphrase != "" {
		o.Passphrase = []byte(passphrase)
	}
	return o
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// tree is every file of dir with its mode and contents.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		fi, _ := e.Info()
		fmt.Fprintf(&b, "%s %v %q\n", e.Name(), fi.Mode(), read(t, filepath.Join(dir, e.Name())))
	}
	return b.String()
}

// oldServer is a directory with a database, key, -wal and -shm to replace.
// They are not real ones: nothing may even open them.
func oldServer(t *testing.T) (string, RestoreOptions) {
	dir := t.TempDir()
	o := RestoreOptions{DB: filepath.Join(dir, "relnet.db"), KeyFile: filepath.Join(dir, "relnet.key")}
	for _, p := range []string{o.DB, o.DB + "-wal", o.DB + "-shm", o.KeyFile} {
		write(t, p, "old "+filepath.Base(p))
	}
	return dir, o
}

func TestBackupRestore(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	s := newServer(t)
	for _, pass := range []string{"", "correct horse"} {
		out := s.create(t, pass)
		if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o600 {
			t.Errorf("backup mode %v, want 0600", fi.Mode().Perm())
		}
		raw := read(t, out)
		if plain := strings.Contains(raw, strings.TrimSpace(read(t, s.key))); plain != (pass == "") {
			t.Errorf("passphrase %q: master key in the clear = %v", pass, plain)
		}
		dir, o := oldServer(t)
		if err := os.Chmod(o.KeyFile, 0o644); err != nil {
			t.Fatal(err)
		}
		if pass != "" {
			o.Passphrase = []byte(pass)
		}
		res, err := Restore(context.Background(), out, o)
		if err != nil {
			t.Fatal(err)
		}
		if m := res.Manifest; m.RelnetVersion != "v1.2.3" || m.SchemaVersion != control.SchemaVersion || len(m.Files) != 3 {
			t.Errorf("manifest %+v", m)
		}
		if len(res.Aside) != 4 {
			t.Errorf("moved aside %v, want 4 files", res.Aside)
		}
		for _, p := range res.Aside {
			name, date, _ := strings.Cut(filepath.Base(p), ".before-restore-")
			if i := strings.Index(date, "-"); i >= 0 {
				name += date[i:] // -wal, -shm
			}
			if read(t, p) != "old "+name {
				t.Errorf("%s holds %q", p, read(t, p))
			}
		}
		if read(t, res.EnvFile) != read(t, s.env) || read(t, o.KeyFile) != read(t, s.key) {
			t.Error("control.env or the key differ from the original")
		}
		for _, p := range []string{o.DB, res.EnvFile} {
			if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v, want 0600", p, fi.Mode().Perm())
			}
		}
		if fi, _ := os.Stat(o.KeyFile); fi.Mode().Perm() != 0o640 {
			t.Errorf("key mode %v, want 0640 (never for others)", fi.Mode().Perm())
		}
		if es, _ := os.ReadDir(dir); len(es) != 7 {
			t.Errorf("leftovers in %s:\n%s", dir, tree(t, dir))
		}
		db, err := control.OpenDB(o.DB)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM webhooks`).Scan(&n); err != nil || n != 1 {
			t.Errorf("webhooks %d, %v", n, err)
		}
		db.Close()
	}
	if es, _ := os.ReadDir(os.Getenv("TMPDIR")); len(es) != 0 {
		t.Errorf("plain copies left behind: %v", es)
	}
}

// On a new machine there is nothing to move aside.
func TestRestore_EmptyDirectory(t *testing.T) {
	out := newServer(t).create(t, "")
	dir := t.TempDir()
	res, err := Restore(context.Background(), out, RestoreOptions{DB: filepath.Join(dir, "relnet.db"), KeyFile: filepath.Join(dir, "relnet.key")})
	if err != nil || len(res.Aside) != 0 {
		t.Fatalf("aside %v, %v", res.Aside, err)
	}
}

// The copy is one moment of a database that keeps changing, and the
// original does not notice.
func TestCreate_UnderWrites(t *testing.T) {
	s := newServer(t)
	if _, err := s.conn.Exec(`INSERT INTO meta (key, value) VALUES ('a', '0'), ('b', '0')`); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		for i := 1; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			tx, err := s.conn.Begin()
			if err == nil {
				_, err = tx.Exec(`UPDATE meta SET value = ? WHERE key = 'a'`, i)
			}
			if err == nil {
				_, err = tx.Exec(`UPDATE meta SET value = ? WHERE key = 'b'`, i)
			}
			if err == nil {
				err = tx.Commit()
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	var outs []string
	for range 5 {
		outs = append(outs, s.create(t, ""))
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatalf("a write failed during the backup: %v", err)
	}
	last := "0"
	for _, out := range outs {
		dir := t.TempDir()
		o := RestoreOptions{DB: filepath.Join(dir, "relnet.db"), KeyFile: filepath.Join(dir, "relnet.key")}
		if _, err := Restore(context.Background(), out, o); err != nil {
			t.Fatal(err)
		}
		db, err := control.OpenDB(o.DB)
		if err != nil {
			t.Fatal(err)
		}
		var a, b string
		err = db.QueryRow(`SELECT (SELECT value FROM meta WHERE key = 'a'), (SELECT value FROM meta WHERE key = 'b')`).Scan(&a, &b)
		db.Close()
		if err != nil || a != b {
			t.Fatalf("half a transaction in the copy: a=%s b=%s %v", a, b, err)
		}
		last = a
	}
	if last == "0" {
		t.Error("no write got in between the backups")
	}
}

// The source keeps its schema and its bytes, with the control stopped too.
func TestCreate_DoesNotChangeTheDatabase(t *testing.T) {
	s := newServer(t)
	// A database of an older relnet.
	if _, err := s.conn.Exec(`ALTER TABLE users DROP COLUMN totp_secret; PRAGMA user_version = 16`); err != nil {
		t.Fatal(err)
	}
	s.conn.Close()
	before := read(t, s.db)
	out := filepath.Join(t.TempDir(), "b")
	m, _, err := Create(context.Background(), s.options(""), out)
	if err != nil {
		t.Fatal(err)
	}
	if m.SchemaVersion != 16 {
		t.Errorf("manifest schema %d, want 16", m.SchemaVersion)
	}
	if read(t, s.db) != before {
		t.Error("the backup changed the database")
	}
}

func TestCreate_Refuses(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	s := newServer(t)
	dir := t.TempDir()
	taken, link := filepath.Join(dir, "taken"), filepath.Join(dir, "link")
	write(t, taken, "mine")
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), link); err != nil {
		t.Fatal(err)
	}
	otherKey := filepath.Join(t.TempDir(), "k")
	write(t, otherKey, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	junk := filepath.Join(t.TempDir(), "junk.db")
	write(t, junk, strings.Repeat("junk", 1000))
	for _, tc := range []struct {
		name, out, want string
		change          func(*CreateOptions)
	}{
		{"existing file", taken, "already exists", func(*CreateOptions) {}},
		{"dangling link", link, "already exists", func(*CreateOptions) {}},
		{"wrong key", "", "master key does not open", func(o *CreateOptions) { o.KeyFile = otherKey }},
		{"no key", "", "master key", func(o *CreateOptions) { o.KeyFile += "x" }},
		{"no database", "", "no such file", func(o *CreateOptions) { o.DB += "x" }},
		{"not a database", "", "not a database", func(o *CreateOptions) { o.DB = junk }},
	} {
		o, out := s.options(""), tc.out
		tc.change(&o)
		if out == "" {
			out = filepath.Join(dir, "new")
		}
		if _, _, err := Create(context.Background(), o, out); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	if read(t, taken) != "mine" {
		t.Error("an existing file was overwritten")
	}
	if es, _ := os.ReadDir(dir); len(es) != 2 {
		t.Errorf("leftovers: %v", es)
	}
	if es, _ := os.ReadDir(os.Getenv("TMPDIR")); len(es) != 0 {
		t.Errorf("plain copies left behind: %v", es)
	}
	if _, err := os.Stat(s.db + "x"); err == nil {
		t.Error("created an empty database")
	}
}

// repack rebuilds a plain backup with change applied to its files; the
// manifest is made again to match, then handed to change too.
func repack(t *testing.T, s *server, files func(dir string), manifest func(*Manifest)) string {
	t.Helper()
	dir := t.TempDir()
	if err := control.SnapshotSQLite(context.Background(), s.db, filepath.Join(dir, dbName)); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, keyName), read(t, s.key))
	if files != nil {
		files(dir)
	}
	m := Manifest{Format: manifestFormat, RelnetVersion: "v9.0.0", SchemaVersion: control.SchemaVersion, Files: map[string]ManifestFile{}}
	for _, name := range []string{dbName, keyName} {
		mf, err := sumFile(context.Background(), filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		m.Files[name] = mf
	}
	if manifest != nil {
		manifest(&m)
	}
	var b bytes.Buffer
	if err := writeArchive(context.Background(), &b, dir, m); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "b")
	write(t, out, b.String())
	return out
}

func tarOf(t *testing.T, hs ...tar.Header) string {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, h := range hs {
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(make([]byte, h.Size)); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	out := filepath.Join(t.TempDir(), "b")
	write(t, out, b.String())
	return out
}

// Whatever is wrong with the backup, the files in place are not touched.
func TestRestore_Refuses(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	s := newServer(t)
	plain, enc := s.create(t, ""), s.create(t, "right")
	praw, eraw := read(t, plain), read(t, enc)
	file := func(data string) string {
		p := filepath.Join(t.TempDir(), "b")
		write(t, p, data)
		return p
	}
	flip := func(s string, at int) string {
		b := []byte(s)
		b[at] ^= 1
		return string(b)
	}
	head := len(encMagic) + saltSize
	const sealed = chunkSize + 16
	if len(eraw) < head+3*sealed {
		t.Fatalf("the encrypted backup has under 3 chunks (%d bytes)", len(eraw))
	}
	sqlExec := func(q string) func(string) {
		return func(dir string) {
			db, err := sql.Open("sqlite", filepath.Join(dir, dbName))
			if err == nil {
				_, err = db.Exec(q)
			}
			if err != nil {
				t.Fatal(err)
			}
			db.Close()
		}
	}
	for _, tc := range []struct {
		name, file, pass, want string
	}{
		{"wrong passphrase", enc, "wrong", "wrong passphrase"},
		{"no passphrase", enc, "", "-passphrase-file is needed"},
		{"passphrase of a plain backup", plain, "right", "not encrypted"},
		{"encrypted: tampered", file(flip(eraw, head+sealed+100)), "right", "damaged"},
		{"encrypted: tampered salt", file(flip(eraw, len(encMagic)+1)), "right", "damaged"},
		{"encrypted: cut inside a chunk", file(eraw[:head+2*sealed+500]), "right", "damaged"},
		{"encrypted: cut between chunks", file(eraw[:head+2*sealed]), "right", "damaged"},
		{"encrypted: last byte missing", file(eraw[:len(eraw)-1]), "right", "damaged"},
		{"encrypted: only the header", file(eraw[:head]), "right", "damaged"},
		{"encrypted: bytes added", file(eraw + "x"), "right", "damaged"},
		{"encrypted: chunks swapped", file(eraw[:head] + eraw[head+sealed:head+2*sealed] + eraw[head:head+sealed] + eraw[head+2*sealed:]), "right", "damaged"},
		{"encrypted: chunk removed", file(eraw[:head+sealed] + eraw[head+2*sealed:]), "right", "damaged"},
		{"plain: tampered", file(flip(praw, len(praw)/2)), "", "SHA-256"},
		{"plain: cut in half", file(praw[:len(praw)/2]), "", "damaged"},
		{"plain: without its last file", file(praw[:len(praw)-3*1024]), "", "damaged"},
		{"plain: bytes added", file(praw + "x"), "", "damaged"},
		{"empty", file(""), "", "damaged"},
		{"not a backup", file(strings.Repeat("junk", 1000)), "", "not a relnet backup"},
		{"another tar", tarOf(t, tar.Header{Name: "../evil", Size: 3, Mode: 0o600}), "", "not a relnet backup"},
		{"manifest too large", tarOf(t, tar.Header{Name: manifestName, Size: manifestLimit + 1, Mode: 0o600}), "", "not a relnet backup"},
		{"unknown file", repack(t, s, nil, func(m *Manifest) { m.Files["../evil"] = ManifestFile{} }), "", "unknown file"},
		{"no key", repack(t, s, nil, func(m *Manifest) { delete(m.Files, keyName) }), "", "has no relnet.key"},
		{"wrong sum", repack(t, s, nil, func(m *Manifest) { m.Files[keyName] = ManifestFile{m.Files[keyName].Size, strings.Repeat("0", 64)} }), "", "SHA-256"},
		{"huge key", repack(t, s, func(dir string) { write(t, filepath.Join(dir, keyName), strings.Repeat("A", 5000)) }, nil), "", "too large"},
		{"newer format", repack(t, s, nil, func(m *Manifest) { m.Format = 2 }), "", "backup format 2"},
		{"newer schema", repack(t, s, nil, func(m *Manifest) { m.SchemaVersion = 9999 }), "", "newer than this binary"},
		{"newer schema, not in the manifest", repack(t, s, sqlExec(`PRAGMA user_version = 9999`), nil), "", "newer than this binary"},
		{"older schema than the manifest", repack(t, s, sqlExec(`PRAGMA user_version = 3`), nil), "", "its manifest says"},
		{"wrong key", repack(t, s, func(dir string) {
			write(t, filepath.Join(dir, keyName), base64.StdEncoding.EncodeToString(make([]byte, 32)))
		}, nil), "", "master key does not open"},
		{"corrupt database", repack(t, s, func(dir string) {
			b := []byte(read(t, filepath.Join(dir, dbName)))
			copy(b[len(b)-4096:], bytes.Repeat([]byte{0xff}, 64)) // its last page
			write(t, filepath.Join(dir, dbName), string(b))
		}, nil), "", "integrity check"},
		{"no such file", filepath.Join(t.TempDir(), "x"), "", "no such file"},
	} {
		dir, o := oldServer(t)
		if tc.pass != "" {
			o.Passphrase = []byte(tc.pass)
		}
		before := tree(t, dir)
		if _, err := Restore(context.Background(), tc.file, o); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
		if after := tree(t, dir); after != before {
			t.Errorf("%s: files changed:\n%s\nbefore:\n%s", tc.name, after, before)
		}
	}
	if es, _ := os.ReadDir(os.Getenv("TMPDIR")); len(es) != 0 {
		t.Errorf("plain copies left behind: %v", es)
	}
}

// A failure at any step of the swap puts everything back.
func TestRestore_FailureHalfway(t *testing.T) {
	out := newServer(t).create(t, "")
	boom := errors.New("boom")
	for n := 0; ; n++ {
		dir, o := oldServer(t)
		before := tree(t, dir)
		i, failed := 0, ""
		o.step = func(what string) error {
			if i++; i > n {
				failed = what
				return boom
			}
			return nil
		}
		res, err := Restore(context.Background(), out, o)
		if failed == "" {
			if err != nil {
				t.Fatal(err)
			}
			if n != 10 { // 3 created, 4 moved aside, 2 put in place, sync
				t.Errorf("%d steps, want 10", n)
			}
			return
		}
		if !errors.Is(err, boom) || len(res.Aside) != 0 || res.EnvFile != "" {
			t.Errorf("failure at %q: %v %+v", failed, err, res)
		}
		if after := tree(t, dir); after != before {
			t.Errorf("failure at %q:\n%s\nbefore:\n%s", failed, after, before)
		}
	}
}

// Run as root (scripts/dev-linux.sh test), the files stay the service's:
// with the owner of the ones there, or else of the data directory.
func TestBackupRestore_AsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	s := newServer(t)
	s.conn.Close()
	const uid, gid = 1234, 1235
	for _, p := range []string{filepath.Dir(s.db), s.db, s.key} {
		if err := os.Chown(p, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	owned := func(dir string) {
		t.Helper()
		es, _ := os.ReadDir(dir)
		for _, e := range es {
			fi, _ := e.Info()
			if st := fi.Sys().(*syscall.Stat_t); st.Uid != uid || st.Gid != gid {
				t.Errorf("%s belongs to %d:%d", e.Name(), st.Uid, st.Gid)
			}
		}
	}
	out := s.create(t, "")
	owned(filepath.Dir(s.db)) // SQLite's -wal and -shm too
	dir := t.TempDir()
	if err := os.Chown(dir, uid, gid); err != nil {
		t.Fatal(err)
	}
	o := RestoreOptions{DB: filepath.Join(dir, "relnet.db"), KeyFile: filepath.Join(dir, "relnet.key")}
	for range 2 { // into an empty directory, then over the source
		if _, err := Restore(context.Background(), out, o); err != nil {
			t.Fatal(err)
		}
		owned(dir)
		o.DB, o.KeyFile = s.db, s.key
		dir = filepath.Dir(s.db)
		if err := os.Chown(dir, 0, 0); err != nil { // the files decide, not the directory
			t.Fatal(err)
		}
	}
}

func TestRestore_RefusesLinks(t *testing.T) {
	out := newServer(t).create(t, "")
	dir, o := oldServer(t)
	victim := filepath.Join(t.TempDir(), "victim")
	write(t, victim, "victim")
	os.Remove(o.KeyFile)
	if err := os.Symlink(victim, o.KeyFile); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(context.Background(), out, o); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("link as the key: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(dir, "relnet.key")); err != nil || fi.Mode()&fs.ModeSymlink == 0 || read(t, victim) != "victim" {
		t.Error("the link or its target changed")
	}
}

// Secrets sealed with an older key do not make the right one wrong.
func TestCreate_CountsStaleSecrets(t *testing.T) {
	s := newServer(t)
	if _, err := s.conn.Exec(`INSERT INTO webhooks (id, network_pk, url, secret, created_at) SELECT 'wh_old', pk, 'http://x', ?, 1 FROM networks`,
		append([]byte{1}, make([]byte, 60)...)); err != nil {
		t.Fatal(err)
	}
	_, info, err := Create(context.Background(), s.options(""), filepath.Join(t.TempDir(), "b"))
	if err != nil || info.Stale != 1 {
		t.Fatalf("stale %d, %v; want 1", info.Stale, err)
	}
}

func TestReadPassphrase(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p")
	for data, want := range map[string]string{"a b\n": "a b", "x\r\n": "x", " y": " y", "": "", "\n": "", "a\nb\n": ""} {
		write(t, p, data)
		if got, err := ReadPassphrase(p); string(got) != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", data, got, err)
		}
	}
}
