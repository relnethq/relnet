//go:build m5red

package main

// M5 contract test of `relnet control migrate` (stream P),
// red until P lands. With RELNET_TEST_PG: SQLite → PostgreSQL → SQLite;
// without: SQLite → SQLite.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"net/http/httptest"
	"relnet/internal/clock/fake"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
	"time"
)

func TestM5Red_P_MigrateRoundTrip(t *testing.T) {
	ctx := context.Background()
	src := filepath.Join(t.TempDir(), "src.db")
	db, err := control.OpenDB(src)
	if err != nil {
		t.Fatal(err)
	}
	s := control.New(control.Config{DB: db, Clock: fake.New(time.Unix(1_700_000_000, 0))})
	hs := httptest.NewServer(s.Handler())
	tok, err := s.Bootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admin := &cc.Client{BaseURL: hs.URL, Token: tok}
	if _, err := admin.CreateNetwork(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	k, err := admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true, Tags: []string{"db"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		if _, err := (&cc.Client{BaseURL: hs.URL, Token: k.Key}).Register(ctx, cc.RegisterRequest{PublicKey: randKey(), Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	hs.Close()
	db.Close()

	mid := filepath.Join(t.TempDir(), "mid.db")
	if pgdbtest.Enabled() {
		mid = pgdbtest.DSN(t)
	}
	back := filepath.Join(t.TempDir(), "back.db")
	if err := migrateDB(ctx, src, mid, ""); err != nil {
		t.Fatalf("to %s: %v", mid, err)
	}
	if err := migrateDB(ctx, mid, back, ""); err != nil {
		t.Fatalf("back: %v", err)
	}
	if a, b := dump(t, src), dump(t, back); a != b {
		t.Fatalf("round trip differs:\n%s\n---\n%s", a, b)
	}
}

func randKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// dump is every row of every table, sorted.
func dump(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	var out []string
	for _, tbl := range tables {
		r, err := db.Query(`SELECT * FROM ` + tbl)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := r.Columns()
		for r.Next() {
			v := make([]any, len(cols))
			p := make([]any, len(cols))
			for i := range v {
				p[i] = &v[i]
			}
			r.Scan(p...)
			out = append(out, fmt.Sprintf("%s %v", tbl, v))
		}
		r.Close()
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}
