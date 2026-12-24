package control

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func randString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return strings.ToLower(b32.EncodeToString(b))
}

// newID returns a prefixed opaque ID such as "node_k3v...".
func newID(prefix string) string { return prefix + "_" + randString(10) }

// newSecret returns a bearer secret and the hash stored in the database.
func newSecret(prefix string) (secret string, hash []byte) {
	secret = prefix + "_" + randString(32)
	return secret, hashSecret(secret)
}

func hashSecret(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

var (
	dnsLabel  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	ttlFormat = regexp.MustCompile(`^([0-9]+d)?([0-9]+h)?([0-9]+m)?([0-9]+s)?$`)
	subjectRe = regexp.MustCompile(`^([a-z][a-z0-9-]{0,31}):([A-Za-z0-9._@+-]{1,128})$`)
)

// parseTTL accepts "90s", "30m", "1h30m", "7d".
func parseTTL(s string) (time.Duration, error) {
	if len(s) < 2 || !ttlFormat.MatchString(s) {
		return 0, errors.New("must be a duration like 90s, 30m, 1h or 7d")
	}
	var days int64
	if i := strings.IndexByte(s, 'd'); i >= 0 {
		days, _ = strconv.ParseInt(s[:i], 10, 64)
		s = s[i+1:]
	}
	d := time.Duration(days) * 24 * time.Hour
	if s != "" {
		rest, err := time.ParseDuration(s)
		if err != nil {
			return 0, err
		}
		d += rest
	}
	if d <= 0 {
		return 0, errors.New("must be positive")
	}
	return d, nil
}

func formatTTL(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	s := d.String()
	s = strings.TrimSuffix(s, "0s")
	s = strings.TrimSuffix(s, "0m")
	return s
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }

func optTime(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromMS(v.Int64)
	return &t
}

func nullMS(t *time.Time) sql.NullInt64 {
	if t == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: ms(*t), Valid: true}
}

func optString(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	return &v.String
}

// ---- errors ----

// apiError is rendered as RFC 9457 problem details.
type apiError struct {
	Status int          `json:"status"`
	Code   string       `json:"code"`
	Title  string       `json:"title"`
	Detail string       `json:"detail,omitempty"`
	Errors []fieldError `json:"errors,omitempty"`
	// Validation is the AclValidation of a 422 acl_invalid/acl_test_failed
	// (M4).
	Validation any `json:"validation,omitempty"`
	// NodesToDisable is the list of a 409 members_have_nodes (M5.1).
	NodesToDisable any `json:"nodes_to_disable,omitempty"`
	// headers are set on the response (e.g. Retry-After on a 429).
	headers http.Header
}

type fieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (e *apiError) Error() string { return e.Code + ": " + e.Detail }

func errf(status int, code, format string, a ...any) *apiError {
	return &apiError{Status: status, Code: code, Title: http.StatusText(status), Detail: fmt.Sprintf(format, a...)}
}

var (
	errUnauthorized = errf(http.StatusUnauthorized, "unauthorized", "missing or invalid credential")
	errForbidden    = errf(http.StatusForbidden, "forbidden", "this credential cannot perform this operation")
	// M4 (PROTOCOL-M4 "Rotation", "Key expiry"). key_expired is a 403, not a
	// 401: M3 agents delete their state on a 401.
	errKeyExpired = errf(http.StatusForbidden, "key_expired",
		"this node's key expired; renew it (relnet nodes renew) or sign in again (relnet up -login)")
	errKeyReused = errf(http.StatusUnauthorized, "key_reused",
		"this node key was retired by a key rotation; its use was reported")
)

func notFound(what string) *apiError {
	return errf(http.StatusNotFound, "not_found", "%s not found", what)
}

// validation collects field errors into a single 422.
type validation []fieldError

func (v *validation) add(field, format string, a ...any) {
	*v = append(*v, fieldError{Field: field, Message: fmt.Sprintf(format, a...)})
}

func (v validation) err() error {
	if len(v) == 0 {
		return nil
	}
	e := errf(http.StatusUnprocessableEntity, "validation_failed", "request failed validation")
	e.Errors = v
	return e
}

func writeProblem(w http.ResponseWriter, e *apiError) {
	for k, v := range e.headers {
		w.Header()[k] = v
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(e.Status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(struct {
		Type string `json:"type"`
		*apiError
	}{"urn:relnet:error:" + e.Code, e})
}

// decodeJSON reads a JSON body strictly: unknown fields are an error.
func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errf(http.StatusBadRequest, "invalid_request", "invalid JSON body: %v", err)
	}
	if dec.More() {
		return errf(http.StatusBadRequest, "invalid_request", "invalid JSON body: trailing data")
	}
	return nil
}

// ---- pagination ----

type page struct {
	limit int
	after int64 // pk
}

func parsePage(r *http.Request) (page, error) {
	p := page{limit: 50}
	q := r.URL.Query()
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 200 {
			return p, errf(http.StatusBadRequest, "invalid_request", "limit must be between 1 and 200")
		}
		p.limit = n
	}
	if s := q.Get("cursor"); s != "" {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err == nil {
			p.after, err = strconv.ParseInt(string(b), 10, 64)
		}
		if err != nil {
			return p, errf(http.StatusBadRequest, "invalid_request", "invalid cursor")
		}
	}
	return p, nil
}

type list[T any] struct {
	Data       []T     `json:"data"`
	NextCursor *string `json:"next_cursor"`
}

// makeList trims the extra row fetched to detect a next page.
// Callers query limit+1 rows ordered by pk.
func makeList[T any](items []T, pks []int64, p page) list[T] {
	l := list[T]{Data: items}
	if l.Data == nil {
		l.Data = []T{}
	}
	if len(items) > p.limit {
		l.Data = items[:p.limit]
		c := base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(pks[p.limit-1], 10)))
		l.NextCursor = &c
	}
	return l
}
