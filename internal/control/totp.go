package control

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Two-factor sign-in of local accounts: TOTP (RFC 6238: SHA-1, 6 digits,
// 30 s, what every authenticator app speaks) and single-use recovery codes.
//
//   - Opt-in per person: POST /v1/me/totp stores a pending secret, POST
//     /v1/me/totp/confirm turns it on with a first code and returns the
//     recovery codes once.
//   - The secret is sealed with the master key, bound to its user; recovery
//     codes are stored hashed (80 random bits each).
//   - A code works once: totp_last_step only moves forward.
//   - Codes have their own rate limit per account, so that knowing the
//     password does not make guessing them practical.
//   - Lost phone and codes: an admin turns it off for anybody but an admin
//     (DELETE /v1/users/{id}/totp); relnet control reset-2fa, on the server,
//     for anyone.
//
// API tokens are not affected: they are credentials of their own.

const (
	totpStep          = 30 // seconds
	totpSkew          = 1  // steps accepted before and after the current one
	totpRecoveryCodes = 10
)

var (
	errTOTPRequired = errf(http.StatusUnauthorized, "totp_required", "this account needs a code from its authenticator app")
	errTOTPInvalid  = errf(http.StatusUnauthorized, "totp_invalid", "wrong or already used code")
	errTOTPEnabled  = errf(http.StatusConflict, "totp_enabled", "two-factor sign-in is already on; turn it off first")
	errTOTPNoSetup  = errf(http.StatusConflict, "totp_not_started", "two-factor setup was not started, or was started again; start over")
)

var totpB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func totpAD(userPK int64) []byte { return []byte("totp\x00" + strconv.FormatInt(userPK, 10)) }

// totpCode is the code of secret at a time step (RFC 4226 truncation).
func totpCode(secret []byte, step int64) string {
	mac := hmac.New(sha1.New, secret)
	_ = binary.Write(mac, binary.BigEndian, uint64(step))
	h := mac.Sum(nil)
	off := h[len(h)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[off:])&0x7fffffff)%1_000_000)
}

// matchTOTP returns the step around now whose code is code.
func matchTOTP(secret []byte, code string, now time.Time) (step int64, ok bool) {
	cur := now.Unix() / totpStep
	for s := cur - totpSkew; s <= cur+totpSkew; s++ {
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, s)), []byte(code)) == 1 {
			step, ok = s, true
		}
	}
	return step, ok
}

// normCode drops what people type or paste around a code.
func normCode(code string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "", "\t", "", "\n", "", "\r", "").Replace(code))
}

func hashRecovery(code string) string { return hex.EncodeToString(hashSecret(normCode(code))) }

// newRecoveryCodes returns the codes to show once and the JSON to store.
func newRecoveryCodes() (codes []string, stored string) {
	hashes := make([]string, totpRecoveryCodes)
	for i := range hashes {
		c := randString(10) // 16 base32 characters, 80 bits
		codes = append(codes, c[:4]+"-"+c[4:8]+"-"+c[8:12]+"-"+c[12:])
		hashes[i] = hashRecovery(c)
	}
	b, _ := json.Marshal(hashes)
	return codes, string(b)
}

func (s *Server) limitTOTP(userPK int64) error {
	if d := s.local.totpLimit.take(strconv.FormatInt(userPK, 10), time.Now()); d > 0 {
		return tooManyLogins(d)
	}
	return nil
}

// useTOTP spends code, a TOTP or a recovery code, as the second factor of
// user pk in tx. Without two-factor on it accepts anything.
func (s *Server) useTOTP(ctx context.Context, tx *sql.Tx, pk int64, code string) error {
	var (
		sealed   []byte
		enabled  sql.NullInt64
		recovery string
	)
	if err := tx.QueryRowContext(ctx, `SELECT totp_secret, totp_enabled_at, totp_recovery FROM users WHERE pk = ?`, pk).
		Scan(&sealed, &enabled, &recovery); err != nil {
		return err
	}
	if !enabled.Valid {
		return nil
	}
	code = normCode(code)
	if code == "" {
		return errTOTPRequired
	}
	// Each UPDATE checks what it replaces: of two requests with the same
	// code, one wins.
	var (
		res sql.Result
		err error
	)
	if len(code) == 6 {
		secret, oerr := s.wh.box.open(sealed, totpAD(pk))
		if oerr != nil {
			return oerr
		}
		step, ok := matchTOTP(secret, code, s.now())
		if !ok {
			return errTOTPInvalid
		}
		res, err = tx.ExecContext(ctx, `UPDATE users SET totp_last_step = ? WHERE pk = ? AND totp_last_step < ?`, step, pk, step)
	} else {
		var hashes []string
		if err := json.Unmarshal([]byte(recovery), &hashes); err != nil {
			return err
		}
		i := slices.Index(hashes, hashRecovery(code))
		if i < 0 {
			return errTOTPInvalid
		}
		left, _ := json.Marshal(slices.Delete(hashes, i, i+1))
		res, err = tx.ExecContext(ctx, `UPDATE users SET totp_recovery = ? WHERE pk = ? AND totp_recovery = ?`, string(left), pk, recovery)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errTOTPInvalid
	}
	return nil
}

// viaAdmin: an admin, for somebody else (data.via of user.totp_disabled).
const viaAdmin = "admin"

// emitTOTP emits user.totp_enabled or user.totp_disabled (by "" = the
// person themselves).
func (s *Server) emitTOTP(ctx context.Context, tx *sql.Tx, ch *txState, typ string, pk int64, by, via string) error {
	u, err := s.userByPK(ctx, tx, pk)
	if err != nil {
		return err
	}
	if by == "" {
		by = "user:" + u.Email
	}
	ch.emit(nil, typ, passwordEvent{u, by, via})
	return nil
}

// dropTOTP turns two-factor off (or forgets a pending setup); the event only
// if it was on.
func (s *Server) dropTOTP(ctx context.Context, tx *sql.Tx, ch *txState, pk int64, by, via string) error {
	u, err := s.userByPK(ctx, tx, pk)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = 0, totp_recovery = '[]' WHERE pk = ?`, pk); err != nil {
		return err
	}
	if !u.TOTPEnabled {
		return nil
	}
	return s.emitTOTP(ctx, tx, ch, EventUserTOTPDisabled, pk, by, via)
}

// asForbidden turns a 401 about the second factor into a 403: under /v1/me
// the session itself is fine.
func asForbidden(err error) error {
	if errors.Is(err, errTOTPRequired) || errors.Is(err, errTOTPInvalid) {
		e := err.(*apiError)
		return errf(http.StatusForbidden, e.Code, "%s", e.Detail)
	}
	return err
}

// checkMyPassword asks the signed-in person for their password again.
func (s *Server) checkMyPassword(ctx context.Context, c *caller, password string) error {
	// The limit of changing the password, for the same reason: not the one
	// of sign-in, or a taken session could lock its owner out.
	if d := s.local.changeLimit.take(c.user.ID, time.Now()); d > 0 {
		return tooManyLogins(d)
	}
	var stored sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE pk = ?`, c.user.pk).Scan(&stored); err != nil {
		return err
	}
	if !stored.Valid || len(password) > maxPassword || !checkPassword(stored.String, password) {
		return errf(http.StatusForbidden, "invalid_credentials", "the current password is wrong")
	}
	return nil
}

// startMyTOTP is POST /v1/me/totp {password}: a new secret, pending until
// confirmMyTOTP; it replaces an earlier pending one.
func (s *Server) startMyTOTP(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	if err := s.checkMyPassword(ctx, c, req.Password); err != nil {
		return 0, nil, err
	}
	secret := make([]byte, 20)
	_, _ = rand.Read(secret)
	res, err := s.execRetry(ctx, `UPDATE users SET totp_secret = ? WHERE pk = ? AND totp_enabled_at IS NULL`,
		s.wh.box.seal(secret, totpAD(c.user.pk)), c.user.pk)
	if err != nil {
		return 0, nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, nil, errTOTPEnabled
	}
	enc := totpB32.EncodeToString(secret)
	return http.StatusCreated, struct {
		Secret string `json:"secret"`
		URI    string `json:"uri"`
	}{enc, "otpauth://totp/relnet:" + url.PathEscape(c.user.Email) + "?secret=" + enc + "&issuer=relnet"}, nil
}

// confirmMyTOTP is POST /v1/me/totp/confirm {code}: turns two-factor on
// with a code of the pending secret; the person's other sessions end.
func (s *Server) confirmMyTOTP(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	ctx, pk := r.Context(), c.user.pk
	var (
		sealed  []byte
		enabled sql.NullInt64
	)
	if err := s.db.QueryRowContext(ctx, `SELECT totp_secret, totp_enabled_at FROM users WHERE pk = ?`, pk).Scan(&sealed, &enabled); err != nil {
		return 0, nil, err
	}
	if enabled.Valid {
		return 0, nil, errTOTPEnabled
	}
	if len(sealed) == 0 {
		return 0, nil, errTOTPNoSetup
	}
	secret, err := s.wh.box.open(sealed, totpAD(pk))
	if err != nil {
		return 0, nil, err
	}
	step, ok := matchTOTP(secret, normCode(req.Code), s.now())
	if !ok {
		return 0, nil, asForbidden(errTOTPInvalid)
	}
	codes, stored := newRecoveryCodes()
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		// Only the secret the code was checked against, still pending.
		res, err := tx.ExecContext(ctx, `UPDATE users SET totp_enabled_at = ?, totp_last_step = ?, totp_recovery = ?
			WHERE pk = ? AND totp_enabled_at IS NULL AND totp_secret = ?`, ms(s.now()), step, stored, pk, sealed)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errTOTPNoSetup
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE user_pk = ? AND pk <> ?`, pk, c.tokenPK); err != nil {
			return err
		}
		return s.emitTOTP(ctx, tx, ch, EventUserTOTPEnabled, pk, "", viaAccount)
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}{codes}, nil
}

// disableMyTOTP is POST /v1/me/totp/disable {password, code}: both factors
// again, so a borrowed session cannot turn it off.
func (s *Server) disableMyTOTP(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	if err := s.checkMyPassword(ctx, c, req.Password); err != nil {
		return 0, nil, err
	}
	if err := s.limitTOTP(c.user.pk); err != nil {
		return 0, nil, err
	}
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		if err := s.useTOTP(ctx, tx, c.user.pk, req.Code); err != nil {
			return err
		}
		return s.dropTOTP(ctx, tx, ch, c.user.pk, "", viaAccount)
	})
	if err != nil {
		return 0, nil, asForbidden(err)
	}
	return http.StatusNoContent, nil, nil
}

// resetUserTOTP is DELETE /v1/users/{id}/totp: an admin turns two-factor
// off for somebody who lost it. Not for admin accounts: it would
// let a borrowed admin session drop its own second factor.
func (s *Server) resetUserTOTP(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` WHERE id = ?`, r.PathValue("id")))
		if errors.Is(err, sql.ErrNoRows) {
			return notFound("user")
		}
		if err != nil {
			return err
		}
		if u.Role != nil && *u.Role == roleAdmin {
			return errf(http.StatusForbidden, "admin_totp",
				"an admin turns it off in their own account, or with relnet control reset-2fa on the server")
		}
		return s.dropTOTP(ctx, tx, ch, u.pk, c.aclAuthor(), viaAdmin)
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

// ResetTOTP turns two-factor sign-in off for the local account email of db
// (opened with OpenDB) and ends its sessions (relnet control reset-2fa).
func ResetTOTP(ctx context.Context, db *sql.DB, email string) error {
	s := offlineServer(ctx, db)
	email = strings.ToLower(strings.TrimSpace(email))
	return s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		var pk int64
		err := tx.QueryRowContext(ctx, `SELECT pk FROM users WHERE email = ? AND role IS NOT NULL`, email).Scan(&pk)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("no local account with email %s", email)
		}
		if err != nil {
			return err
		}
		if err := s.dropTOTP(ctx, tx, ch, pk, "server", viaServer); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE user_pk = ?`, pk)
		return err
	})
}
