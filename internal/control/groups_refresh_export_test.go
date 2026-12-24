package control

import "context"

// Test-only access to the group refresh (stream G, M6) for package
// control_test.

// SweepGroups runs one sweep of the group refresh (what the leader does
// every minute).
func (s *Server) SweepGroups(ctx context.Context) error { return s.sweepGroups(ctx) }

// StoredRefreshToken opens the refresh token stored for the user with
// email ("" = none): tests check it never leaks.
func (s *Server) StoredRefreshToken(ctx context.Context, email string) (string, error) {
	var (
		pk     int64
		sealed []byte
	)
	if err := s.db.QueryRowContext(ctx, `SELECT pk, idp_refresh FROM users WHERE email = ?`, email).Scan(&pk, &sealed); err != nil {
		return "", err
	}
	if sealed == nil {
		return "", nil
	}
	b, err := s.wh.box.open(sealed, refreshAD(pk))
	return string(b), err
}
