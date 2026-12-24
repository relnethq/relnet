package sockopt

// opError names the socket option that failed.
type opError struct {
	op  string
	err error
}

func (e *opError) Error() string { return "sockopt: " + e.op + ": " + e.err.Error() }
func (e *opError) Unwrap() error { return e.err }
