package sockopt

// New implements NewFunc (stream C, C3/C4): the Bypass of this OS, built
// by the per-GOOS newBypass (nil where there is none).
func New(mark uint32) Bypass { return newBypass(mark) }
