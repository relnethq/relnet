package relay

// Test-only access to the framing for package relay_test (raw clients,
// vectors, fuzzing).

var (
	ReadWS      = readWS
	AppendWSKey = appendWSKey
	AppendFrame = appendFrame
	ParseFrame  = parseFrame
	AcceptKey   = acceptKey
	ErrProtocol = errProtocol
)

const (
	OpBinary   = opBinary
	OpClose    = opClose
	OpPing     = opPing
	OpPong     = opPong
	MaxMessage = maxMessage
)
