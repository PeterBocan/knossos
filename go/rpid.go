package knonos

// MaxRPIDLen is the longest relying-party identifier, the DNS name limit.
const MaxRPIDLen = 253

// RPID is a relying-party identifier: the lowercase ASCII host name of the
// site. Internationalised names must already be punycode. Clients take it
// from the origin they are connected to, never from the server.
type RPID struct{ s string }

// NewRPID validates a host name: 1 to 253 bytes of dot-separated labels,
// each 1 to 63 bytes of a-z, 0-9 and '-', not starting or ending with '-'.
// Upper case, ports, schemes and a trailing dot are rejected.
func NewRPID(host string) (RPID, error) {
	if len(host) == 0 || len(host) > MaxRPIDLen {
		return RPID{}, ErrInvalidRPID
	}
	start := 0
	for i := 0; i <= len(host); i++ {
		if i < len(host) && host[i] != '.' {
			c := host[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return RPID{}, ErrInvalidRPID
			}
			continue
		}
		label := host[start:i]
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return RPID{}, ErrInvalidRPID
		}
		start = i + 1
	}
	return RPID{host}, nil
}

// MustRPID is NewRPID for constants; it panics on an invalid host.
func MustRPID(host string) RPID {
	r, err := NewRPID(host)
	if err != nil {
		panic(err)
	}
	return r
}

func (r RPID) String() string { return r.s }
