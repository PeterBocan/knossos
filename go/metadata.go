package knonos

import (
	"bytes"
	"encoding/binary"
	"sort"
	"unicode/utf8"
)

// Platform is the kind of client, metadata key 2.
type Platform string

// The platforms.
const (
	PlatformWeb     Platform = "web"
	PlatformNative  Platform = "native"
	PlatformService Platform = "service"
)

// Metadata is what the client asserts about where a proof comes from. It
// is hashed into the proof, so it cannot be altered or removed, but it is a
// claim by the key holder: compare it with what the server observes.
//
// Absent fields are nil. A present byte string may be empty, so decoding
// sets present fields to non-nil slices.
type Metadata struct {
	Origin         *string           // key 1
	Platform       *Platform         // key 2
	DeviceID       *[16]byte         // key 3
	ClientVersion  *string           // key 4
	Challenge      []byte            // key 5
	ChannelBinding []byte            // key 6
	SiteToken      []byte            // key 7
	Ext            map[string]string // key 8; nil or empty when absent
}

const (
	majorUint  = 0
	majorBytes = 2
	majorText  = 3
	majorMap   = 5
)

func writeHead(out []byte, major byte, v uint64) []byte {
	m := major << 5
	switch {
	case v < 24:
		return append(out, m|byte(v))
	case v <= 0xff:
		return append(out, m|0x18, byte(v))
	case v <= 0xffff:
		return binary.BigEndian.AppendUint16(append(out, m|0x19), uint16(v))
	case v <= 0xffff_ffff:
		return binary.BigEndian.AppendUint32(append(out, m|0x1a), uint32(v))
	}
	return binary.BigEndian.AppendUint64(append(out, m|0x1b), v)
}

func writeBytes(out []byte, major byte, b []byte) []byte {
	return append(writeHead(out, major, uint64(len(b))), b...)
}

func (m *Metadata) count() uint64 {
	var n uint64
	for _, present := range []bool{
		m.Origin != nil, m.Platform != nil, m.DeviceID != nil, m.ClientVersion != nil,
		m.Challenge != nil, m.ChannelBinding != nil, m.SiteToken != nil, len(m.Ext) > 0,
	} {
		if present {
			n++
		}
	}
	return n
}

// Encode returns the deterministic CBOR encoding: zero bytes for empty
// metadata, otherwise a map with integer keys in ascending order.
func (m *Metadata) Encode() ([]byte, error) {
	if m == nil {
		return nil, nil
	}
	n := m.count()
	if n == 0 {
		return []byte{}, nil
	}
	out := writeHead(nil, majorMap, n)
	if m.Origin != nil {
		out = writeBytes(writeHead(out, majorUint, 1), majorText, []byte(*m.Origin))
	}
	if m.Platform != nil {
		out = writeBytes(writeHead(out, majorUint, 2), majorText, []byte(*m.Platform))
	}
	if m.DeviceID != nil {
		out = writeBytes(writeHead(out, majorUint, 3), majorBytes, m.DeviceID[:])
	}
	if m.ClientVersion != nil {
		out = writeBytes(writeHead(out, majorUint, 4), majorText, []byte(*m.ClientVersion))
	}
	if m.Challenge != nil {
		out = writeBytes(writeHead(out, majorUint, 5), majorBytes, m.Challenge)
	}
	if m.ChannelBinding != nil {
		out = writeBytes(writeHead(out, majorUint, 6), majorBytes, m.ChannelBinding)
	}
	if m.SiteToken != nil {
		out = writeBytes(writeHead(out, majorUint, 7), majorBytes, m.SiteToken)
	}
	if len(m.Ext) > 0 {
		out = writeHead(writeHead(out, majorUint, 8), majorMap, uint64(len(m.Ext)))
		// Deterministic CBOR orders keys by their encoded bytes, which puts
		// shorter keys first.
		type entry struct{ k, v []byte }
		entries := make([]entry, 0, len(m.Ext))
		for k, v := range m.Ext {
			entries = append(entries, entry{writeBytes(nil, majorText, []byte(k)), []byte(v)})
		}
		sort.Slice(entries, func(i, j int) bool { return bytes.Compare(entries[i].k, entries[j].k) < 0 })
		for _, e := range entries {
			out = writeBytes(append(out, e.k...), majorText, e.v)
		}
	}
	if len(out) > MaxMetadataLen {
		return nil, ErrMetadataTooLong
	}
	return out, nil
}

type reader struct {
	buf []byte
	pos int
}

func (r *reader) take(n uint64) ([]byte, error) {
	if n > uint64(len(r.buf)-r.pos) {
		return nil, ErrTruncated
	}
	out := r.buf[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return out, nil
}

var errNonCanonical = metadataError("non-canonical integer encoding")

func (r *reader) head() (byte, uint64, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, 0, err
	}
	major, info := b[0]>>5, b[0]&0x1f
	var v uint64
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info == 0x18:
		x, err := r.take(1)
		if err != nil {
			return 0, 0, err
		}
		if v = uint64(x[0]); v < 24 {
			return 0, 0, errNonCanonical
		}
	case info == 0x19:
		x, err := r.take(2)
		if err != nil {
			return 0, 0, err
		}
		if v = uint64(binary.BigEndian.Uint16(x)); v <= 0xff {
			return 0, 0, errNonCanonical
		}
	case info == 0x1a:
		x, err := r.take(4)
		if err != nil {
			return 0, 0, err
		}
		if v = uint64(binary.BigEndian.Uint32(x)); v <= 0xffff {
			return 0, 0, errNonCanonical
		}
	case info == 0x1b:
		x, err := r.take(8)
		if err != nil {
			return 0, 0, err
		}
		if v = binary.BigEndian.Uint64(x); v <= 0xffff_ffff {
			return 0, 0, errNonCanonical
		}
	default:
		return 0, 0, metadataError("indefinite or reserved length")
	}
	return major, v, nil
}

func (r *reader) expect(major byte, what string) (uint64, error) {
	m, v, err := r.head()
	if err != nil {
		return 0, err
	}
	if m != major {
		return 0, metadataError(what)
	}
	return v, nil
}

func (r *reader) bytes() ([]byte, error) {
	n, err := r.expect(majorBytes, "expected a byte string")
	if err != nil {
		return nil, err
	}
	b, err := r.take(n)
	if err != nil {
		return nil, err
	}
	return append([]byte{}, b...), nil
}

func (r *reader) text() (string, error) {
	n, err := r.expect(majorText, "expected a text string")
	if err != nil {
		return "", err
	}
	b, err := r.take(n)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", metadataError("text is not UTF-8")
	}
	return string(b), nil
}

// DecodeMetadata parses metadata, rejecting anything a deterministic
// encoder would not produce: an empty map, keys out of order or unknown,
// non-shortest heads, indefinite lengths, and ext keys out of order.
func DecodeMetadata(b []byte) (Metadata, error) {
	var md Metadata
	if len(b) > MaxMetadataLen {
		return md, ErrMetadataTooLong
	}
	if len(b) == 0 {
		return md, nil
	}
	r := &reader{buf: b}
	n, err := r.expect(majorMap, "metadata must be a map")
	if err != nil {
		return md, err
	}
	if n == 0 {
		return md, metadataError("empty map must be encoded as no bytes")
	}
	var last uint64
	for i := uint64(0); i < n; i++ {
		k, err := r.expect(majorUint, "map keys must be unsigned integers")
		if err != nil {
			return md, err
		}
		if k <= last {
			return md, metadataError("keys not in ascending order")
		}
		last = k
		switch k {
		case 1, 4:
			s, err := r.text()
			if err != nil {
				return md, err
			}
			if k == 1 {
				md.Origin = &s
			} else {
				md.ClientVersion = &s
			}
		case 2:
			s, err := r.text()
			if err != nil {
				return md, err
			}
			p := Platform(s)
			if p != PlatformWeb && p != PlatformNative && p != PlatformService {
				return md, metadataError("unknown platform")
			}
			md.Platform = &p
		case 3:
			raw, err := r.bytes()
			if err != nil {
				return md, err
			}
			if len(raw) != 16 {
				return md, metadataError("device_id must be 16 bytes")
			}
			md.DeviceID = (*[16]byte)(raw)
		case 5, 6, 7:
			raw, err := r.bytes()
			if err != nil {
				return md, err
			}
			switch k {
			case 5:
				md.Challenge = raw
			case 6:
				md.ChannelBinding = raw
			default:
				md.SiteToken = raw
			}
		case 8:
			if md.Ext, err = decodeExt(r); err != nil {
				return md, err
			}
		default:
			return md, metadataError("unknown key")
		}
	}
	if r.pos != len(b) {
		return md, ErrTrailingBytes
	}
	return md, nil
}

func decodeExt(r *reader) (map[string]string, error) {
	n, err := r.expect(majorMap, "ext must be a map")
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, metadataError("empty ext must be omitted")
	}
	ext := make(map[string]string)
	var previous []byte
	for i := uint64(0); i < n; i++ {
		start := r.pos
		k, err := r.text()
		if err != nil {
			return nil, err
		}
		encoded := r.buf[start:r.pos]
		if previous != nil && bytes.Compare(previous, encoded) >= 0 {
			return nil, metadataError("ext keys not in canonical order")
		}
		previous = encoded
		v, err := r.text()
		if err != nil {
			return nil, err
		}
		ext[k] = v
	}
	return ext, nil
}
