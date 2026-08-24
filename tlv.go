package main

import "fmt"

// TLV is a BER-TLV object. For constructed tags, Children is populated and
// Value holds the raw encoding of those children.
type TLV struct {
	Tag      uint32 // full tag, e.g. 0x9F36, 0x6F, 0x70
	Value    []byte // primitive value, or raw bytes of children
	Children []TLV  // populated when the tag is constructed
}

// ParseTLVs parses a sequence of BER-TLV objects at the top level. On
// malformed input it returns whatever was parsed so far plus an error;
// it never panics or indexes past the buffer.
func ParseTLVs(b []byte) ([]TLV, error) {
	var out []TLV
	i := 0
	for i < len(b) {
		// Skip filler bytes between objects at any level.
		if b[i] == 0x00 || b[i] == 0xFF {
			i++
			continue
		}
		tag, ni, err := readTag(b, i)
		if err != nil {
			return out, err
		}
		i = ni
		length, ni, err := readLen(b, i)
		if err != nil {
			return out, err
		}
		i = ni
		if i+length > len(b) {
			return out, fmt.Errorf("tlv value overruns buffer: tag %X len %d", tag, length)
		}
		val := b[i : i+length]
		i += length

		t := TLV{Tag: tag, Value: val}
		if constructed(tag) {
			children, err := ParseTLVs(val)
			t.Children = children
			if err != nil {
				out = append(out, t)
				return out, err
			}
		}
		out = append(out, t)
	}
	return out, nil
}

// Find does a depth-first search of t and its children for tag.
func (t TLV) Find(tag uint32) (TLV, bool) {
	if t.Tag == tag {
		return t, true
	}
	for _, c := range t.Children {
		if r, ok := c.Find(tag); ok {
			return r, true
		}
	}
	return TLV{}, false
}

// FindTLV does a depth-first search of a slice of TLVs for tag.
func FindTLV(list []TLV, tag uint32) (TLV, bool) {
	for _, t := range list {
		if r, ok := t.Find(tag); ok {
			return r, true
		}
	}
	return TLV{}, false
}

// readTag decodes a (possibly multi-byte) BER tag starting at index i and
// returns the accumulated tag value plus the next index.
func readTag(b []byte, i int) (uint32, int, error) {
	if i >= len(b) {
		return 0, i, fmt.Errorf("truncated tag")
	}
	first := b[i]
	tag := uint32(first)
	i++
	if first&0x1F == 0x1F { // multi-byte tag
		for {
			if i >= len(b) {
				return 0, i, fmt.Errorf("truncated multi-byte tag")
			}
			bb := b[i]
			tag = tag<<8 | uint32(bb)
			i++
			if bb&0x80 == 0 { // last tag byte has high bit clear
				break
			}
		}
	}
	return tag, i, nil
}

// readLen decodes a BER length starting at index i and returns the length
// plus the next index. The 0x80 indefinite form is treated as an error.
func readLen(b []byte, i int) (int, int, error) {
	if i >= len(b) {
		return 0, i, fmt.Errorf("truncated length")
	}
	first := b[i]
	i++
	if first < 0x80 {
		return int(first), i, nil
	}
	switch first {
	case 0x81:
		if i >= len(b) {
			return 0, i, fmt.Errorf("truncated 1-byte length")
		}
		n := int(b[i])
		return n, i + 1, nil
	case 0x82:
		if i+1 >= len(b) {
			return 0, i, fmt.Errorf("truncated 2-byte length")
		}
		n := int(b[i])<<8 | int(b[i+1])
		return n, i + 2, nil
	default:
		return 0, i, fmt.Errorf("unsupported length byte %02X", first)
	}
}

// firstByteOf returns the most-significant byte of a tag.
func firstByteOf(tag uint32) byte {
	for tag > 0xFF {
		tag >>= 8
	}
	return byte(tag)
}

// constructed reports whether a tag is constructed (bit 6 of the first tag byte).
func constructed(tag uint32) bool {
	return firstByteOf(tag)&0x20 != 0
}
