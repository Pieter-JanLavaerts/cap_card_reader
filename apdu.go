package main

import (
	"fmt"
	"strings"
)

// APDU is a command APDU. Le == -1 means "no Le byte" (T=0 case 3/4:
// the card replies 61 La and we fetch with GET RESPONSE). Le == 0
// means "up to 256 bytes".
type APDU struct {
	CLA, INS, P1, P2 byte
	Data             []byte
	Le               int
}

func (a APDU) bytes() []byte {
	out := []byte{a.CLA, a.INS, a.P1, a.P2}
	if len(a.Data) > 0 {
		out = append(out, byte(len(a.Data)))
		out = append(out, a.Data...)
	}
	if a.Le >= 0 {
		out = append(out, byte(a.Le)) // 0 encodes 256
	}
	return out
}

func hexStr(b []byte) string {
	var sb strings.Builder
	for i, x := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02X", x)
	}
	return sb.String()
}

// swString renders a status word with a short meaning where known.
func swString(sw uint16) string {
	switch {
	case sw == 0x9000:
		return "9000 OK"
	case sw>>8 == 0x61:
		return fmt.Sprintf("61%02X (bytes available)", byte(sw))
	case sw>>8 == 0x63 && (sw&0xF0) == 0xC0:
		return fmt.Sprintf("63C%X (verify failed, %d tries left)", sw&0x0F, sw&0x0F)
	case sw == 0x6982:
		return "6982 (security status not satisfied)"
	case sw == 0x6983:
		return "6983 (auth method blocked / PIN blocked)"
	case sw == 0x6984:
		return "6984 (referenced data invalid)"
	case sw == 0x6985:
		return "6985 (conditions of use not satisfied)"
	case sw == 0x6A82:
		return "6A82 (file/app not found)"
	case sw == 0x6A83:
		return "6A83 (record not found)"
	case sw == 0x6A86:
		return "6A86 (incorrect P1/P2)"
	case sw == 0x6D00:
		return "6D00 (instruction not supported)"
	case sw == 0x6E00:
		return "6E00 (class not supported)"
	default:
		return fmt.Sprintf("%04X", sw)
	}
}
