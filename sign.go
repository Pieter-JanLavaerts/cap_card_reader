package main

import (
	"bytes"
	"crypto/des"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
)

func cmdSign(trace bool, args []string) error {
	flags := flag.NewFlagSet("sign", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	debug := flags.Bool("debug", false, "log card operations to stderr")
	date := flags.String("date", "", "three-byte transaction date in hex")
	if err := flags.Parse(args); err != nil || (flags.NArg() != 2 && flags.NArg() != 3) {
		return fmt.Errorf("usage: sign [-debug] [-date <hex>] <pin> <challenge>")
	}
	if *date != "" {
		if b, err := hex.DecodeString(*date); err != nil || len(b) != 3 {
			return fmt.Errorf("-date must contain exactly six hex digits")
		}
	}

	rawChallenge := flags.Arg(1)
	if flags.NArg() == 3 {
		rawChallenge += " " + flags.Arg(2)
	}
	challenge, err := normalizeSignChallenge(rawChallenge)
	if err != nil {
		return err
	}
	return cmdGenerateCAP(trace, *debug, flags.Arg(0), *date, challenge)
}

func normalizeSignChallenge(challenge string) (string, error) {
	if len(challenge) == 8 && challenge[4] == ' ' {
		challenge = challenge[:4] + challenge[5:]
	}
	if (len(challenge) != 6 && len(challenge) != 7) || !decimalDigits(challenge) {
		return "", fmt.Errorf("challenge must contain six or seven decimal digits (seven may be grouped as XXXX XXX)")
	}
	return challenge, nil
}

// Mode 2 + TDS uses DES CBC-MAC with the card cryptogram as the key.
// One six- or seven-digit challenge and its bit padding fit in a single DES block.
func signCryptogram(ac []byte, challenge string) ([]byte, error) {
	challenge, err := normalizeSignChallenge(challenge)
	if err != nil {
		return nil, err
	}
	key, err := des.NewCipher(ac)
	if err != nil {
		return nil, fmt.Errorf("TDS cryptogram key: %w", err)
	}
	padded := challenge + "8000000000"
	if len(challenge) == 7 {
		// An odd number of digits ends with an F nibble before bit padding.
		padded = challenge + "F80000000"
	}
	block := mustHex(padded)
	key.Encrypt(block, block)
	return block, nil
}

func decimalDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}

func validateSignApp(cd *CardData) error {
	dedicated := false
	for _, aid := range capAIDs {
		if bytes.Equal(cd.AID, aid) {
			dedicated = true
			break
		}
	}
	if !dedicated || len(cd.IPB) < 8 {
		return fmt.Errorf("sign requires a dedicated CAP applet with a 9F56 bit filter")
	}
	if cd.PrependPSN && len(cd.PSN) != 1 {
		return fmt.Errorf("sign requires the applet's PAN sequence number (5F34)")
	}

	return nil
}

// M/Chip Advance Issuer Guide §3.18 and appendix C describe the MAS4C
// terminal inputs. The card supplies 9F40 in the PDOL for the optimized flow.
func hasMAS4CTerminalInputs(pdol, cdol1 []dolEntry, mode string) bool {
	hasCapabilities := false
	for _, entry := range pdol {
		if entry.tag == 0x9F40 && entry.length == 5 {
			capabilities := fillTag(entry.tag, entry.length, mode, "")
			hasCapabilities = capabilities[0] == 0 && capabilities[1] == 0
		}
	}
	for _, entry := range cdol1 {
		if entry.tag == 0x9F35 && entry.length == 1 {
			return hasCapabilities && fillTag(entry.tag, entry.length, mode, "")[0] == 0x34
		}
	}
	return false
}

// A first GENERATE AC returning AAC has already closed the offline transaction.
// As in Identify, the token is derived from the first cryptogram.
func signCryptogramNeedsCompletion(cid, atc, ac []byte) (bool, error) {
	if len(cid) != 1 || len(atc) != 2 || len(ac) != 8 {
		return false, fmt.Errorf("invalid GENERATE AC field lengths (CID=%d, ATC=%d, AC=%d)", len(cid), len(atc), len(ac))
	}
	switch cid[0] & 0xC0 {
	case 0x00: // AAC
		return false, nil
	case 0x80: // ARQC
		return true, nil
	default:
		return false, fmt.Errorf("unexpected GENERATE AC cryptogram type (CID=%02X)", cid[0])
	}
}
