package main

import (
	"fmt"
	"testing"
)

func FuzzSignCode(f *testing.F) {
	f.Add(mustHex("800B80002A633FCCC4883A1C1F"), "012345")
	f.Add(mustHex("77149F2701009F3602002A9F2608633FCCC4883A1C1F"), "000000")
	f.Add([]byte{0x80, 0x0B}, "123456")
	f.Add(mustHex("800B80002A633FCCC4883A1C1F"), "12345")

	ipb := mustHex("0000FF000000000003FFFF")
	f.Fuzz(func(t *testing.T, response []byte, challenge string) {
		cid, atc, ac, iad, err := parseGenAC(response)
		if err != nil {
			return
		}
		if _, err := signCryptogramNeedsCompletion(cid, atc, ac); err != nil {
			return
		}
		signedAC, err := signCryptogram(ac, challenge)
		if err != nil {
			if _, err := normalizeSignChallenge(challenge); err == nil {
				t.Fatal("valid inputs failed to sign")
			}
			return
		}

		result, err := CAPTokenIPB(ipb, nil, cid, atc, signedAC, iad, 8)
		if err != nil {
			t.Fatal(err)
		}

		// This Belgian bitmap selects the low ATC byte and the low 18 MAC bits.
		macBits := (uint32(signedAC[5])&3)<<16 | uint32(signedAC[6])<<8 | uint32(signedAC[7])
		want := fmt.Sprintf("%08d", uint32(atc[1])<<18|macBits)
		if result.Token != want {
			t.Fatalf("code = %q, want %q", result.Token, want)
		}
	})
}
