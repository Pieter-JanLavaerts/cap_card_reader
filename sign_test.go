package main

import (
	"bytes"
	"testing"
)

func TestSignCryptogram(t *testing.T) {
	// Cross-checked with OpenSSL DES using the padded block 0123458000000000.
	signedAC, err := signCryptogram(mustHex("633FCCC4883A1C1F"), "012345")
	if err != nil {
		t.Fatal(err)
	}
	want := mustHex("FE31411EF31E62B3")
	if !bytes.Equal(signedAC, want) {
		t.Fatalf("TDS cryptogram = %X, want %X", signedAC, want)
	}
}

func TestSignRejectsInvalidInputs(t *testing.T) {
	for _, challenge := range []string{"", "12345", "12345678", "12ab56", "-12345", "１２３４５６"} {
		if _, err := normalizeSignChallenge(challenge); err == nil {
			t.Errorf("accepted challenge %q", challenge)
		}
	}
}

func TestSignFirstCryptogram(t *testing.T) {
	for _, tt := range []struct {
		name       string
		response   string
		completion bool
		wantError  bool
	}{
		{"AAC", "800B0000011122334455667788", false, false},
		{"ARQC", "800B8000011122334455667788", true, false},
		{"unexpected CID", "800B4000011122334455667788", false, true},
		{"short cryptogram", "77139F2701009F360200019F260711223344556677", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cid, atc, ac, _, err := parseGenAC(mustHex(tt.response))
			if err != nil {
				t.Fatal(err)
			}
			completion, err := signCryptogramNeedsCompletion(cid, atc, ac)
			if completion != tt.completion || (err != nil) != tt.wantError {
				t.Fatalf("completion = %t, error = %v", completion, err)
			}
		})
	}
}

func TestMAS4CTerminalInputs(t *testing.T) {
	for _, tt := range []struct {
		pdol, cdol1 string
		want        bool
	}{
		{"9F4005", "9F3501", true},
		{"9F4004", "9F3501", false},
		{"9F3501", "9F3501", false},
		{"9F4005", "9F3704", false},
	} {
		pdol, err := parseDOL(mustHex(tt.pdol))
		if err != nil {
			t.Fatal(err)
		}
		cdol1, err := parseDOL(mustHex(tt.cdol1))
		if err != nil {
			t.Fatal(err)
		}
		if got := hasMAS4CTerminalInputs(pdol, cdol1, "CAP"); got != tt.want {
			t.Errorf("PDOL %s, CDOL1 %s: got %t, want %t", tt.pdol, tt.cdol1, got, tt.want)
		}
	}
}

func TestSignGroupedChallenge(t *testing.T) {
	for _, challenge := range []string{"0123 456", "0123456"} {
		signedAC, err := signCryptogram(mustHex("633FCCC4883A1C1F"), challenge)
		if err != nil {
			t.Fatal(err)
		}
		want := mustHex("CAC5223A28967CBA")
		if !bytes.Equal(signedAC, want) {
			t.Errorf("challenge %q: TDS cryptogram = %X, want %X", challenge, signedAC, want)
		}
	}
}
