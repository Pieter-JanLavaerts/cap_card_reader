package main

import (
	"fmt"
	"strings"
	"time"

	pcsc "github.com/gballet/go-libpcsclite"
)

// Session wraps a single connected card and handles T=0 chaining
// (61xx GET RESPONSE, 6Cxx re-issue with corrected Le).
type Session struct {
	client *pcsc.Client
	card   *pcsc.Card
	Reader string
	trace  bool
}

// isSharingViolation reports whether an error is SCARD_E_SHARING_VIOLATION,
// which happens when another PC/SC client on the machine (notably Firefox's
// NSS smartcard module) is polling the same reader.
func isSharingViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "8010000b")
}

func Open(trace bool) (*Session, error) {
	client, err := pcsc.EstablishContext(pcsc.PCSCDSockName, pcsc.ScopeSystem)
	if err != nil {
		return nil, fmt.Errorf("connect to pcscd: %w", err)
	}
	readers, err := client.ListReaders()
	if err != nil {
		client.ReleaseContext()
		return nil, fmt.Errorf("list readers: %w", err)
	}
	if len(readers) == 0 {
		client.ReleaseContext()
		return nil, fmt.Errorf("no readers found")
	}

	// Connect, then claim a transaction so no other client can interleave
	// APDUs with ours. Both steps can lose a race against a polling client,
	// so retry briefly before giving up.
	var card *pcsc.Card
	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		card, lastErr = client.Connect(readers[0], pcsc.ShareShared, pcsc.ProtocolAny)
		if lastErr == nil {
			if lastErr = card.BeginTransaction(); lastErr == nil {
				break
			}
			card.Disconnect(pcsc.LeaveCard)
			card = nil
		}
		if !isSharingViolation(lastErr) {
			break
		}
		time.Sleep(time.Duration(50*(attempt+1)) * time.Millisecond)
	}
	if lastErr != nil || card == nil {
		client.ReleaseContext()
		if isSharingViolation(lastErr) {
			return nil, fmt.Errorf("card is held by another application (Firefox's smartcard "+
				"module is a common cause \u2014 close it or set security.osclientcerts.autoload=false "+
				"in about:config): %w", lastErr)
		}
		return nil, fmt.Errorf("connect to card in %q (is a card inserted?): %w", readers[0], lastErr)
	}
	return &Session{client: client, card: card, Reader: readers[0], trace: trace}, nil
}

func (s *Session) Close() {
	if s.card != nil {
		s.card.EndTransaction(pcsc.LeaveCard)
		s.card.Disconnect(pcsc.LeaveCard)
	}
	if s.client != nil {
		s.client.ReleaseContext()
	}
}

// Send transmits one command APDU and returns the response data and
// status word, transparently following 61xx/6Cxx under T=0.
func (s *Session) Send(cmd APDU) ([]byte, uint16, error) {
	raw := cmd.bytes()
	if s.trace {
		fmt.Printf("  > %s\n", traceHex(cmd, raw))
	}
	resp, _, err := s.card.Transmit(raw)
	if err != nil {
		return nil, 0, err
	}
	var body []byte
	for {
		if len(resp) < 2 {
			return nil, 0, fmt.Errorf("short response: %s", hexStr(resp))
		}
		sw1, sw2 := resp[len(resp)-2], resp[len(resp)-1]
		body = append(body, resp[:len(resp)-2]...)

		switch {
		case sw1 == 0x61: // more data available -> GET RESPONSE
			get := APDU{CLA: 0x00, INS: 0xC0, P1: 0x00, P2: 0x00, Le: int(sw2)}
			g := get.bytes()
			if s.trace {
				fmt.Printf("  > %s\n", hexStr(g))
			}
			resp, _, err = s.card.Transmit(g)
			if err != nil {
				return nil, 0, err
			}
		case sw1 == 0x6C: // wrong Le -> re-issue with exact length
			cmd.Le = int(sw2)
			r := cmd.bytes()
			if s.trace {
				fmt.Printf("  > %s\n", hexStr(r))
			}
			body = body[:0]
			resp, _, err = s.card.Transmit(r)
			if err != nil {
				return nil, 0, err
			}
		default:
			sw := uint16(sw1)<<8 | uint16(sw2)
			if s.trace {
				fmt.Printf("  < %s  [%s]\n", hexStr(body), swString(sw))
			}
			return body, sw, nil
		}
	}
}

// traceHex renders an APDU for the trace, masking the PIN block of a VERIFY
// (CLA 00, INS 20) so a shared trace never leaks the cardholder's PIN.
func traceHex(cmd APDU, raw []byte) string {
	if cmd.CLA == 0x00 && cmd.INS == 0x20 && len(cmd.Data) > 0 {
		masked := APDU{CLA: cmd.CLA, INS: cmd.INS, P1: cmd.P1, P2: cmd.P2,
			Data: make([]byte, len(cmd.Data)), Le: cmd.Le}
		for i := range masked.Data {
			masked.Data[i] = 0xEE // placeholder, not the real PIN block
		}
		return hexStr(masked.bytes()) + "   (PIN block masked)"
	}
	return hexStr(raw)
}
