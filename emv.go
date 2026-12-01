package main

import (
	"fmt"
	"math/big"
	"strings"
)

// Named EMV tags.
const (
	tagPAN      uint32 = 0x5A
	tagExpiry   uint32 = 0x5F24
	tagName     uint32 = 0x5F20
	tagTrack2   uint32 = 0x57
	tagAIP      uint32 = 0x82
	tagAFL      uint32 = 0x94
	tagCDOL1    uint32 = 0x8C
	tagCDOL2    uint32 = 0x8D
	tagATC      uint32 = 0x9F36
	tagPINTries uint32 = 0x9F17
	tagCID      uint32 = 0x9F27
	tagAC       uint32 = 0x9F26
	tagIAD      uint32 = 0x9F10
	tagIPB      uint32 = 0x9F56 // Issuer Proprietary Bitmap
	tagPSN      uint32 = 0x5F34 // PAN Sequence Number
	tagIAF      uint32 = 0x9F55 // Issuer Authentication Flags
	tag9F55     uint32 = 0x9F55
	tagFCI      uint32 = 0x6F
	tagFCIProp  uint32 = 0xA5
	tagLabel    uint32 = 0x50
	tagRespF2   uint32 = 0x77 // response template format 2
	tagRespF1   uint32 = 0x80 // response template format 1
	tagRecord   uint32 = 0x70
	tagPDOL     uint32 = 0x9F38
)

// knownAID is the LBG payment application AID (fallback when discovery fails).
var knownAID = []byte{0xA0, 0x00, 0x00, 0x03, 0x86, 0x10, 0x10}

// pseName is the contact Payment System Environment DF name.
const pseName = "1PAY.SYS.DDF01"

// capAIDs are the dedicated CAP applets, in the order real CAP readers try them
// (per Drimer/Murdoch/Anderson "Optimised to Fail"). NatWest = ...048002,
// Barclays/HBOS/LBG = ...038002. These, NOT the ...1010 payment applet, carry
// the CDOL1/CDOL2 and the 9F56 CAP bit filter the reader actually uses.
var capAIDs = [][]byte{
	mustHex("A0000000038002"),
	mustHex("A0000000048002"),
	mustHex("A0000002040000"),
}

// ---------------------------------------------------------------------------
// Command builders
// ---------------------------------------------------------------------------

// selectByName issues SELECT by DF name (P1=04). Le=-1 (T=0 case 4).
func selectByName(aid []byte) APDU {
	return APDU{CLA: 0x00, INS: 0xA4, P1: 0x04, P2: 0x00, Data: aid, Le: -1}
}

// selectFile is SELECT by name; identical shape, used for the PSE.
func selectFile(id []byte) APDU {
	return selectByName(id)
}

// readRecord reads record rec from the given SFI.
func readRecord(sfi, rec byte) APDU {
	return APDU{CLA: 0x00, INS: 0xB2, P1: rec, P2: sfi<<3 | 0x04, Le: 0}
}

// getData reads a primitive data object (GET DATA).
func getData(tag uint16) APDU {
	return APDU{CLA: 0x80, INS: 0xCA, P1: byte(tag >> 8), P2: byte(tag), Le: 0}
}

// getProcessingOptions issues GPO with the PDOL-derived data wrapped in 83.
func getProcessingOptions(pdol []byte) APDU {
	data := append([]byte{0x83, byte(len(pdol))}, pdol...)
	return APDU{CLA: 0x80, INS: 0xA8, P1: 0x00, P2: 0x00, Data: data, Le: -1}
}

// verifyPIN issues VERIFY (plaintext PIN, P2=80). MUTATING (uses a PIN try).
func verifyPIN(block []byte) APDU {
	return APDU{CLA: 0x00, INS: 0x20, P1: 0x00, P2: 0x80, Data: block, Le: -1}
}

// generateAC issues GENERATE AC. MUTATING (increments the ATC). p1=0x80 = ARQC.
func generateAC(p1 byte, cdolData []byte) APDU {
	return APDU{CLA: 0x80, INS: 0xAE, P1: p1, P2: 0x00, Data: cdolData, Le: -1}
}

// ---------------------------------------------------------------------------
// PIN block (ISO format 2, plaintext — the form EMV VERIFY uses)
// ---------------------------------------------------------------------------

// pinBlock builds an 8-byte ISO-2 plaintext PIN block, e.g. "1234" ->
// 24 12 34 FF FF FF FF FF.
func pinBlock(pin string) ([]byte, error) {
	n := len(pin)
	if n < 4 || n > 12 {
		return nil, fmt.Errorf("PIN length %d out of range 4..12", n)
	}
	for _, c := range pin {
		if c < '0' || c > '9' {
			return nil, fmt.Errorf("PIN must be digits only")
		}
	}
	block := []byte{0x20 | byte(n), 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	// Pack digits two per byte, high nibble first, starting at byte 1.
	for i := 0; i < n; i++ {
		d := byte(pin[i] - '0')
		bi := 1 + i/2
		if i%2 == 0 {
			block[bi] = d<<4 | 0x0F
		} else {
			block[bi] = block[bi]&0xF0 | d
		}
	}
	return block, nil
}

// ---------------------------------------------------------------------------
// DOL (Data Object List) handling — CDOL1, CDOL2, PDOL
// ---------------------------------------------------------------------------

type dolEntry struct {
	tag    uint32
	length int
}

// parseDOL parses a DOL: a concatenation of (tag, length) pairs. The tag uses
// the same multi-byte rules as a TLV tag; the length is a single byte.
func parseDOL(b []byte) ([]dolEntry, error) {
	var out []dolEntry
	i := 0
	for i < len(b) {
		tag, ni, err := readTag(b, i)
		if err != nil {
			return out, err
		}
		i = ni
		if i >= len(b) {
			return out, fmt.Errorf("truncated DOL length for tag %X", tag)
		}
		out = append(out, dolEntry{tag: tag, length: int(b[i])})
		i++
	}
	return out, nil
}

type dolFill struct {
	Name string
	Hex  string
}

// buildDOL fills a DOL with CAP defaults and returns the
// concatenated data plus a trace of what was supplied per entry.
func buildDOL(entries []dolEntry, mode, dateOverride string) ([]byte, []dolFill) {
	var data []byte
	var trace []dolFill
	for _, e := range entries {
		v := fillTag(e.tag, e.length, mode, dateOverride)
		data = append(data, v...)
		trace = append(trace, dolFill{Name: tagName2(e.tag), Hex: hexStr(v)})
	}
	return data, trace
}

// capMode returns the DOL-fill / IPB profile for an application, keyed on RID.
func capMode(aid []byte) string {
	if len(aid) >= 5 && aid[0] == 0xA0 && aid[1] == 0x00 &&
		aid[2] == 0x00 && aid[3] == 0x00 && aid[4] == 0x03 {
		return "VISA"
	}
	return "CAP" // Mastercard / M-Chip and domestic schemes
}

// visaDefaultIPB is the Visa DPA default Issuer Proprietary Bitmap used by CAP
// readers when the card carries none (from zoobab/EMVCAP). Mastercard has no
// published default: its IPB must come from the card's own records.
var visaDefaultIPB = mustHex("0000FFFFFF0000000000000000000020B938")

// fillTag returns the exact bytes a CAP reader supplies for one CDOL tag,
// following zoobab/EMVCAP dol_filling for identify (mode 1, UN and amount 0).
func fillTag(tag uint32, length int, mode, dateOverride string) []byte {
	hexval := ""
	switch tag {
	case 0x95: // TVR: offline data authentication was not performed
		hexval = "8000000000"
	case 0x9A: // Transaction Date
		if dateOverride != "" {
			hexval = dateOverride
		} else if mode == "VISA" || mode == "DPA" {
			hexval = "010101"
		}
	case 0x9F33: // Terminal Capabilities: IC contact + plaintext PIN
		hexval = "208000"
	case 0x9F34: // CVM Results
		if mode == "CAP" || mode == "DPA" {
			hexval = "010002"
		} else {
			hexval = "000000"
		}
	case 0x9F35: // Terminal Type
		hexval = "34"
	case 0x8A: // Authorisation Response Code: "Z3" unable to go online
		hexval = "5A33"
	}
	if hexval != "" {
		if b, err := hexBytes(hexval); err == nil && len(b) == length {
			return b
		}
	}
	return make([]byte, length) // default: zeros
}

// fit sizes v to exactly length bytes: right-aligned, zero-padded on the left,
// or truncated to the low-order bytes when too long.
func fit(v []byte, length int) []byte {
	out := make([]byte, length)
	if len(v) >= length {
		copy(out, v[len(v)-length:])
	} else {
		copy(out[length-len(v):], v)
	}
	return out
}

// tagName2 gives a short human name for a tag, for tracing.
func tagName2(tag uint32) string {
	switch tag {
	case 0x9F02:
		return "9F02 Amount"
	case 0x9F03:
		return "9F03 AmountOther"
	case 0x9F1A:
		return "9F1A CountryCode"
	case 0x95:
		return "95 TVR"
	case 0x5F2A:
		return "5F2A CurrencyCode"
	case 0x9A:
		return "9A TxnDate"
	case 0x9C:
		return "9C TxnType"
	case 0x9F37:
		return "9F37 UN"
	case 0x9F35:
		return "9F35 TerminalType"
	case 0x9F34:
		return "9F34 CVMResults"
	case 0x9F33:
		return "9F33 TermCapabilities"
	default:
		return fmt.Sprintf("%X", tag)
	}
}

// ---------------------------------------------------------------------------
// Reading the application (non-mutating)
// ---------------------------------------------------------------------------

// CardData holds everything discovered from the application.
type CardData struct {
	AID        []byte
	Label      string
	AIP        []byte
	AFL        []byte
	Primitives map[uint32][]byte // first value wins
	PDOL       []dolEntry
	CDOL1      []byte
	IPB        []byte // 9F56
	PAN        []byte
	Expiry     []byte
	Name       string
	ATC        []byte
	PINTries   int
	PSN        []byte // 5F34 PAN Sequence Number
	PrependPSN bool   // 9F55 Issuer Authentication Flags bit 0x40 set
}

// discoverAID selects the CAP applet the real reader would use. It tries the
// dedicated CAP AIDs first (the ...8002 applets), then falls back to the PSE
// payment applet. Only SELECT is used here (non-mutating).
func discoverAID(s *Session) []byte {
	for _, aid := range capAIDs {
		if _, sw, err := s.Send(selectByName(aid)); err == nil && sw == 0x9000 {
			return aid
		}
	}
	data, sw, err := s.Send(selectFile([]byte(pseName)))
	if err != nil || sw != 0x9000 {
		return knownAID
	}
	tlvs, _ := ParseTLVs(data)
	sfiT, ok := FindTLV(tlvs, 0x88)
	if !ok || len(sfiT.Value) < 1 {
		return knownAID
	}
	sfi := sfiT.Value[0]
	for rec := byte(1); rec <= 16; rec++ {
		rd, sw, err := s.Send(readRecord(sfi, rec))
		if err != nil || sw != 0x9000 {
			break
		}
		rt, _ := ParseTLVs(rd)
		if aidT, ok := FindTLV(rt, 0x4F); ok && len(aidT.Value) > 0 {
			return append([]byte(nil), aidT.Value...)
		}
	}
	return knownAID
}

// ReadApp performs SELECT + GPO + READ RECORD + GET DATA, without ever
// sending VERIFY or GENERATE AC, so the card's ATC is not changed.
func ReadApp(s *Session) (*CardData, error) {
	cd := &CardData{Primitives: map[uint32][]byte{}}

	cd.AID = discoverAID(s)

	// 1. SELECT the application; parse FCI for label and PDOL.
	fci, sw, err := s.Send(selectByName(cd.AID))
	if err != nil {
		return nil, fmt.Errorf("SELECT app: %w", err)
	}
	if sw != 0x9000 {
		return nil, fmt.Errorf("SELECT app: %s", swString(sw))
	}
	fciTLVs, _ := ParseTLVs(fci)
	if t, ok := FindTLV(fciTLVs, tagLabel); ok {
		cd.Label = strings.TrimRight(string(t.Value), " ")
	}
	var pdol []byte
	if t, ok := FindTLV(fciTLVs, tagPDOL); ok {
		cd.PDOL, _ = parseDOL(t.Value)
		pdol, _ = buildDOL(cd.PDOL, capMode(cd.AID), "")
	}

	// 2. GET PROCESSING OPTIONS.
	gpo, sw, err := s.Send(getProcessingOptions(pdol))
	if err != nil {
		return nil, fmt.Errorf("GPO: %w", err)
	}
	if sw != 0x9000 {
		return nil, fmt.Errorf("GPO: %s", swString(sw))
	}
	aip, afl, err := parseGPO(gpo)
	if err != nil {
		return nil, err
	}
	cd.AIP, cd.AFL = aip, afl

	// 3. Walk the AFL and read all records, merging primitives.
	if len(afl)%4 != 0 {
		return nil, fmt.Errorf("AFL length %d not a multiple of 4", len(afl))
	}
	for i := 0; i+4 <= len(afl); i += 4 {
		sfi := afl[i] >> 3
		first, last := afl[i+1], afl[i+2]
		for rec := first; rec <= last && rec != 0; rec++ {
			rd, sw, err := s.Send(readRecord(sfi, rec))
			if err != nil {
				return nil, fmt.Errorf("READ RECORD sfi %d rec %d: %w", sfi, rec, err)
			}
			if sw != 0x9000 {
				continue // some records in the range may be absent
			}
			rt, _ := ParseTLVs(rd)
			mergePrimitives(rt, cd.Primitives)
		}
	}

	// 4. GET DATA for ATC, PIN tries, and IPB if not already present.
	if v, ok := getDataValue(s, uint16(tagATC)); ok {
		cd.Primitives[tagATC] = v
	}
	if v, ok := getDataValue(s, uint16(tagPINTries)); ok {
		cd.Primitives[tagPINTries] = v
	}
	if _, ok := cd.Primitives[tagIPB]; !ok {
		if v, ok := getDataValue(s, uint16(tagIPB)); ok {
			cd.Primitives[tagIPB] = v
		}
	}

	// 5. Pull the fields of interest from the merged map.
	cd.PAN = cd.Primitives[tagPAN]
	cd.Expiry = cd.Primitives[tagExpiry]
	if v, ok := cd.Primitives[tagName]; ok {
		cd.Name = strings.TrimRight(string(v), " ")
	}
	cd.CDOL1 = cd.Primitives[tagCDOL1]
	cd.IPB = cd.Primitives[tagIPB]
	cd.PSN = cd.Primitives[tagPSN]
	// The reader prepends the PAN Sequence Number to the token data when the
	// card's Issuer Authentication Flags (9F55) have bit 0x40 set (per
	// Drimer/Murdoch/Anderson and zoobab/EMVCAP).
	if iaf, ok := cd.Primitives[tagIAF]; ok && len(iaf) > 0 && iaf[0]&0x40 != 0 {
		cd.PrependPSN = true
	}
	cd.ATC = cd.Primitives[tagATC]
	if v, ok := cd.Primitives[tagPINTries]; ok && len(v) > 0 {
		cd.PINTries = int(v[len(v)-1])
	} else {
		cd.PINTries = -1
	}
	return cd, nil
}

// mergePrimitives records every primitive (leaf) TLV, first value wins.
func mergePrimitives(list []TLV, m map[uint32][]byte) {
	for _, t := range list {
		if len(t.Children) > 0 {
			mergePrimitives(t.Children, m)
			continue
		}
		if _, ok := m[t.Tag]; !ok {
			m[t.Tag] = append([]byte(nil), t.Value...)
		}
	}
}

// getDataValue issues GET DATA and returns the object's value.
func getDataValue(s *Session, tag uint16) ([]byte, bool) {
	data, sw, err := s.Send(getData(tag))
	if err != nil || sw != 0x9000 {
		return nil, false
	}
	tlvs, _ := ParseTLVs(data)
	if t, ok := FindTLV(tlvs, uint32(tag)); ok {
		return t.Value, true
	}
	if len(data) > 0 {
		return data, true
	}
	return nil, false
}

// parseGPO extracts AIP and AFL from a GPO response (template 80 or 77).
func parseGPO(data []byte) (aip, afl []byte, err error) {
	tlvs, _ := ParseTLVs(data)
	if t, ok := FindTLV(tlvs, tagRespF1); ok { // format 1: AIP(2) || AFL
		if len(t.Value) < 2 {
			return nil, nil, fmt.Errorf("GPO fmt1 too short")
		}
		return t.Value[:2], t.Value[2:], nil
	}
	if _, ok := FindTLV(tlvs, tagRespF2); ok { // format 2: TLVs
		a, okA := FindTLV(tlvs, tagAIP)
		f, okF := FindTLV(tlvs, tagAFL)
		if !okA || !okF {
			return nil, nil, fmt.Errorf("GPO fmt2 missing AIP/AFL")
		}
		return a.Value, f.Value, nil
	}
	return nil, nil, fmt.Errorf("GPO response has neither template 80 nor 77")
}

// parseGenAC extracts CID, ATC, AC and IAD from a GENERATE AC response.
func parseGenAC(data []byte) (cid, atc, ac, iad []byte, err error) {
	tlvs, _ := ParseTLVs(data)
	if _, ok := FindTLV(tlvs, tagRespF2); ok { // format 2
		if t, ok := FindTLV(tlvs, tagCID); ok {
			cid = t.Value
		}
		if t, ok := FindTLV(tlvs, tagATC); ok {
			atc = t.Value
		}
		if t, ok := FindTLV(tlvs, tagAC); ok {
			ac = t.Value
		}
		if t, ok := FindTLV(tlvs, tagIAD); ok {
			iad = t.Value
		}
		if len(cid) == 0 || len(atc) == 0 || len(ac) == 0 {
			return nil, nil, nil, nil, fmt.Errorf("GENERATE AC fmt2 missing CID/ATC/AC")
		}
		return cid, atc, ac, iad, nil
	}
	if t, ok := FindTLV(tlvs, tagRespF1); ok { // format 1: CID(1) ATC(2) AC(8) [IAD]
		v := t.Value
		if len(v) < 11 {
			return nil, nil, nil, nil, fmt.Errorf("GENERATE AC fmt1 too short (%d)", len(v))
		}
		cid = v[0:1]
		atc = v[1:3]
		ac = v[3:11]
		iad = v[11:]
		return cid, atc, ac, iad, nil
	}
	return nil, nil, nil, nil, fmt.Errorf("GENERATE AC response has neither template 80 nor 77")
}

// ---------------------------------------------------------------------------
// CAP token (Mastercard/EMV-CAP "mode 1")
// ---------------------------------------------------------------------------

// CAPResult describes a computed CAP/DPA token and how it was derived.
type CAPResult struct {
	Token  string
	Method string
	IPB    []byte
	Source []byte // CID || ATC || AC || IAD (trimmed to IPB length)
}

// capOTP implements the exact EMV-CAP bit-selection (zoobab/EMVCAP
// generate_otp): concatenate CID||ATC||AC||IAD, trim to the IPB byte length,
// then for every 1-bit in the IPB (MSB-first) shift that data bit into an
// accumulator. The decimal value of the accumulator is the passcode. This is
// NOT a modulo reduction - the selected bits ARE the number.
func capOTP(psn, cid, atc, ac, iad, ipb []byte) (*big.Int, []byte) {
	data := concat(psn, cid, atc, ac, iad)
	if len(data) > len(ipb) {
		data = data[:len(ipb)]
	}
	n := new(big.Int)
	for i := 0; i < len(ipb)*8 && i/8 < len(data); i++ {
		if (ipb[i/8]>>(7-uint(i%8)))&1 == 1 {
			bit := (data[i/8] >> (7 - uint(i%8))) & 1
			n.Lsh(n, 1)
			n.Or(n, big.NewInt(int64(bit)))
		}
	}
	return n, data
}

// CAPTokenIPB computes the passcode for an explicit IPB, zero-padded to digits.
func CAPTokenIPB(ipb, psn, cid, atc, ac, iad []byte, digits int) (CAPResult, error) {
	if len(ipb) == 0 {
		return CAPResult{}, fmt.Errorf("no IPB supplied")
	}
	n, src := capOTP(psn, cid, atc, ac, iad, ipb)
	str := n.String()
	if len(str) > digits {
		str = str[len(str)-digits:] // reader shows the low `digits` digits
	}
	for len(str) < digits {
		str = "0" + str
	}
	return CAPResult{Token: str, Method: "IPB bit-selection", IPB: ipb, Source: src}, nil
}

// CAPToken picks the right IPB for the card and computes the passcode. It uses
// the card's own 9F56 when it is a real (multi-byte) bitmap; otherwise the Visa
// default for Visa apps. Mastercard/domestic cards with no on-card IPB cannot
// be computed - the bitmap lives only in the handheld reader's firmware.
func CAPToken(cardIPB, psn, cid, atc, ac, iad []byte, mode string, digits int) (CAPResult, error) {
	switch {
	case len(cardIPB) >= 8:
		return CAPTokenIPB(cardIPB, psn, cid, atc, ac, iad, digits)
	case mode == "VISA":
		r, err := CAPTokenIPB(visaDefaultIPB, psn, cid, atc, ac, iad, digits)
		if err == nil {
			r.Method = "Visa default IPB"
		}
		return r, err
	default:
		return CAPResult{}, fmt.Errorf("no usable IPB: card exposes no bitmap (9F56=%s) and "+
			"Mastercard/domestic schemes have no public default - the bitmap is in the reader firmware",
			hexStr(cardIPB))
	}
}

// parseHex accepts hex with optional spaces/colons, for the offline `cap` mode.
func parseHex(s string) ([]byte, error) {
	clean := strings.NewReplacer(" ", "", ":", "", "-", "").Replace(s)
	if len(clean)%2 != 0 {
		return nil, fmt.Errorf("hex %q has odd length", s)
	}
	out := make([]byte, len(clean)/2)
	for i := range out {
		var v int
		if _, err := fmt.Sscanf(clean[2*i:2*i+2], "%02x", &v); err != nil {
			return nil, fmt.Errorf("bad hex %q", clean[2*i:2*i+2])
		}
		out[i] = byte(v)
	}
	return out, nil
}

// capVariant is one candidate derivation. With no IPB on the card the
// bit-selection lives in the handheld reader's firmware, so the practical
// approach is to enumerate the documented variants from a single captured
// GENERATE AC and test the shortlist rather than burn an ATC per guess.
type capVariant struct {
	Name string
	Src  func(cid, atc, ac, iad []byte) []byte
}

// CAPVariants are the derivations seen in public CAP/DPA implementations.
var CAPVariants = []capVariant{
	{"ac", func(_, _, ac, _ []byte) []byte { return ac }},
	{"atc-ac", func(_, atc, ac, _ []byte) []byte { return concat(atc, ac) }},
	{"ac-atc", func(_, atc, ac, _ []byte) []byte { return concat(ac, atc) }},
	{"cid-atc-ac", func(cid, atc, ac, _ []byte) []byte { return concat(cid, atc, ac) }},
	{"atc-ac-iad", func(_, atc, ac, iad []byte) []byte { return concat(atc, ac, iad) }},
	{"cid-atc-ac-iad", func(cid, atc, ac, iad []byte) []byte { return concat(cid, atc, ac, iad) }},
	{"ac-iad", func(_, _, ac, iad []byte) []byte { return concat(ac, iad) }},
	{"iad-atc-ac", func(_, atc, ac, iad []byte) []byte { return concat(iad, atc, ac) }},
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// decimalise reduces a byte string to n decimal digits, zero-padded.
func decimalise(b []byte, digits int) string {
	n := new(big.Int).SetBytes(b)
	mod := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits)), nil)
	n.Mod(n, mod)
	s := n.String()
	if len(s) < digits {
		s = strings.Repeat("0", digits-len(s)) + s
	}
	return s
}

// CAPCandidates returns every variant token for one captured GENERATE AC.
func CAPCandidates(cid, atc, ac, iad []byte, digits int) []CAPResult {
	var out []CAPResult
	for _, v := range CAPVariants {
		src := v.Src(cid, atc, ac, iad)
		if len(src) == 0 {
			continue
		}
		out = append(out, CAPResult{
			Token:  decimalise(src, digits),
			Method: v.Name,
			Source: src,
		})
	}
	return out
}

// hexBytes decodes a compact hex string.
func hexBytes(h string) ([]byte, error) {
	if len(h)%2 != 0 {
		return nil, fmt.Errorf("odd hex length")
	}
	out := make([]byte, len(h)/2)
	for i := range out {
		var v int
		if _, err := fmt.Sscanf(h[2*i:2*i+2], "%02x", &v); err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}

func mustHex(h string) []byte {
	b, err := hexBytes(h)
	if err != nil {
		panic(err)
	}
	return b
}
