package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	// Parse a global -trace flag out of the args; the rest is the subcommand.
	trace := false
	var rest []string
	for _, a := range os.Args[1:] {
		if a == "-trace" || a == "--trace" {
			trace = true
			continue
		}
		rest = append(rest, a)
	}
	cmd := "discover" // default when no subcommand is given
	if len(rest) > 0 {
		cmd = rest[0]
	}

	var err error
	switch cmd {
	case "info":
		err = cmdInfo(trace)
	case "discover":
		err = cmdDiscover(trace)
	case "getdata":
		err = cmdGetData(trace)
	case "apps":
		err = cmdApps(trace)
	case "scan":
		err = cmdScan(trace, rest[1:])
	case "cap":
		err = cmdCAP(rest[1:])
	case "identify":
		pin, dateOverride, perr := parseIdentifyArgs(rest[1:])
		if perr != nil {
			err = perr
		} else {
			err = cmdGenerateCAP(trace, false, pin, dateOverride, "")
		}
	case "sign":
		err = cmdSign(trace, rest[1:])
	default:
		err = fmt.Errorf("unknown subcommand %q (use info | discover | scan | apps | getdata | identify <pin> | sign <pin> <challenge> | cap ...)", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// cmdInfo: reader name, AID, label, ATC, PIN tries. Read-only.
func cmdInfo(trace bool) error {
	s, err := Open(trace)
	if err != nil {
		return err
	}
	defer s.Close()

	fmt.Println("Reader:", s.Reader)
	aid := discoverAID(s)
	fci, sw, err := s.Send(selectByName(aid))
	if err != nil {
		return err
	}
	if sw != 0x9000 {
		return fmt.Errorf("SELECT app: %s", swString(sw))
	}
	label := ""
	if tlvs, _ := ParseTLVs(fci); len(tlvs) > 0 {
		if t, ok := FindTLV(tlvs, tagLabel); ok {
			label = strings.TrimRight(string(t.Value), " ")
		}
	}
	fmt.Printf("AID:       %s\n", hexStr(aid))
	fmt.Printf("Label:     %s\n", label)

	if v, ok := getDataValue(s, uint16(tagATC)); ok {
		fmt.Printf("ATC:       %s\n", hexStr(v))
	} else {
		fmt.Println("ATC:       (unavailable)")
	}
	if v, ok := getDataValue(s, uint16(tagPINTries)); ok && len(v) > 0 {
		fmt.Printf("PIN tries: %d\n", v[len(v)-1])
	} else {
		fmt.Println("PIN tries: (unavailable)")
	}
	return nil
}

// cmdDiscover: full non-mutating read of the application.
func cmdDiscover(trace bool) error {
	s, err := Open(trace)
	if err != nil {
		return err
	}
	defer s.Close()

	fmt.Println("Reader:", s.Reader)
	cd, err := ReadApp(s)
	if err != nil {
		return err
	}

	fmt.Printf("AID:       %s\n", hexStr(cd.AID))
	fmt.Printf("Label:     %s\n", cd.Label)
	fmt.Printf("AIP:       %s\n", hexStr(cd.AIP))
	fmt.Println("AFL entries:")
	for i := 0; i+4 <= len(cd.AFL); i += 4 {
		fmt.Printf("  SFI %d records %d..%d (offline auth: %d)\n",
			cd.AFL[i]>>3, cd.AFL[i+1], cd.AFL[i+2], cd.AFL[i+3])
	}
	fmt.Printf("PAN:       %s\n", maskPAN(cd.PAN))
	fmt.Printf("Expiry:    %s\n", hexStr(cd.Expiry))
	fmt.Printf("Name:      %s\n", cd.Name)

	fmt.Println("CDOL1:")
	if len(cd.CDOL1) == 0 {
		fmt.Println("  (not present)")
	} else if entries, err := parseDOL(cd.CDOL1); err != nil {
		fmt.Printf("  (parse error: %v)\n", err)
	} else {
		for _, e := range entries {
			fmt.Printf("  %-24s len %d\n", tagName2(e.tag), e.length)
		}
		fmt.Printf("MAS4C terminal inputs present: %t\n", hasMAS4CTerminalInputs(cd.PDOL, entries, capMode(cd.AID)))
	}

	if len(cd.IPB) > 0 {
		fmt.Printf("IPB (9F56): present  %s\n", hexStr(cd.IPB))
	} else {
		fmt.Println("IPB (9F56): not found")
	}
	fmt.Printf("ATC:       %s\n", hexStr(cd.ATC))
	if cd.PINTries >= 0 {
		fmt.Printf("PIN tries: %d\n", cd.PINTries)
	} else {
		fmt.Println("PIN tries: (unavailable)")
	}
	return nil
}

// cmdGenerateCAP runs the shared card flow for Identify and Sign.
func cmdGenerateCAP(trace, debug bool, pin, dateOverride, challenge string) error {
	logDebug := func(format string, args ...any) {
		if debug {
			fmt.Fprintf(os.Stderr, "sign: "+format+"\n", args...)
		}
	}
	logDebug("opening PC/SC session")
	block, err := pinBlock(pin)
	if err != nil {
		return err
	}
	s, err := Open(trace)
	if err != nil {
		return err
	}
	defer s.Close()

	logDebug("selecting applet and reading card records")
	cd, err := ReadApp(s)
	if err != nil {
		return err
	}

	logDebug("AID=%X PIN tries=%d CDOL1=%d bytes CDOL2=%d bytes IPB=%d bytes prepend PSN=%t",
		cd.AID, cd.PINTries, len(cd.CDOL1), len(cd.Primitives[tagCDOL2]), len(cd.IPB), cd.PrependPSN)

	// Gate: refuse if fewer than 2 PIN tries remain.
	if cd.PINTries >= 0 && cd.PINTries < 2 {
		return fmt.Errorf("PIN tries left = %d (< 2): refusing to risk blocking the card", cd.PINTries)
	}
	if challenge == "" || trace {
		fmt.Printf("PIN tries remaining: %d\n", cd.PINTries)
	}
	// Build CDOL1 data and request an ARQC via GENERATE AC.
	if len(cd.CDOL1) == 0 {
		return fmt.Errorf("no CDOL1 on card; cannot GENERATE AC")
	}
	entries, err := parseDOL(cd.CDOL1)
	if err != nil {
		return fmt.Errorf("parse CDOL1: %w", err)
	}
	if debug {
		tags := make([]string, 0, len(entries))
		for _, entry := range entries {
			tags = append(tags, fmt.Sprintf("%X/%d", entry.tag, entry.length))
		}
		logDebug("CDOL1 tags (tag/length): %s", strings.Join(tags, " "))
		logDebug("issuer authentication flags (9F55)=%X", cd.Primitives[tagIAF])
	}
	mode := capMode(cd.AID)
	var cdol2Data []byte
	streamlined := false
	if challenge != "" {
		if err := validateSignApp(cd); err != nil {
			return err
		}
		streamlined = hasMAS4CTerminalInputs(cd.PDOL, entries, mode)
		logDebug("MAS4C terminal inputs present=%t", streamlined)
		if !streamlined {
			if cdol2 := cd.Primitives[tagCDOL2]; len(cdol2) > 0 {
				entries2, err := parseDOL(cdol2)
				if err != nil {
					return fmt.Errorf("parse CDOL2: %w", err)
				}
				cdol2Data, _ = buildDOL(entries2, mode, dateOverride)
			}
		}
	}
	if dateOverride != "" && (challenge == "" || trace) {
		fmt.Printf("Using 9A (transaction date) override = %s\n", dateOverride)
	}
	cdolData, fills := buildDOL(entries, mode, dateOverride)
	if challenge != "" && (len(cdolData) > 255 || len(cdol2Data) > 255) {
		return fmt.Errorf("card data exceeds the short GENERATE AC APDU limit")
	}
	if trace {
		fmt.Println("CDOL1 data supplied:")
		for _, f := range fills {
			fmt.Printf("  %-24s %s\n", f.Name, f.Hex)
		}
	}

	// VERIFY the PIN. Never retry on failure.
	logDebug("sending VERIFY")
	_, sw, err := s.Send(verifyPIN(block))
	if err != nil {
		return err
	}
	logDebug("VERIFY status=%04X", sw)
	switch {
	case sw == 0x9000:
		// verified
	case sw>>8 == 0x63 && sw&0xF0 == 0xC0:
		return fmt.Errorf("VERIFY failed, %d tries left (not retrying)", sw&0x0F)
	case sw == 0x6983:
		return fmt.Errorf("PIN blocked (6983)")
	default:
		return fmt.Errorf("VERIFY: %s", swString(sw))
	}

	logDebug("requesting ARQC with %d bytes of CDOL1 data", len(cdolData))
	resp, sw, err := s.Send(generateAC(0x80, cdolData))
	if err != nil {
		return err
	}
	logDebug("first GENERATE AC status=%04X response length=%d", sw, len(resp))
	if sw != 0x9000 {
		return fmt.Errorf("GENERATE AC: %s", swString(sw))
	}
	cid, atc, ac, iad, err := parseGenAC(resp)
	if err != nil {
		return err
	}

	if challenge != "" {
		logDebug("first cryptogram CID=%X ATC length=%d AC length=%d IAD length=%d", cid, len(atc), len(ac), len(iad))
		needsCompletion, err := signCryptogramNeedsCompletion(cid, atc, ac)
		if err != nil {
			return err
		}
		if streamlined {
			logDebug("using the streamlined MAS4C flow; skipping CDOL2")
		} else if !needsCompletion {
			logDebug("card returned AAC to the ARQC request; skipping CDOL2")
		}
		if needsCompletion && len(cdol2Data) > 0 {
			// Close the offline transaction. The token uses the first response.
			logDebug("requesting AAC with %d bytes of CDOL2 data", len(cdol2Data))
			_, sw, err := s.Send(generateAC(0x00, cdol2Data))
			if err != nil {
				return fmt.Errorf("GENERATE AC (AAC): %w", err)
			}
			logDebug("second GENERATE AC status=%04X", sw)
			if sw != 0x9000 {
				return fmt.Errorf("GENERATE AC (AAC): %s", swString(sw))
			}
		}
		logDebug("applying Mode 2 transaction data signing to the first cryptogram")
		signedAC, err := signCryptogram(ac, challenge)
		if err != nil {
			return err
		}
		var psn []byte
		if cd.PrependPSN {
			psn = cd.PSN
		}
		res, err := CAPToken(cd.IPB, psn, cid, atc, signedAC, iad, mode, 8)
		if err != nil {
			return err
		}
		fmt.Println(res.Token)
		return nil
	}

	// Print the raw GENERATE AC output so a token can be recomputed offline
	// with `cardreader cap ...` instead of burning another PIN try + ATC.
	fmt.Println("GENERATE AC response:")
	fmt.Printf("  CID  %s\n", hexStr(cid))
	fmt.Printf("  ATC  %s\n", hexStr(atc))
	fmt.Printf("  AC   %s\n", hexStr(ac))
	fmt.Printf("  IAD  %s\n", hexStr(iad))
	fmt.Printf("  IPB  %s\n", hexStr(cd.IPB))

	// Each GENERATE AC costs an ATC, so print every candidate derivation from
	// this one capture rather than a single guess.
	fmt.Printf("\n  %-16s %-10s %s\n", "VARIANT", "CODE", "SOURCE BYTES")
	for _, c := range CAPCandidates(cid, atc, ac, iad, 8) {
		fmt.Printf("  %-16s %-10s %s\n", c.Method, c.Token, hexStr(c.Source))
	}
	var psn []byte
	if cd.PrependPSN {
		psn = cd.PSN
		fmt.Printf("Prepending PSN (5F34=%s) per 9F55 flag\n", hexStr(cd.PSN))
	}
	res, err := CAPToken(cd.IPB, psn, cid, atc, ac, iad, mode, 8)
	if err != nil {
		return err
	}
	fmt.Printf("\nDefault pick: %s  (%s)\n", res.Token, res.Method)
	fmt.Println("\nNote: each identify call increments the ATC (normal for CAP).")
	fmt.Println("If this differs from the handheld reader, retry the derivation")
	fmt.Println("offline (no card, no PIN try) with:")
	fmt.Printf("  ./cardreader cap -cid %s -atc %s -ac %s -iad %s -ipb %s\n",
		compact(cid), compact(atc), compact(ac), compact(iad), compact(cd.IPB))
	return nil
}

// maskPAN shows only the last four PAN digits.
func maskPAN(pan []byte) string {
	s := ""
	for _, b := range pan {
		s += fmt.Sprintf("%02X", b)
	}
	// Strip a trailing 'F' padding nibble if present.
	for len(s) > 0 && (s[len(s)-1] == 'F' || s[len(s)-1] == 'f') {
		s = s[:len(s)-1]
	}
	if len(s) <= 4 {
		return s
	}
	masked := ""
	for range s[:len(s)-4] {
		masked += "*"
	}
	return masked + s[len(s)-4:]
}

// compact renders bytes as unspaced hex, for copy-pasteable command lines.
func compact(b []byte) string {
	if len(b) == 0 {
		return `""`
	}
	return strings.ReplaceAll(hexStr(b), " ", "")
}

// cmdCAP recomputes a CAP token offline from captured GENERATE AC output.
// It never touches the card, so derivations can be tested freely.
func cmdCAP(args []string) error {
	fs := flag.NewFlagSet("cap", flag.ContinueOnError)
	cidS := fs.String("cid", "", "CID (9F27) hex")
	atcS := fs.String("atc", "", "ATC (9F36) hex")
	acS := fs.String("ac", "", "Application Cryptogram (9F26) hex")
	iadS := fs.String("iad", "", "IAD (9F10) hex")
	ipbS := fs.String("ipb", "", "IPB (9F56) hex, optional")
	psnS := fs.String("psn", "", "PSN (5F34) hex to prepend, optional")
	digits := fs.Int("digits", 8, "number of output digits")
	mode := fs.String("mode", "CAP", "app mode: CAP or VISA (selects default IPB)")
	all := fs.Bool("all", false, "print every candidate derivation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *atcS == "" || *acS == "" {
		return fmt.Errorf("cap requires at least -atc and -ac")
	}
	var cid, atc, ac, iad, ipb, psn []byte
	var err error
	for _, f := range []struct {
		s   string
		dst *[]byte
	}{{*cidS, &cid}, {*atcS, &atc}, {*acS, &ac}, {*iadS, &iad}, {*ipbS, &ipb}, {*psnS, &psn}} {
		if f.s == "" {
			continue
		}
		if *f.dst, err = parseHex(f.s); err != nil {
			return err
		}
	}
	if *all {
		fmt.Printf("CID %s  ATC %s  AC %s  IAD %s\n\n",
			hexStr(cid), hexStr(atc), hexStr(ac), hexStr(iad))
		fmt.Printf("  %-16s %-10s %s\n", "VARIANT", "CODE", "SOURCE BYTES")
		for _, c := range CAPCandidates(cid, atc, ac, iad, *digits) {
			fmt.Printf("  %-16s %-10s %s\n", c.Method, c.Token, hexStr(c.Source))
		}
		return nil
	}
	res, err := CAPToken(ipb, psn, cid, atc, ac, iad, *mode, *digits)
	if err != nil {
		return err
	}
	fmt.Printf("Source (CID||ATC||AC||IAD): %s\n", hexStr(res.Source))
	fmt.Printf("Derived by: %s\n", res.Method)
	fmt.Printf("CAP code:   %s\n", res.Token)
	return nil
}

// cmdScan sweeps every SFI/record the card will hand over, hunting for CAP
// parameters (notably a real 9F56 bitmap) that live outside the AFL. The AFL
// only lists records a payment transaction needs, so CAP data can sit in an
// SFI the normal flow never reads.
//
// READ RECORD does not advance the ATC, so this is free to run. GPO does, so
// it is only sent when -gpo is given (some cards gate records behind it).
func cmdScan(trace bool, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	doGPO := fs.Bool("gpo", false, "send GPO first (WARNING: increments the ATC by 1)")
	maxSFI := fs.Int("sfi", 31, "highest SFI to probe")
	maxRec := fs.Int("rec", 16, "highest record number to probe")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := Open(trace)
	if err != nil {
		return err
	}
	defer s.Close()

	fmt.Println("Reader:", s.Reader)
	aid := discoverAID(s)
	if _, sw, err := s.Send(selectByName(aid)); err != nil {
		return err
	} else if sw != 0x9000 {
		return fmt.Errorf("SELECT app: %s", swString(sw))
	}
	fmt.Printf("AID: %s\n", hexStr(aid))

	if *doGPO {
		gpo, sw, err := s.Send(getProcessingOptions(nil))
		if err == nil && sw == 0x9000 {
			fmt.Printf("GPO: %s  (ATC advanced by 1)\n", hexStr(gpo))
		} else {
			fmt.Printf("GPO failed: %s\n", swString(sw))
		}
	}

	found := map[uint32][]byte{}
	for sfi := 1; sfi <= *maxSFI; sfi++ {
		for rec := 1; rec <= *maxRec; rec++ {
			data, sw, err := s.Send(readRecord(byte(sfi), byte(rec)))
			if err != nil {
				return fmt.Errorf("read sfi %d rec %d: %w", sfi, rec, err)
			}
			if sw != 0x9000 || len(data) == 0 {
				continue
			}
			fmt.Printf("\nSFI %2d rec %2d: %s\n", sfi, rec, hexStr(data))
			tlvs, _ := ParseTLVs(data)
			mergePrimitives(tlvs, found)
			printTLVs(tlvs, "    ")
		}
	}

	fmt.Println("\n=== CAP-relevant tags ===")
	for _, t := range []struct {
		tag  uint32
		name string
	}{{0x9F56, "IPB (CAP bitmap)"}, {0x9F55, "issuer proprietary"},
		{0x8C, "CDOL1"}, {0x8D, "CDOL2"}, {0x9F6C, "card txn qualifiers"},
		{0x9F62, "PCVC3 track1"}, {0x9F63, "offsets track1"}} {
		if v, ok := found[t.tag]; ok {
			fmt.Printf("  %04X %-20s %s\n", t.tag, t.name, hexStr(v))
		}
	}
	// Also try GET DATA for the proprietary tags, which are often not in records.
	for _, tag := range []uint16{0x9F56, 0x9F55, 0x9F17, 0x9F36, 0x9F13, 0x9F4F} {
		if v, ok := getDataValue(s, tag); ok {
			fmt.Printf("  GET DATA %04X: %s\n", tag, hexStr(v))
		}
	}
	return nil
}

// printTLVs renders a parsed TLV tree.
func printTLVs(list []TLV, indent string) {
	for _, t := range list {
		if len(t.Children) > 0 {
			fmt.Printf("%s%X (constructed)\n", indent, t.Tag)
			printTLVs(t.Children, indent+"  ")
			continue
		}
		fmt.Printf("%s%X = %s\n", indent, t.Tag, hexStr(t.Value))
	}
}

// cmdApps lists every application in the PSE, plus probes for well-known
// AIDs that a card may host without advertising in the directory. Some
// issuers put CAP/DPA on a dedicated applet. Read-only; no ATC change.
func cmdApps(trace bool) error {
	s, err := Open(trace)
	if err != nil {
		return err
	}
	defer s.Close()
	fmt.Println("Reader:", s.Reader)

	// 1. Walk the whole PSE directory rather than stopping at the first AID.
	fmt.Println("\n=== PSE directory ===")
	data, sw, err := s.Send(selectFile([]byte(pseName)))
	if err != nil {
		return err
	}
	if sw != 0x9000 {
		fmt.Printf("  PSE not available: %s\n", swString(sw))
	} else {
		tlvs, _ := ParseTLVs(data)
		sfi := byte(1)
		if t, ok := FindTLV(tlvs, 0x88); ok && len(t.Value) > 0 {
			sfi = t.Value[0]
		}
		for rec := byte(1); rec <= 16; rec++ {
			rd, sw, err := s.Send(readRecord(sfi, rec))
			if err != nil || sw != 0x9000 {
				break
			}
			rt, _ := ParseTLVs(rd)
			for _, entry := range rt {
				reportAppEntry(entry)
			}
		}
	}

	// 2. Probe AIDs that are not always listed in the PSE.
	fmt.Println("\n=== direct AID probes ===")
	for _, c := range []struct {
		name string
		aid  string
	}{
		{"CAP applet (Barclays/HBOS/LBG)", "A0000000038002"},
		{"CAP applet (NatWest)", "A0000000048002"},
		{"CAP applet (third variant)", "A0000002040000"},
		{"Visa credit/debit", "A0000000031010"},
		{"Visa Electron", "A0000000032010"},
		{"Visa Interlink", "A0000000033010"},
		{"Visa Plus", "A0000000038010"},
		{"Visa ATM", "A000000003999910"},
		{"Mastercard credit", "A0000000041010"},
		{"Maestro", "A0000000043060"},
		{"Mastercard ATM/cirrus", "A0000000046000"},
		{"LBG domestic", "A0000003861010"},
		{"UK Post Office", "A0000000291010"},
		{"CAP/DPA (guess)", "A00000000401"},
	} {
		aid, _ := parseHex(c.aid)
		_, sw, err := s.Send(selectByName(aid))
		if err != nil {
			return err
		}
		status := swString(sw)
		mark := " "
		if sw == 0x9000 {
			mark = "*"
		}
		fmt.Printf("  %s %-22s %-18s %s\n", mark, c.name, c.aid, status)
	}
	return nil
}

// reportAppEntry prints one PSE directory entry (AID + label + priority).
func reportAppEntry(t TLV) {
	aid, hasAID := t.Find(0x4F)
	if !hasAID {
		return
	}
	label := ""
	if l, ok := t.Find(0x50); ok {
		label = strings.TrimRight(string(l.Value), " ")
	}
	prio := ""
	if p, ok := t.Find(0x87); ok && len(p.Value) > 0 {
		prio = fmt.Sprintf("  priority %d", p.Value[0])
	}
	fmt.Printf("  AID %-22s %-16s%s\n", compact(aid.Value), label, prio)
}

// cmdGetData sweeps GET DATA across the EMV proprietary tag space to find any
// object the records do not carry - in particular a real CAP bitmap that might
// live under a tag other than 9F56. Read-only; GET DATA never advances the ATC.
func cmdGetData(trace bool) error {
	s, err := Open(trace)
	if err != nil {
		return err
	}
	defer s.Close()
	fmt.Println("Reader:", s.Reader)
	aid := discoverAID(s)
	if _, sw, err := s.Send(selectByName(aid)); err != nil {
		return err
	} else if sw != 0x9000 {
		return fmt.Errorf("SELECT app: %s", swString(sw))
	}
	fmt.Printf("AID: %s\n\n", hexStr(aid))

	// Every two-byte tag 9Fxx, plus a few one-byte and known proprietary tags.
	var tags []uint16
	for lo := 0x00; lo <= 0xFF; lo++ {
		tags = append(tags, uint16(0x9F00|lo))
	}
	for _, t := range []uint16{0x0042, 0x004F, 0x0057, 0x005A, 0x008C, 0x008D,
		0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7, 0x00C8, 0x00CA,
		0x00CB, 0x00CC, 0x00CD, 0x00D1, 0x00D2, 0x00D3, 0xBF0C, 0xDF01} {
		tags = append(tags, t)
	}

	hits := 0
	for _, tag := range tags {
		data, sw, err := s.Send(getData(tag))
		if err != nil {
			return err
		}
		if sw != 0x9000 || len(data) == 0 {
			continue
		}
		hits++
		note := ""
		if tag == 0x9F56 {
			note = "  <- IPB tag (CAP bitmap in some profiles)"
		}
		fmt.Printf("  %04X (%2d bytes): %s%s\n", tag, len(data), hexStr(data), note)
	}
	fmt.Printf("\n%d objects returned data.\n", hits)
	return nil
}

// parseIdentifyArgs pulls <pin> and an optional -date <hex> (9A override) out
// of the identify arguments.
func parseIdentifyArgs(args []string) (pin, date string, err error) {
	for i := 0; i < len(args); i++ {
		if args[i] == "-date" || args[i] == "--date" {
			if i+1 >= len(args) {
				return "", "", fmt.Errorf("-date needs a value, e.g. -date 010101")
			}
			date = args[i+1]
			i++
			continue
		}
		if pin == "" {
			pin = args[i]
		}
	}
	if pin == "" {
		return "", "", fmt.Errorf("usage: identify [-date <hex>] <pin>")
	}
	return pin, date, nil
}
