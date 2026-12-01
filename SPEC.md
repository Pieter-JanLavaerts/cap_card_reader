# card_reader — implementation spec

A Go CLI that talks to an EMV **CAP** (Chip Authentication Program) bank card
through a PC/SC reader and reproduces what a handheld "Identify" reader does:
PIN in → 8-digit one-time code out. Verified end to end against a Lloyds
(LBG) card — a generated code logs into online banking.

## Environment
- Reader: Gemalto GemPC Twin (contact, T=0). `pcscd` running.
- Card ATR: `3B 6E 00 00 80 31 80 66 B1 A5 01 02 32 19 83 00 90 00`.
- Module `cardreader`, Go 1.26. One dependency: a **patched** copy of
  `github.com/gballet/go-libpcsclite` under `third_party/` (see § Library
  patches), wired in with a `replace` directive. Pure socket, no cgo, no headers.

## ⚠️ Use the CAP applet, not the payment applet

A CAP card hosts more than one application. The passcode is generated from a
**dedicated CAP applet**, which is the ONLY one carrying the CDOL1 and the
`9F56` bit filter the computation needs. Selecting a payment applet instead
yields a valid-looking but wrong code that the bank rejects.

Real CAP readers try these CAP AIDs, in order, before anything else:

    A0000000048002    (e.g. NatWest)
    A0000000038002    (e.g. Barclays / HBOS)
    A0000002040000    (this Lloyds card — label "LBG AUTH")

Examples of the WRONG applets (do NOT use for CAP):

    A0000003861010    "LBG CARD"    — the LBG payment applet (no 9F56 filter)
    A0000000031010    "VISA DEBIT"  — a Visa payment applet
    A0000000291010    "LINK"        — a UK ATM-network applet

`discoverAID` (in `emv.go`) SELECTs the CAP AIDs in order and uses the first
that answers `9000`, falling back to the PSE payment applet only if none exist.
`cardreader apps` lists every applet and probes these AIDs so you can confirm
which CAP applet a given card implements.

## The CAP passcode computation

### 1. Read the CAP applet (non-mutating)
SELECT the CAP applet, GET PROCESSING OPTIONS, then READ RECORD across the AFL.
From the records collect:
- **CDOL1** (`8C`) — the data list for GENERATE AC.
- **9F56** — the CAP bit filter (the "IPB"). ~18–19 bytes.
- **9F55** — Issuer Authentication Flags. If byte 0 has bit `0x40` set, the PAN
  Sequence Number is prepended to the token data (see step 4).
- **5F34** — PAN Sequence Number (PSN).

### 2. VERIFY PIN (gated)
Plaintext ISO-2 PIN block: `0x20|n`, then digits packed two per byte high-nibble
first, `0xF`-padded to 8 bytes (`1234` → `24 12 34 FF FF FF FF FF`). Refuse if
the PIN try counter is < 2; never retry a rejected PIN (3 failures block the
card until reset at an ATM).

### 3. GENERATE AC (ARQC)
`80 AE 80 00 <Lc> <CDOL1 data>`. Fill CDOL1 with the fixed CAP terminal values
(from Drimer/Murdoch/Anderson "Optimised to Fail", Table 1); for Identify the
amount and Unpredictable Number are zero:

    9F02 Amount              000000000000
    9F03 Amount, Other       000000000000
    9F1A Terminal Country    0000
    95   TVR                 8000000000        (offline data auth not performed)
    5F2A Currency            0000
    9A   Transaction Date    000000            (010101 for the ...038002 applet)
    9C   Transaction Type    00
    9F37 Unpredictable Num   00000000          (the challenge, in Respond mode)
    8A   Auth Response Code  5A33  ("Z3")      (if present in the CDOL)

The response (template `77` or `80`) gives CID (`9F27`), ATC (`9F36`), the
Application Cryptogram (`9F26`), and IAD (`9F10`).

### 4. Reduce to the passcode
Build the token data, prepending the PSN when 9F55 flags it:

    token = [PSN] || CID || ATC || AC || IAD

Trim to the byte-length of the 9F56 filter. Walk the filter bit-by-bit MSB
first; for every `1` bit, take the bit at the same position in the token data.
Concatenate the selected bits into a big integer and print it in decimal
(leading zeros are removed by the reader; a well-formed filter selects ~26 bits
so the result is naturally 8 digits). This is a bit-selection, **not** a modulo
reduction.

Verified against `zoobab/EMVCAP`'s `generate_otp` and EFTlab's published vector
(token `1385`).

### Worked example (this card)

    CAP applet  A0000002040000  "LBG AUTH"
    9F56 filter 01 00 01 FF FF FF 00 ... 00      (selects PSN.LSB, ATC.LSB, top 3 AC bytes)
    9F55 = E0  -> bit 0x40 set -> prepend PSN
    5F34 = 01  (PSN)
    GENERATE AC (9A=000000)  [SYNTHETIC values below - real cryptograms are one-time]:
      CID 80  ATC 0001  AC 1122334455667788  IAD 06010A03A40000
    token = 01 80 0001 1122334455667788 06010A03A40000   (19 bytes = filter length)
    passcode = 33624354   (illustrative; recompute with `cardreader cap` above)

## Files
- `apdu.go` — `APDU` struct + serialisation; `hexStr`; `swString`.
- `pcsc.go` — `Session` over pcscd: `Open`/`Send`/`Close`, T=0 chaining
  (61xx GET RESPONSE, 6Cxx re-issue), a claimed transaction to avoid sharing
  violations, and PIN masking in traces.
- `tlv.go` — defensive BER-TLV parser (`ParseTLVs`, `FindTLV`).
- `emv.go` — tag consts, command builders, `pinBlock`, DOL parse/fill,
  `discoverAID` (CAP-applet-first), `ReadApp`, `parseGPO`, `parseGenAC`, and the
  CAP reduction (`capOTP` / `CAPTokenIPB` / `CAPToken`).
- `main.go` — CLI.
- `third_party/go-libpcsclite/` — patched PC/SC library.

## CLI

    cardreader info                     reader, AID, ATC, PIN tries      (read-only)
    cardreader discover                 CAP applet: AIP/AFL, CDOL1, 9F56  (GPO bumps ATC)
    cardreader scan                     sweep every SFI/record            (read-only unless -gpo)
    cardreader apps                     list applets + probe CAP AIDs     (read-only)
    cardreader getdata                  GET DATA sweep                    (read-only)
    cardreader identify [-date <hex>] <pin>   generate the passcode       (VERIFY + bumps ATC)
    cardreader sign [-debug] [-date <hex>] <pin> <challenge>
                                        generate a transaction code (VERIFY + bumps ATC)
    cardreader cap <flags>              recompute offline (no card)

`identify` auto-selects the CAP applet, auto-prepends the PSN, and applies the
card's 9F56 filter. `-date <hex>` overrides the 9A transaction-date fill.
`sign` takes a six- or seven-digit challenge and uses Belgian CAP Mode 2 with
Transaction Data Signing. Both the amount and unpredictable number use
the default of zero. The first card cryptogram is the DES CBC-MAC key
for the packed decimal challenge with bit padding. The MAC replaces the
cryptogram before the card's bit filter is applied. When PDOL requests
five-byte Additional Terminal Capabilities with zero ATeC bytes and CDOL1
carries terminal type `34`, Sign uses the single-command M/Chip Advance
MAS4C flow. Otherwise, an ARQC and a present CDOL2 trigger an AAC request
to close the offline transaction. See the M/Chip Advance Issuer Guide v2.2.2,
§3.18 and appendices A and C. The guide refers to the separate PLA 2010
specification for the full token-generation process.

`cap` flags: `-cid -atc -ac -iad -ipb -psn -mode {CAP|VISA} -digits N -all`.
Global `-trace` prints every APDU (PIN block masked).

## Library patches

`third_party/go-libpcsclite` fixes three upstream bugs that made it unusable
with this T=0 card. These fixes are submitted upstream as
https://github.com/gballet/go-libpcsclite/pull/10 — once merged, the
`third_party/` copy and the `replace` directive in `go.mod` can be dropped.
1. `Transmit` hardcoded the send PCI protocol to `2` (T=1) → every APDU failed
   with `SCARD_E_PROTO_MISMATCH`. Use the negotiated protocol.
2. `Connect` read the active protocol from offset 136 (`dwPreferredProtocols`,
   the requested mask). The real `dwActiveProtocol` is at 144; `hCard` at 140.
3. No transaction API existed → other PC/SC clients (e.g. Firefox's NSS
   smartcard module) interleaved APDUs and caused `SCARD_E_SHARING_VIOLATION`.
   Added `BeginTransaction`/`EndTransaction`; the session claims one for its
   lifetime, with a bounded retry on the connect race.

## Safety
- `identify` and `sign` refuse when PIN tries < 2 and never retries a rejected PIN.
- Only `identify`, `sign`, `discover`, and `scan -gpo` change the card's ATC; the bank
  accepts codes within an ATC window, so an advanced counter is fine.
- Traces mask the PIN block and contain other card and transaction data.

## Credits — the real heroes

None of this would exist without **Saar Drimer, Steven J. Murdoch, and Ross
Anderson**, whose paper reverse-engineered the (unpublished) CAP protocol and
made the first public description of how these readers actually work:

  **Optimised to Fail: Card Readers for Online Banking** (Financial
  Cryptography 2009) — https://fc09.ifca.ai/papers/58_Optimized_to_fail.pdf

Every hard part here — the dedicated CAP applet and its AIDs, the fixed CDOL
terminal values, the 9F55/PSN prepend, and the 9F56 bit-filter reduction — is
straight out of their work. This tool is just an implementation; they did the
science. Thank you.

Also indispensable: `zoobab`'s `EMVCAP` reference implementation and EFTlab's
CAP documentation, which let the algorithm be cross-checked against known vectors.
