# cardreader

A from-scratch Go tool that talks to an EMV **CAP** (Chip Authentication
Program) bank card through a PC/SC reader and reproduces the steps a handheld
reader performs for Identify and Sign: `VERIFY PIN` → `GENERATE AC` → a CAP code.

Pure-socket PC/SC via a patched `go-libpcsclite` (no cgo, no headers). Talks to
`pcscd` directly.

---

## ⚠️ DISCLAIMER — USE AT YOUR OWN RISK

**This software is provided "AS IS", without warranty of any kind, express or
implied. The author accepts NO responsibility or liability for any use of this
tool or for anything that results from using it.**

- You use it **entirely at your own risk.** Any consequence — a blocked card, a
  locked online-banking account, loss of access, or anything else — is **your
  responsibility, not the author's.**
- It is intended **only** for use with **your own card, on your own equipment,
  for lawful purposes** (learning how EMV-CAP works, interoperability,
  personal convenience). Do **not** use it with any card or account you are not
  authorised to use.
- The tool talks to a real bank card and can **permanently block it** (three
  wrong PIN attempts → the card locks until reset at an ATM) and can cause the
  bank to **lock online access** after repeated wrong codes. There are
  safeguards, but no guarantee.
- Nothing here is endorsed by, affiliated with, or supported by any bank or card
  scheme. Names (Lloyds, Barclays, Visa, Mastercard, etc.) are referenced only
  to describe interoperability and are the property of their owners.

By building or running this software you accept these terms.

---

> **Status: WORKING.** `identify` reproduces the Lloyds online-banking passcode
> — verified end to end (a generated code logged in). The two keys were (1) using
> the dedicated CAP applet `A0000002040000` ("LBG AUTH"), not the payment applet,
> and (2) prepending the PAN Sequence Number (5F34) to the token data when the
> card's 9F55 flag is set. Both are handled automatically. See `SPEC.md` for the
> full write-up.

## Build

    make build          # or: go build -o cardreader ./...

Needs Go (on this box: `export PATH=$PATH:/usr/lib/golang/bin`) and a running
`pcscd` with a card in the reader.

Sign was verified with an ING Belgium seven-digit challenge.

## Commands

| Command | What it does | Touches the card? |
|---|---|---|
| `cardreader info` | reader, AID, label, ATC, PIN tries | read-only |
| `cardreader discover` | read the CAP applet: AIP/AFL, CDOL1, 9F56 filter, 9F55/PSN | **bumps ATC** (GPO) |
| `cardreader scan` | sweep every SFI/record, dump TLVs, flag CAP tags | read-only¹ |
| `cardreader apps` | list every applet + probe the CAP AIDs | read-only |
| `cardreader getdata` | GET DATA sweep across the proprietary tag space | read-only |
| `cardreader identify [-date <hex>] <pin>` | full CAP flow → passcode | **VERIFY + bumps ATC** |
| `cardreader sign [-debug] [-date <hex>] <pin> <challenge>` | CAP code bound to a six- or seven-digit challenge | **VERIFY + bumps ATC** |
| `cardreader cap ...` | recompute a passcode offline from captured data | no card |

¹ `scan` is read-only unless you pass `-gpo` (which sends GPO and bumps the ATC).

Global flag `-trace` prints every APDU (the `VERIFY` PIN block is masked).

`make` shortcuts: `make info` / `discover` / `scan` / `identify PIN=xxxx` /
`cap ARGS="..."`.

## Sign

    cardreader sign <pin> 012345

Enter the challenge exactly as shown, including leading zeroes. A seven-digit
challenge displayed as `0123 456` can be entered as `"0123 456"` or `0123456`.
Sign uses Belgian CAP Mode 2 with Transaction Data Signing (TDS) and
requires a dedicated CAP applet with a 9F56 bit filter. It prints the CAP
code. With `-trace`, the trace includes raw card data. Use `cardreader sign -debug <pin> <challenge>` to
log card operations, status words, and cryptogram metadata on stderr. Debug
output omits the PIN, challenge, cryptogram bytes, and generated code.

## Offline Sign fuzzing

    go test -run='^$' -fuzz='^FuzzSignCode$' -fuzztime=15s

The fuzz target starts with synthetic card responses and mutates the response
bytes and challenge. It exercises parsing, signing, and the Belgian bit filter
without accessing a card or contacting ING. It checks local behavior. Bank
acceptance requires an issuer-specific reference vector or a working reader.

## Offline recompute

`cap` never touches the card, so passcode conventions can be explored freely:

    # (synthetic example values)
    cardreader cap -psn 01 -cid 80 -atc 0001 -ac 1122334455667788 \
                   -iad 06010A03A40000 -ipb 010001FFFFFF00000000000000000000000000
    cardreader cap ... -all          # every candidate derivation
    cardreader cap ... -ipb <hex>    # supply an explicit 9F56 bit filter
    cardreader cap ... -psn <hex>    # prepend a PAN Sequence Number

Flags: `-cid -atc -ac -iad -ipb -psn -mode {CAP|VISA} -digits N -all`.

## Safety

- `identify` and `sign` refuse when the PIN try counter is below 2, and never retries a
  rejected PIN (3 wrong tries block the card).
- Only `identify`, `sign`, `discover`, and `scan -gpo` change the card's ATC.
- Traces mask the PIN block and contain other card and transaction data.

## Files

    main.go     CLI + subcommands
    emv.go      command builders, ReadApp, CAP token algorithm
    tlv.go      BER-TLV parser
    apdu.go     APDU encoding + status-word decoding
    pcsc.go     card session (T=0 chaining, transactions, sharing-violation retry)
    third_party/go-libpcsclite   patched PC/SC library (fixes upstreamed: gballet/go-libpcsclite#10)
    STATUS.md   short status summary
    SPEC.md     full technical write-up

## Credits — the real heroes

This tool is only an implementation. The actual reverse-engineering of the CAP
protocol — the applet, the CDOL values, the PSN prepend, the bit filter, all of
it — was done by **Saar Drimer, Steven J. Murdoch, and Ross Anderson** in
*Optimised to Fail: Card Readers for Online Banking* (Financial Cryptography
2009): https://fc09.ifca.ai/papers/58_Optimized_to_fail.pdf. They did the
science; huge thanks to them.

## License

MIT — see [LICENSE](LICENSE). Provided "as is", without warranty; see the
disclaimer above.
