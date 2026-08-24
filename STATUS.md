# Status

**WORKING — verified end to end.** `cardreader identify <pin>` generates a valid
Lloyds (LBG) online-banking passcode; a generated code logged in successfully
(2026-08-24).

## What works

- Full PC/SC access to a contact T=0 card via a patched `go-libpcsclite`
  (pure socket, no cgo). Three upstream library bugs fixed — see `SPEC.md`.
  Fixes submitted upstream: https://github.com/gballet/go-libpcsclite/pull/10
  (the `third_party/` copy can be dropped once/if that PR merges).
- Card investigation: `info`, `discover`, `scan`, `apps`, `getdata`.
- The complete CAP "Identify" flow: select the CAP applet → VERIFY PIN →
  GENERATE AC → bit-select the passcode.
- Offline recompute (`cap`) with `-ipb` / `-psn` / `-mode` / `-digits` / `-date`.

## The two things that made it work

1. **Correct applet.** The passcode comes from the dedicated CAP applet
   `A0000002040000` ("LBG AUTH"), not the `A0000003861010` payment applet. Only
   the CAP applet carries the CDOL1 and the `9F56` bit filter. The tool selects
   it automatically.
2. **PSN prepend.** The applet's `9F55` has bit `0x40` set, so the PAN Sequence
   Number (`5F34`) is prepended to the token data
   (`PSN‖CID‖ATC‖AC‖IAD`, 19 bytes = filter length). Handled automatically.

## Verified against

- `zoobab/EMVCAP` `generate_otp` — identical output on the same capture.
- EFTlab's published reference vector (token `1385`).

## Caveats

- The `9A` transaction-date fill for the `…040000` applet is `000000` (the
  tool's default). If a future card/applet needs `010101`, use
  `identify -date 010101 <pin>`.
- Every `identify` / `discover` / `scan -gpo` advances the card's ATC; the bank
  accepts codes within an ATC window, so this is fine.
- `identify` refuses when the PIN try counter is < 2 and never retries a
  rejected PIN (3 failures block the card until reset at an ATM).

## Scope

Personal, own-card use. Not affiliated with any bank or card scheme. See the
disclaimer and MIT license in `README.md` / `LICENSE`.
