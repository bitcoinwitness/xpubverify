# Changelog

All notable changes to `xpubverify` are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-09-13

Initial release of this repository. `xpubverify` is a standalone, watch-only tool
that derives Bitcoin receive and change addresses from an extended public key,
using only the Python standard library. Public key in, addresses out. No secret
material ever enters the tool.

### What it does

- **Classifies the key first, and derives only where a standard answer exists.**
  A bare depth-3 hardened `xpub` yields four candidate templates (BIP84 / BIP44 /
  BIP49 / BIP86, in that fixed order, no likelihood attached), because a plain
  `xpub` does not record its script type and presenting one template as the
  wallet's addresses would rest on no evidence. A `ypub` / `zpub` yields the one
  template its SLIP-0132 prefix declares, with the template's standard path
  printed as a convention ("Template used for this report: m/84'/0'/0'") and the
  account index read from the key (an account-2 key prints `m/84'/0'/2'`).
  `--taproot` selects the BIP86 template as the operator's choice, labelled as
  such. A depth-0 root, any other depth, or a depth-3 key whose final child is
  not hardened derives nothing: the tool prints the key's metadata and asks for
  the account's complete descriptor or its account-level key.
- **Emits BIP380 single-sig output descriptors per template, receive (`/0/*`)
  and change (`/1/*`), each with its own checksum**, re-importable watch-only
  into Sparrow, Bitcoin Core, or Specter. A checksum covers the exact text
  before it, so a receive descriptor cannot be edited into a change descriptor,
  which is why both are printed.
- **`--json` emits schema 2**, the per-template shape (the Bitcoin Witness
  appliance numbers its own derivation output the same way): `templates[]` (one object per
  template with `label`, `bip`, `path`, `selection`, `receive`, `change`,
  `descriptor_receive`, `descriptor_change`), plus `schema_version`, `dispatch`,
  `dispatch_reason`, `declared_address_type`, `requested_address_type`,
  `child_hardened`, `account_index`, `key_fingerprint` (the BIP32 fingerprint of
  the key itself, which for a depth-0 root is the wallet's master fingerprint),
  `derivation_path` (the one template path on the single-template routes, empty
  on the four-candidate route, which claims no path), and `derivation_path_note`
  (the one-sentence class explanation the text output also prints, single-sourced
  so the two cannot drift).
- **`--report` prints a deterministic demo verification report** that mirrors
  the Bitcoin Witness appliance's Confidence Report block for block: the
  depth-aware fingerprint header (Account Key + Parent Fingerprint for an account
  key, Master Fingerprint for a root, neither for a non-account key), the
  four-paths explainer, the multisig cosigner note, the Scope and BEFORE USING
  blocks before the address lists, the bare `xpub (as supplied):` key row, the
  descriptor pair per template, and the re-verify steps (the descriptor as the
  resolving evidence, then the seed-based check: derive the candidate parent,
  compare its fingerprint, derive the recorded account child and confirm the
  extended public key matches, and finally the SHA-256 step, which confirms the
  report body is unchanged and by itself says nothing about who made it). The
  operator-chosen `--taproot` report carries a `TEMPLATE STATUS:
  OPERATOR-SELECTED, NOT DETERMINED FROM THIS KEY` line and an address note
  before the addresses. A root report's PRIVACY footer names the non-hardened
  descendants the key can derive rather than "every address of this wallet".
  It is a demo and says so at the top and beside the hash: it is produced by
  this free, online-capable tool, so it is not air-gapped and not GPG-signed,
  and its `Report SHA-256` line is a self-checksum (re-run and compare), not a
  signature.
- **Mainnet only.** A testnet key (`tpub` / `upub` / `vpub` / `Upub` / `Vpub`) is
  refused by name, never derived, matching the appliance.
- **A pasted output descriptor or multisig cosigner file is recognised and
  refused** with a pointer to a wallet that reads descriptors, before the length
  guard, so a real multisig descriptor is not reported as merely "input too
  long". Recognition only: nothing is parsed or derived.
- `--self-test` runs the embedded vectors from the single file.

### Honesty properties

- **No secret handling.** The tool imports exactly five stdlib modules
  (`hashlib`, `hmac`, `json`, `struct`, `sys`), makes no network calls, writes no
  files, and refuses an extended private key (all ten SLIP-0132 private prefixes
  are named, xprv / yprv / zprv / Yprv / Zprv / tprv / uprv / vprv / Uprv / Vprv)
  with a clear message. The test suite enforces all of this: a safety grep for
  secret-material terms in functional code, an AST-based import allowlist, and
  blocklists for dangerous imports and calls.
- **No fabricated derivation path.** For a bare extended key the tool claims no
  full `m/purpose'/coin'/account'` path, because a bare key cannot attest one
  (it carries no key-origin). The four-candidate route claims none, and the
  single-template routes name the standard path for the declared policy as a
  convention, not as the key's origin. The account or derivation-path note
  reaches every output surface (text, `--json`, `--report`) from one helper.
- **The third-party MIT notice for the RIPEMD-160 port is reproduced verbatim**
  (Copyright (c) 2021 Pieter Wuille), and the suite compares it against
  `LICENSE` rather than sampling a few lines.

### Verification (all re-runnable by the reader)

- Official vectors asserted in the suite: BIP32 test vectors 1 to 3 (master-key
  decode) plus a spec-anchored CKDpub check and the full vector-5 invalid-key
  sweep, the canonical BIP84 / BIP86 published address vectors, the BIP380
  descriptor checksum (`raw(deadbeef)#89f8spxm`), and the official RIPEMD-160
  vectors against the pure-Python fallback.
- Cross-validation: with a third-party BIP32 reference library installed
  (`embit` or `bip32`), the suite re-derives every TV1 address with that
  independent codebase and asserts byte-for-byte agreement.
- Suite size: 405 checks with the standard library alone (plus 1 SKIP for the
  cross-validation), 429 with a reference library. A floor guard turns the run
  red if the suite shrinks.
- Release integrity: each release is published with a GPG-signed `git tag`, and
  the `sha256sum` of `xpubverify.py` and `test_xpubverify.py` is recorded on that
  release (see `VERIFY.md`).

### Note on the earlier repository

An earlier repository under the same name (public from 2026-09-10) was retired
when this one was published. Its tool read a bare `xpub` as BIP44 only, accepted
testnet keys, and emitted a flat `--json` shape. This repository starts the
version line afresh at 1.0.0. The retired repository's tool was also numbered
1.0.0. It is a different codebase and its file hashes differ, so compare only
against the hashes published on this repository's signed tag.
