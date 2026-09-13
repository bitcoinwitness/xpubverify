# xpubverify

[![Tests](https://github.com/BitcoinWitness/xpubverify/actions/workflows/test.yml/badge.svg)](https://github.com/BitcoinWitness/xpubverify/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python 3.8 to 3.13](https://img.shields.io/badge/python-3.8%20to%203.13-blue.svg)
![Dependencies: none](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)

**Verify your hardware wallet's addresses from its public key. Generate a demo Confidence Report.**

*Public key in. Addresses out. Your seed must never touch this script.*

A standalone Python tool that derives Bitcoin addresses from an extended public key and demonstrates one of the Confidence Report types from Bitcoin Witness (xpub / ypub / zpub, Bitcoin mainnet). Pure Python. Standard library only. No external dependencies, network calls, or private-key operations of any kind.

Part of [Bitcoin Witness](https://bitcoinwitness.org): verification layer for your self-custody stack.

---

## Verify in 60 seconds

```bash
git clone https://github.com/BitcoinWitness/xpubverify.git
cd xpubverify
python3 xpubverify.py zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs
```

A clone leaves you on the `main` branch, which is the development tip. If you want a
release and not the tip, check out its tag and verify the signature, see `VERIFY.md` §1.

Expected first receive address: `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`.

This is the canonical BIP84 vector for the 12-word "abandon abandon ... about" mnemonic. If the output matches, the script is working correctly. Now run it with your own extended public key.

---

## Why this exists

Every hardware wallet you own displays a list of addresses and descriptors that should belong to your backed up seed. Those addresses are computed by the wallet's own firmware, the same firmware you are trusting to sign transactions. If the firmware is compromised, or there is an error in an update that came out recently, the addresses you see on screen may not be exactly the ones you expect or control. Worst case, if the hardware wallet is compromised, they may be the ones the attacker wants you to see and fund.

**Independent verification closes most of that loop.** Export the extended public key from your wallet, give it to a small, auditable script like this one, running on separate and ideally airgapped hardware, and compare the output to what your wallet displays. A match proves your wallet's *display* is consistent with the key it *exported*, which defeats host-side or companion-app address substitution. It cannot prove the key itself came from your seed: a fully compromised wallet could export a consistent attacker-controlled key, so pair this with a second independent [device](https://bitcoinwitness.org/compare.html) or full-seed verification (see [SECURITY.md](SECURITY.md)) for that threat. If the addresses differ, something is wrong.

`xpubverify` is that small, auditable script, and a demo workflow of Bitcoin Witness. It is about 2,200 lines of commented Python with zero external dependencies, and it never asks you for anything more than a public key.

---

## What it does

`xpubverify` classifies the extended public key first, and derives addresses only where a standard answer exists:

| Input | What is derived |
|---|---|
| `zpub...` at depth 3 (hardened account) | One template, BIP84 Native SegWit (`bc1q...`), the one the `zpub` prefix declares under SLIP-0132. Example: `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu` |
| `ypub...` at depth 3 (hardened account) | One template, BIP49 Nested SegWit (`3...`), as the prefix declares. Example: `37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf` |
| `xpub...` at depth 3 (hardened account) | **Four candidate templates**, BIP84 / BIP44 / BIP49 / BIP86, each complete. A plain `xpub` does not record its script type, so none is presented as the wallet's: resolve the template before using an address. The BIP44 candidate of the TV1 key: `1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA` |
| `xpub...` + `--taproot` | One template, BIP86 Taproot (`bc1p...`), as the operator's choice, labelled as such, not a claim about the key. Example, from the BIP86 account key listed below: `bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr` |
| A depth-0 root key | Nothing. Every standard account path begins with hardened derivation, which a public key cannot perform, so the tool says so and asks for the account's descriptor or account-level key |
| Any other depth, or depth 3 with a non-hardened child | Nothing. The key is not a standard account key: the raw metadata is shown and a descriptor or an explicit policy and path is requested |
| A `tpub` / `upub` / `vpub` / `Upub` / `Vpub` (testnet) | Refused by name. Bitcoin mainnet only |
| A `Ypub` / `Zpub` (SLIP-132 multisig cosigner key) | Refused by name. No single-key template applies to a cosigner key, verify it in a wallet that reads the complete descriptor or cosigner file |
| An output descriptor or a multisig cosigner file | Recognised and refused, with a pointer to a wallet that reads descriptors. This tool parses no descriptor |

The example addresses in this table come from the canonical BIP39 test vector (the 12-word
"abandon ... about" mnemonic, no passphrase). The keys behind them, so every row can be
reproduced with `python3 xpubverify.py <key>`:

| Row | Key |
|---|---|
| `zpub` (BIP84 account) | `zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs` |
| `ypub` (BIP49 account) | `ypub6Ww3ibxVfGzLrAH1PNcjyAWenMTbbAosGNB6VvmSEgytSER9azLDWCxoJwW7Ke7icmizBMXrzBx9979FfaHxHcrArf3zbeJJJUZPf663zsP` |
| bare `xpub` (the BIP44 candidate's address above is this key's) | `xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj` |
| `xpub` + `--taproot` (BIP86 account) | `xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ` |

A ypub / zpub prefix is a declaration by whatever serialised the key, not proof of its derivation history: the report says so. Receive addresses come from branch 0, change addresses from branch 1, exactly as defined by BIP44. Each template's path is the standard path for that template at the account index read from the key (`m/84'/0'/2'` for an account-2 key), a convention, never a claim about the key's origin.

> **Privacy:** an extended public key cannot spend, but anyone who holds it can see your account's entire past and future transaction history. Treat it as financially sensitive and share it deliberately.

---

## Usage

### Plain text

```bash
python3 xpubverify.py zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs
```

### JSON output

```bash
python3 xpubverify.py --json --receive-count 2 --change-count 1 zpub6rFR7y4Q2AijB...
```

```json
{
  "schema_version": 2,
  "dispatch": "declared-policy",
  "dispatch_reason": "slip132",
  "version_name": "zpub",
  "network": "mainnet",
  "declared_address_type": "p2wpkh",
  "requested_address_type": null,
  "source_extended_key": "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs",
  "depth": 3,
  "child_index": 2147483648,
  "child_hardened": true,
  "account_index": 0,
  "parent_fingerprint": "7ef32bdb",
  "key_fingerprint": "fd13aac9",
  "derivation_path": "m/84'/0'/0'",
  "templates": [
    {
      "address_type": "p2wpkh",
      "label": "Native SegWit (P2WPKH)",
      "bip": "BIP84",
      "path": "m/84'/0'/0'",
      "selection": "declared",
      "receive": [
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"
      ],
      "change": [
        "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"
      ],
      "descriptor_receive": "wpkh(xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/0/*)#kj7aqcx6",
      "descriptor_change": "wpkh(xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/1/*)#8xmuadkz"
    }
  ],
  "derivation_path_note": "The zpub prefix declares P2WPKH under SLIP-0132, so one template is listed, at that template's standard path for account 0, m/84'/0'/0'. The prefix is a declaration by whatever serialised the key, not proof of its derivation history."
}
```

`schema_version` is 2, the version of this per-template JSON shape. The Bitcoin Witness
appliance numbers its own derivation output the same way, with one top-level field named
differently (`key_depth` there, `depth` here). There are no flat top-level `receive` /
`change` / `address_type` / `descriptors` keys, so a consumer that expects one address
set fails visibly rather than presenting one candidate as "the" addresses. `dispatch` names the
class the key was routed to: `four-candidates` (a bare depth-3 hardened `xpub`, four
entries in `templates`), `declared-policy` (a `ypub` / `zpub`, one entry),
`operator-chosen` (`--taproot`, one entry), `root` or `unexpected-depth` (no entry).
Each template carries its label, BIP, standard path at the account index read from
the key (`account_index`), the addresses, and its BIP380 receive and change output
descriptors with checksums, re-importable watch-only into Sparrow / Bitcoin Core /
Specter. `source_extended_key` lets a future verifier holding only the saved JSON
re-derive the children independently of this tool. `key_fingerprint` is the BIP32
fingerprint of the key itself (hash160 of its compressed pubkey, first 4 bytes),
version-byte-independent: for a depth-3 account key it is the appliance's "Account
Key Fingerprint", for a depth-0 root it is the wallet's master fingerprint, which is
why the field is not called an account fingerprint. `derivation_path` names
one path only where one template is printed (the template's convention path), and
is empty for the four-candidate route, which claims no path for the key.
`derivation_path_note` explains the class in one sentence, the same text the default
text output prints, single-sourced so the two cannot drift apart.

### Custom counts

```bash
python3 xpubverify.py --receive-count 20 --change-count 10 zpub6rFR7y4Q2AijB...
```

### Read from stdin

```bash
cat my-wallet.xpub | python3 xpubverify.py --json
```

### Taproot (BIP86)

```bash
python3 xpubverify.py --taproot xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ
```

A bare `xpub` already carries the Taproot template as one of its four candidates.
`--taproot` narrows the output to that one template as the operator's choice: the output
is labelled operator-chosen, not a claim about the key. It takes a depth-3 hardened
`xpub` specifically: BIP86 uses the `0488B21E` version bytes, so passing a `ypub` or
`zpub` with `--taproot` is refused rather than reinterpreted, and a key that derives no
template (a root, an unexpected depth) is refused too, since there is nothing to select.

### Mainnet only

A testnet key (`tpub`, `upub`, `vpub`, `Upub`, `Vpub`) is refused by name. The tool
mirrors the Bitcoin Witness appliance, which is Bitcoin mainnet only, so every address
it prints is a mainnet address.

### Descriptors and cosigner files are recognised, not parsed

An output descriptor (`wpkh(...)`, `wsh(sortedmulti(...))#checksum`, a `[fingerprint/path]`
key origin) or a multisig cosigner file pasted into this tool is recognised and refused
with a pointer: a descriptor states its own policy, so import it into a wallet that reads
descriptors (Sparrow, Bitcoin Core, Specter) and compare that wallet's addresses with your
signing device. A multisig wallet's addresses depend on every cosigner, so it is never
verified from one cosigner's key alone.

### DEMO verification report (`--report`)

```bash
python3 xpubverify.py --report zpub6rFR7y4Q2AijB...
```

`--report` prints a formatted **demo** verification report: the template
addresses (four candidates for a bare `xpub`, one for a `ypub` / `zpub`), the
matching **BIP380 output descriptors** (two complete descriptors per template, one
for the receive chain `/0/*` and one for the change chain `/1/*`, each with its own
`#checksum`, re-importable watch-only into Sparrow / Bitcoin Core / Specter), and a
**deterministic self-hash** at the foot: re-run the identical
command and every byte, including the hash, reproduces exactly. That
reproducibility *is* the point: it is a self-checksum you can verify, not a
signature you have to trust.

The layout **mirrors the Bitcoin Witness appliance Confidence Report block for
block**: the same box title, aligned header grid, `VERIFICATION TYPE: Extended
Public Key Verification`, the depth-aware fingerprint header (Account Key and
Parent Fingerprint for an account key, Master Fingerprint for a root, neither for
a non-account key), the same explainer, multisig note, Scope and BEFORE USING
blocks, and the verbatim **IMPORTANT** and **PRIVACY** disclaimers, so the demo
shows you exactly what the appliance's report looks like. The values that must
differ are the honest ones: the demo says so at top and foot, carries no real
timestamp (it is deterministic), reports its air-gap status as DEMO, and points a
multisig cosigner at a wallet that reads descriptors rather than at the appliance's
multisig mode. A root or unexpected-depth key gets a report that prints no address
and says why.

> **This report is always a demo, and it says so.** It demonstrates the
> *format* of the Bitcoin Witness Confidence Report, produced by this free,
> internet-connected, watch-only tool. It is **not air-gapped** and **not
> GPG-signed**, and it proves only that the addresses derive from the extended
> public key you supplied, nothing about the backup phrase behind that key,
> and nothing about funds. For a real, air-gapped, GPG-signed Confidence
> Report, use the [Bitcoin Witness](https://bitcoinwitness.org) appliance.

The descriptors carry no key-origin `[fingerprint/path]`: a bare account xpub
does not contain its master fingerprint or full derivation path, so the tool
claims none rather than inventing one. The same honesty runs through the whole
tool: a bare `xpub` is answered with every template it fits, never with one
presented as the wallet's, a `ypub` / `zpub` template path is labelled as the
prefix's convention rather than the key's origin, and the account index in that
path is read from the key rather than assumed to be 0.

### Run the embedded self-test

```bash
python3 xpubverify.py --self-test
```

---

## What it does not do

- **It does not accept seeds, mnemonics, or passphrases.** There is no code path in the tool that reads secret material. If you pasted an extended private key by mistake (any of the ten SLIP-0132 private prefixes: xprv, yprv, zprv, Yprv, Zprv, tprv, uprv, vprv, Uprv, Vprv), the script names it, exits with an error and refuses to continue.
- **It does not parse descriptors or cosigner files, and it does not accept testnet keys.** A pasted descriptor or cosigner file is recognised and refused with a pointer to a wallet that reads it, and a `tpub` / `upub` / `vpub` / `Upub` / `Vpub` is refused by name (mainnet only).
- **It does not sign transactions.** This is a derivation tool only. For signing, see the full [Bitcoin Witness](https://bitcoinwitness.org) appliance.
- **It does not make network calls.** The Python module imports exactly five stdlib modules: `hashlib`, `hmac`, `json`, `struct`, and `sys`. No `socket`, `urllib`, `http`, `requests`, `ssl`, or `subprocess`.
- **It does not write files.** Output goes to stdout. The tool reads only its argument or stdin, and opens no file.
- **Its `--report` output is a demo, never a signed record.** It shows the Confidence Report *format*: it is not air-gapped and not GPG-signed, its self-hash is a checksum and not a signature, and the report itself states this. Do not treat it as the appliance's signed Confidence Report.

If you need full seed verification (checking that a mnemonic produces the xpub you expect), or a real air-gapped, GPG-signed Confidence Report, use [Bitcoin Witness](https://bitcoinwitness.org) on an air-gapped appliance.

---

## How to audit

The whole tool is one file. Read it.

```bash
wc -l xpubverify.py        # ~2,200 lines of commented Python
python3 xpubverify.py --self-test
python3 test_xpubverify.py
```

Verify no dangerous imports:

```bash
grep -E "import (socket|urllib|http|requests|ssl|subprocess|pickle|marshal|ctypes|cffi)" xpubverify.py
# (no output expected)
```

Verify no code execution primitives:

```bash
grep -E "exec\(|eval\(|compile\(|__import__\(|os\.system|os\.popen" xpubverify.py
# (no output expected)
```

Verify no file writes:

```bash
grep -E "open\([^)]*['\"][wax+]|\.write\(" xpubverify.py
# (no output expected)
```

Verify no private-key-related code (case-insensitive):

```bash
grep -iE "\b(private|secret|seed|mnemonic|pbkdf)" xpubverify.py
# Matches appear only in prose, code comments, docstrings, and the demo
# report's IMPORTANT / PRIVACY disclaimer strings (which tell you the tool is
# seed-free), never in secret-handling code. The automated test proves this
# by stripping comments, docstrings, and string-literal contents before
# grepping, so a seed-handling identifier used as code would still be caught
# (one smuggled inside an f-string is blanked with the string, and the AST
# import allowlist is what catches that shape).
```

The test suite (`test_xpubverify.py`) enforces all of these as automated assertions. The stdlib-only run produces **405 passed, 1 SKIPPED**. The SKIP is the independent-reference cross-validation, which only runs when a third-party BIP32 reference library is installed.

For the strongest possible verification, install `embit` (Stepan Snigirev's pure-Python lib) or `bip32` (Darosior's minimal lib) from PyPI. The cross-validation re-derives every TV1 address using the reference library and asserts byte-for-byte agreement with `xpubverify`:

```bash
pip install embit
python3 test_xpubverify.py
# the run ends with: "ALL 429 CHECKS PASSED"  (405 stdlib + 24 cross-validation)
```

---

## BIP compatibility

| BIP | Name | Role in xpubverify |
|---|---|---|
| [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) | Hierarchical Deterministic Wallets | CKDpub (non-hardened public-child derivation) |
| [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) | Multi-account hierarchy | `xpub` version bytes, `1...` addresses |
| [BIP49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki) | Derivation for P2WPKH-in-P2SH | `ypub` version bytes, `3...` addresses |
| [BIP84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) | Native SegWit P2WPKH | `zpub` version bytes, `bc1q...` addresses |
| [BIP86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) | Key-path Taproot | the Taproot candidate of every bare `xpub`, or the `--taproot` selection, `bc1p...` addresses |
| [BIP173](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki) | Bech32 | Witness v0 encoding |
| [BIP350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) | Bech32m | Witness v1+ encoding |
| [BIP380](https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki) | Output Script Descriptors | the descriptor checksum, one receive and one change descriptor per template |
| [SLIP-132](https://github.com/satoshilabs/slips/blob/master/slip-0132.md) | Extended key version bytes | Input-prefix recognition |

The BIP32 master-key vectors 1 to 3, a spec-anchored CKDpub derivation check, the full BIP32 vector-5 invalid-key sweep, and the canonical BIP84 / BIP86 published address vectors are all included in the test suite.

---

## License

MIT. See `LICENSE`. `xpubverify.py` embeds a pure-Python RIPEMD-160 port (MIT, Copyright (c)
2021 Pieter Wuille) for platforms whose OpenSSL has dropped that hash, with its notice reproduced
verbatim in the source and compared against `LICENSE` by the test suite.
