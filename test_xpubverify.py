#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
xpubverify, test suite.

Hand-rolled test runner (no unittest framework) to keep the test file
dependency-free just like the tool it tests. Run with:

    python3 test_xpubverify.py

Sections:
    1. Module-level TV1 / TV2 / BIP32 vectors
    2. BIP32 test-vector decode round-trip
    3. Real-world xpub / ypub / zpub / taproot derivation
    4. Edge-case error handling
    5. Safety greps against the xpubverify.py source
    6. JSON schema
    7. CLI integration (--self-test, --json, --version)
    8. Independent-reference cross-validation

Section 8 imports a third-party BIP32 library (embit or bip32) and asserts that xpubverify and the reference
library agree on every derived address. If none of those libraries is
installed, the cross-check SKIPs with an install hint instead of
failing. The tool's zero-dep guarantee means default CI has no
reference lib available. Auditors are expected to install at least one
reference library before declaring the suite green.
"""

import ast
import contextlib
import io
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xpubverify as xv


PASS = 0
FAIL = 0
SKIP = 0
TOTAL = 0


def section(name):
    print()
    print("-" * 60)
    print(f"  {name}")
    print("-" * 60)


def test(name, got, expected):
    global PASS, FAIL, TOTAL
    TOTAL += 1
    if got == expected:
        PASS += 1
        print(f"  ok    {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}")
        print(f"        expected: {expected!r}")
        print(f"        got:      {got!r}")


def test_raises(name, fn, exc=ValueError):
    global PASS, FAIL, TOTAL
    TOTAL += 1
    try:
        fn()
    except exc:
        PASS += 1
        print(f"  ok    {name}")
        return
    except Exception as e:
        FAIL += 1
        print(f"  FAIL  {name}: expected {exc.__name__}, got "
              f"{type(e).__name__}: {e}")
        return
    FAIL += 1
    print(f"  FAIL  {name}: expected {exc.__name__}, no exception raised")


def skip(name, reason):
    global SKIP, TOTAL
    TOTAL += 1
    SKIP += 1
    print(f"  SKIP  {name}: {reason}")


# ─────────────────────────────────────────────
# Section 1, Test vectors
# ─────────────────────────────────────────────

# Test Vector 1, 12-word "abandon abandon ... about", no passphrase
TV1_XPUB = ("xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5W"
            "SWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj")
TV1_YPUB = ("ypub6Ww3ibxVfGzLrAH1PNcjyAWenMTbbAosGNB6VvmSEgytSER9azLDW"
            "CxoJwW7Ke7icmizBMXrzBx9979FfaHxHcrArf3zbeJJJUZPf663zsP")
TV1_ZPUB = ("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3"
            "EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs")
TV1_BIP86_XPUB = ("xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxar"
                  "j2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj"
                  "92pReUsQ")

TV1_BIP84_RECEIVE = [
    "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
    "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g",
    "bc1qp59yckz4ae5c4efgw2s5wfyvrz0ala7rgvuz8z",
]
TV1_BIP84_CHANGE_0 = "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"

TV1_BIP44_RECEIVE = [
    "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
    "1Ak8PffB2meyfYnbXZR9EGfLfFZVpzJvQP",
    "1MNF5RSaabFwcbtJirJwKnDytsXXEsVsNb",
]
TV1_BIP44_CHANGE_0 = "1J3J6EvPrv8q6AC3VCjWV45Uf3nssNMRtH"

TV1_BIP49_RECEIVE_0 = "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"
TV1_BIP49_CHANGE_0 = "34K56kSjgUCUSD8GTtuF7c9Zzwokbs6uZ7"

TV1_BIP86_RECEIVE = [
    "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
    "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh",
    "bc1p0d0rhyynq0awa9m8cqrcr8f5nxqx3aw29w4ru5u9my3h0sfygnzs9khxz8",
]
TV1_BIP86_CHANGE_0 = "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7"

# Test Vector 2, "abandon abandon ... about" with passphrase "TREZOR"
TV2_ZPUB = ("zpub6rXDN3yuixCtvAyzKn3uWLDr8qXKEQ2orduEL5AAysdHZmuPVUL2vbMQ"
            "DEhp8L9hRsgM8J8idDNPdZjrob8R5e7x7UoYXVdfjDG96TLa7La")
TV2_BIP84_RECEIVE_0 = "bc1qv5rmq0kt9yz3pm36wvzct7p3x6mtgehjul0feu"

# BIP32 Vector 1 master xpub (depth 0, empty parent fingerprint).
BIP32_V1_MASTER_XPUB = (
    "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2g"
    "Z29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
)
# BIP32 Vector 1 at m/0'.
BIP32_V1_M0H_XPUB = (
    "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6"
    "LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"
)
# BIP32 Vector 2 master xpub.
BIP32_V2_MASTER_XPUB = (
    "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCG"
    "u8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB"
)
# BIP32 Vector 3 master xpub (leading-zero edge case).
BIP32_V3_MASTER_XPUB = (
    "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRo"
    "P7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13"
)

# A real account-2 key: m/84'/0'/2' of the TV1 seed, derived (and its first
# receive address cross-checked) by the Bitcoin Witness appliance,
# which this tool deliberately cannot do (it has no private derivation). Child
# index 0x80000002, parent fingerprint 7ef32bdb (the m/84'/0' node), key
# fingerprint 93304cea. Never a label-only fixture: the account index gate must
# be proven against a key whose whole header, not just its child number, is
# genuine.
TV1_ACCT2_ZPUB = ("zpub6rFR7y4Q2AijHxf5H8YD9SZ1S1hrLi3PmbR9iJeVVZSJmK8R86EPCwBhyTaycoeXEV"
                  "qLigViktQUy2tt3yLnvcZ7BcXz9QxHrLjaTeJn3xL")
TV1_ACCT2_XPUB = ("xpub6CatWdiZiodmbNGqcQxxjGN165QxTU4PwNNi9WrijYgYf7VxcmuFxosRw3foczLgRD"
                  "bjDjJbqZhPCTfkcaWmL9BuSw98ybKKJtcHgWeryy6")
TV1_ACCT2_BIP84_RECEIVE_0 = "bc1qkljqd65ax6mdpyzm9c2r8scg8euymkfqauukae"


# ─────────────────────────────────────────────
# Section 2, BIP32 decode round-trip
# ─────────────────────────────────────────────

def test_bip32_decode():
    section("BIP32 test vector decode round-trip")

    m1 = xv.decode_extended_pubkey(BIP32_V1_MASTER_XPUB)
    test("BIP32 V1 master depth",             m1['depth'], 0)
    test("BIP32 V1 master parent_fingerprint",
         m1['parent_fingerprint'].hex(), "00000000")
    test("BIP32 V1 master child_index",       m1['child_index'], 0)
    test("BIP32 V1 master chain_code length", len(m1['chain_code']), 32)
    test("BIP32 V1 master pubkey length",     len(m1['pubkey']), 33)
    test("BIP32 V1 master pubkey prefix",     m1['pubkey'][0] in (0x02, 0x03), True)

    m1h = xv.decode_extended_pubkey(BIP32_V1_M0H_XPUB)
    test("BIP32 V1 m/0' depth",           m1h['depth'], 1)
    test("BIP32 V1 m/0' child_index",     m1h['child_index'], 0x80000000)
    test("BIP32 V1 m/0' parent != zero",
         m1h['parent_fingerprint'] != b'\x00\x00\x00\x00', True)

    m2 = xv.decode_extended_pubkey(BIP32_V2_MASTER_XPUB)
    test("BIP32 V2 master depth", m2['depth'], 0)
    test("BIP32 V2 master version_name", m2['version_name'], 'xpub')

    m3 = xv.decode_extended_pubkey(BIP32_V3_MASTER_XPUB)
    test("BIP32 V3 master depth", m3['depth'], 0)


# ─────────────────────────────────────────────
# Section 3, Real-world derivation (TV1 / TV2)
# ─────────────────────────────────────────────

def _one(result):
    """The single template of a declared-policy / operator-chosen result."""
    return result['templates'][0]


def _tmpl(result, address_type):
    """The template of `address_type` in a four-candidate result."""
    return [t for t in result['templates'] if t['address_type'] == address_type][0]


def test_derive_tv1():
    section("TV1 derivation (xpub / ypub / zpub), schema 2")

    # A zpub declares its one template (BIP84 native SegWit), at the template's
    # standard path for the account index read from the key.
    z = xv.derive_addresses(TV1_ZPUB, receive_count=3, change_count=1)
    test("TV1 zpub schema_version", z['schema_version'], 2)
    test("TV1 zpub version_name", z['version_name'], 'zpub')
    test("TV1 zpub network",      z['network'], 'mainnet')
    test("TV1 zpub dispatch",     z['dispatch'], 'declared-policy')
    test("TV1 zpub declared_address_type", z['declared_address_type'], 'p2wpkh')
    test("TV1 zpub depth",        z['depth'], 3)
    test("TV1 zpub one template", len(z['templates']), 1)
    test("TV1 zpub template address_type", _one(z)['address_type'], 'p2wpkh')
    test("TV1 zpub template selection", _one(z)['selection'], 'declared')
    test("TV1 BIP84 receive[0]",  _one(z)['receive'][0], TV1_BIP84_RECEIVE[0])
    test("TV1 BIP84 receive[1]",  _one(z)['receive'][1], TV1_BIP84_RECEIVE[1])
    test("TV1 BIP84 receive[2]",  _one(z)['receive'][2], TV1_BIP84_RECEIVE[2])
    test("TV1 BIP84 change[0]",   _one(z)['change'][0],  TV1_BIP84_CHANGE_0)
    test("TV1 zpub template path m/84'/0'/0'", _one(z)['path'], "m/84'/0'/0'")
    test("TV1 zpub derivation_path == the one template path", z['derivation_path'], "m/84'/0'/0'")
    test("TV1 zpub account_index read from the key", z['account_index'], 0)
    # No flat address keys on the bare-key route: a one-set consumer fails visibly
    # rather than presenting one candidate as "the" addresses.
    for k in ('receive', 'change', 'address_type', 'descriptors', 'account_fingerprint'):
        test(f"TV1 zpub: no flat '{k}' key (schema 2)", k in z, False)

    # A plain xpub yields four candidate templates in order 84 / 44 / 49 / 86
    # and claims no path for the key, and the Legacy candidate is the BIP44 vector.
    x = xv.derive_addresses(TV1_XPUB, receive_count=3, change_count=1)
    test("TV1 xpub dispatch", x['dispatch'], 'four-candidates')
    test("TV1 xpub declares no script type", x['declared_address_type'], None)
    test("TV1 xpub four templates in order",
         [t['address_type'] for t in x['templates']], ['p2wpkh', 'p2pkh', 'p2sh-p2wpkh', 'p2tr'])
    test("TV1 xpub claims no path for the key", x['derivation_path'], "")
    test("TV1 xpub each heading carries its own template path",
         [t['path'] for t in x['templates']],
         ["m/84'/0'/0'", "m/44'/0'/0'", "m/49'/0'/0'", "m/86'/0'/0'"])
    test("TV1 xpub every selection == candidate",
         all(t['selection'] == 'candidate' for t in x['templates']), True)
    test("TV1 BIP44 receive[0]",  _tmpl(x, 'p2pkh')['receive'][0], TV1_BIP44_RECEIVE[0])
    test("TV1 BIP44 receive[1]",  _tmpl(x, 'p2pkh')['receive'][1], TV1_BIP44_RECEIVE[1])
    test("TV1 BIP44 receive[2]",  _tmpl(x, 'p2pkh')['receive'][2], TV1_BIP44_RECEIVE[2])
    test("TV1 BIP44 change[0]",   _tmpl(x, 'p2pkh')['change'][0],  TV1_BIP44_CHANGE_0)
    # The four sets are four encodings of the same child keys of this key.
    # TV1_XPUB is the m/44'/0'/0' key, a different key from the m/84'/0'/0'
    # zpub, so its Native SegWit candidate must not equal the TV1 BIP84 vector
    # (a candidate is not the address of some other account's wallet).
    test("TV1 BIP44 xpub's Native SegWit candidate is not the m/84' wallet's address",
         _tmpl(x, 'p2wpkh')['receive'][0] == TV1_BIP84_RECEIVE[0], False)
    test("TV1 BIP44 xpub's Native SegWit candidate is a bc1q address",
         _tmpl(x, 'p2wpkh')['receive'][0].startswith('bc1q'), True)

    y = xv.derive_addresses(TV1_YPUB, receive_count=1, change_count=1)
    test("TV1 ypub dispatch", y['dispatch'], 'declared-policy')
    test("TV1 ypub template address_type", _one(y)['address_type'], 'p2sh-p2wpkh')
    test("TV1 BIP49 receive[0]",  _one(y)['receive'][0], TV1_BIP49_RECEIVE_0)
    test("TV1 BIP49 change[0]",   _one(y)['change'][0],  TV1_BIP49_CHANGE_0)
    test("TV1 ypub derivation_path", y['derivation_path'], "m/49'/0'/0'")


def test_derive_tv1_taproot():
    section("TV1 BIP86 taproot: --taproot selects one operator-chosen template")
    t = xv.derive_addresses(TV1_BIP86_XPUB, receive_count=3, change_count=1,
                            taproot=True)
    test("TV1 BIP86 dispatch", t['dispatch'], 'operator-chosen')
    test("TV1 BIP86 one template", len(t['templates']), 1)
    test("TV1 BIP86 template address_type", _one(t)['address_type'], 'p2tr')
    test("TV1 BIP86 template selection", _one(t)['selection'], 'operator-chosen')
    test("TV1 BIP86 requested_address_type", t['requested_address_type'], 'p2tr')
    test("TV1 BIP86 receive[0]",   _one(t)['receive'][0], TV1_BIP86_RECEIVE[0])
    test("TV1 BIP86 receive[1]",   _one(t)['receive'][1], TV1_BIP86_RECEIVE[1])
    test("TV1 BIP86 receive[2]",   _one(t)['receive'][2], TV1_BIP86_RECEIVE[2])
    test("TV1 BIP86 change[0]",    _one(t)['change'][0],  TV1_BIP86_CHANGE_0)
    test("TV1 BIP86 derivation_path == the one template path", t['derivation_path'], "m/86'/0'/0'")
    # The same xpub without --taproot: four candidates, and its Taproot
    # candidate is byte-identical to the operator-chosen set.
    p = xv.derive_addresses(TV1_BIP86_XPUB, receive_count=3, change_count=1)
    test("without --taproot: four candidates", p['dispatch'], 'four-candidates')
    test("without --taproot: requested_address_type None", p['requested_address_type'], None)
    test("Taproot candidate == operator-chosen set",
         _tmpl(p, 'p2tr')['receive'], _one(t)['receive'])


def test_derive_tv2():
    section("TV2 derivation (passphrase TREZOR)")
    z = xv.derive_addresses(TV2_ZPUB, receive_count=1, change_count=1)
    test("TV2 zpub dispatch", z['dispatch'], 'declared-policy')
    test("TV2 zpub template address_type", _one(z)['address_type'], 'p2wpkh')
    test("TV2 BIP84 receive[0]",  _one(z)['receive'][0], TV2_BIP84_RECEIVE_0)
    # Guard the serialisation's provenance: the parent fingerprint is that of
    # m/84'/0' (a40176dc), not the grandparent m/84'. A wrong value here means
    # the fixture string is not what any conformant wallet serialises.
    test("TV2 parent_fingerprint (m/84'/0')", z['parent_fingerprint'], "a40176dc")


# ─────────────────────────────────────────────
# Section 4, Edge-case error handling
# ─────────────────────────────────────────────

def test_edge_cases():
    section("Edge cases and error paths")

    # Bad checksum: flip the last char.
    bad_cs = TV1_ZPUB[:-1] + ('B' if TV1_ZPUB[-1] != 'B' else 'C')
    test_raises("bad checksum",
                lambda: xv.decode_extended_pubkey(bad_cs))

    # Non-Base58 characters.
    for ch in ('0', 'O', 'I', 'l'):
        test_raises(f"rejects non-Base58 char {ch!r}",
                    lambda ch=ch: xv.decode_extended_pubkey(TV1_ZPUB[:-1] + ch))

    # Truncated input.
    test_raises("rejects truncated zpub",
                lambda: xv.decode_extended_pubkey(TV1_ZPUB[:-8]))

    # Non-string types.
    test_raises("rejects bytes input",
                lambda: xv.decode_extended_pubkey(TV1_ZPUB.encode()))
    test_raises("rejects None",
                lambda: xv.decode_extended_pubkey(None))
    test_raises("rejects empty string",
                lambda: xv.decode_extended_pubkey(""))

    # xprv input with matching checksum (BIP32 V1 master xprv).
    test_raises(
        "rejects xprv-class version bytes",
        lambda: xv.decode_extended_pubkey(
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        ),
    )

    # Bad counts.
    for bad in (0, -1, 'five', 20000, None, 1.5, True):
        test_raises(f"rejects receive_count={bad!r}",
                    lambda bad=bad: xv.derive_addresses(TV1_ZPUB, receive_count=bad))
        test_raises(f"rejects change_count={bad!r}",
                    lambda bad=bad: xv.derive_addresses(TV1_ZPUB, change_count=bad))

    # Hardened index on derive_child_pubkey.
    info = xv.decode_extended_pubkey(TV1_ZPUB)
    test_raises("rejects hardened index on CKDpub",
                lambda: xv.derive_child_pubkey(info['pubkey'],
                                                info['chain_code'],
                                                0x80000000))
    test_raises("rejects negative index on CKDpub",
                lambda: xv.derive_child_pubkey(info['pubkey'],
                                                info['chain_code'],
                                                -1))

    # --taproot on non-xpub.
    test_raises("rejects --taproot on zpub",
                lambda: xv.derive_addresses(TV1_ZPUB, taproot=True))
    test_raises("rejects --taproot on ypub",
                lambda: xv.derive_addresses(TV1_YPUB, taproot=True))


def test_bip32_vec5_invalid():
    """BIP32 official test vector 5, every invalid extended key is refused.

    A verify-don't-trust tool must never derive an address from a
    checksum-valid-but-structurally-invalid key: it must refuse the detectable
    wrong input rather than silently derive a wrong output. These are the 16
    canonical vec5 invalids from the BIP32 spec. xpubverify is watch-only and the
    version-allowlist authority (VERSION_TABLE), so it refuses ALL 16 with no
    deferral: xprv-class versions by the xprv guard, unknown versions by the
    allowlist, bad pubkey prefixes / not-on-curve by the 0x02|0x03 + curve check,
    and, via the depth-0 header-coherence guard (added 2026-08-12), the two xpub
    'zero depth with non-zero parent fingerprint / index' cases. The class, not
    just these samples, is covered: the guards test structural properties
    (depth==0 ⇒ parent_fp==0 ∧ index==0; prefix ∈ {0x02,0x03}; version ∈ allowlist),
    not a blocklist of these specific strings."""
    section("BIP32 test vector 5, invalid extended keys refused")
    BIP32_TV5_INVALID = [
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm",   # pubkey version / prvkey mismatch
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH",   # prvkey version / pubkey mismatch
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn",   # invalid pubkey prefix 04
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ",   # invalid prvkey prefix 04
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4",   # invalid pubkey prefix 01
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J",   # invalid prvkey prefix 01
        "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv",   # zero depth, non-zero parent fp (xprv)
        "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ",   # zero depth, non-zero parent fp (xpub)
        "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN",   # zero depth, non-zero index (xprv)
        "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8",   # zero depth, non-zero index (xpub)
        "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",   # unknown version (1)
        "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9",   # unknown version (2)
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx",   # privkey 0
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G",   # privkey n
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY",   # pubkey not on curve
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL",   # invalid checksum
    ]
    test("feeds all 16 official vec5 vectors", len(BIP32_TV5_INVALID), 16)
    for i, key in enumerate(BIP32_TV5_INVALID):
        test_raises(f"vec5[{i}] refused", lambda key=key: xv.decode_extended_pubkey(key))
    # Paired non-regression: a valid master xpub still decodes (guards do not
    # over-refuse a legitimate depth-0 key whose parent_fp==0 and index==0).
    test("valid master xpub still decodes (no over-refusal)",
         xv.decode_extended_pubkey(BIP32_V1_MASTER_XPUB)['depth'], 0)
    # Class coverage (not just these strings): freshly mutate a good xpub's header
    # to depth 0 + non-zero parent fp and confirm refusal, proves the guard keys on
    # the structural property, not the sample.
    _raw = bytearray(xv.base58_decode(BIP32_V1_M0H_XPUB))  # a real depth-1 key
    _raw[4] = 0                                            # force depth 0…
    # …but leave its (non-zero) parent fingerprint in place → now incoherent.
    _payload = bytes(_raw[:78])
    _bad = xv.base58_encode(_payload + xv.sha256(xv.sha256(_payload))[:4])  # fresh checksum
    test_raises("freshly-mutated depth0+nonzero-parent refused (class, not sample)",
                lambda: xv.decode_extended_pubkey(_bad))


# ─────────────────────────────────────────────
# Section 5, Safety greps on xpubverify.py source
# ─────────────────────────────────────────────

_SRC_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'xpubverify.py')


def _strip_comments_and_docstrings(src):
    """Return functional code only: strip # comments, triple-quoted docstrings,
    and the contents of ordinary string literals (delimiters kept, so ""/'' remain
    and line numbers are preserved).

    Why blank string contents too: this safety grep proves xpubverify has no
    secret-handling code. Real secret handling appears as identifiers, imports,
    attributes, or calls, not as display text. Display copy is prose about the
    tool, the same case as a docstring (already stripped): the demo report's
    IMPORTANT / PRIVACY / "no seed required" disclaimers are mirrored verbatim
    from the appliance and legitimately contain the words "seed" and "secret" as
    English, telling the operator the tool is seed-free. Grepping code-only keeps
    every real tripwire (a `mnemonic_to_seed`, a `PrivateKey`, a `pbkdf2_hmac`
    is caught) while not false-firing on honest display text.

    Known limitation: an identifier smuggled inside an f-string (`f"{seed_bytes}"`)
    is blanked too, so this grep alone does not catch it. That gap is closed by
    the ast-based import allowlist (test_import_allowlist) plus the
    getattr/__import__/importlib call and import blocklists: a secret-handling
    path needs an import, an identifier definition, or a dynamic-access primitive,
    and those are all covered. test_safety_grep_catches_real_code() below pins
    both the catches and this f-string known-miss."""
    no_docstrings = re.sub(r'(\"\"\"[\s\S]*?\"\"\"|\'\'\'[\s\S]*?\'\'\')', '', src)
    out_lines = []
    for line in no_docstrings.split('\n'):
        in_q = False
        quote = None
        chars = []
        i = 0
        while i < len(line):
            c = line[i]
            if not in_q:
                if c in ('"', "'"):
                    in_q = True
                    quote = c
                    chars.append(c)          # keep the opening delimiter
                elif c == '#':
                    break
                else:
                    chars.append(c)
            else:
                # Inside a string literal: blank the content, but detect and keep
                # the closing delimiter so code structure (and quote balance) holds.
                if c == quote and (i == 0 or line[i - 1] != '\\'):
                    chars.append(c)          # keep the closing delimiter
                    in_q = False
                    quote = None
                # else: drop the character (display text is not functional code)
            i += 1
        out_lines.append(''.join(chars))
    return '\n'.join(out_lines)


def test_no_secret_material_in_code():
    section("Safety grep, no secret-material terms in functional code")

    src = open(_SRC_PATH, encoding='utf-8').read()
    code_only = _strip_comments_and_docstrings(src)

    forbidden = ('private', 'secret', 'seed', 'mnemonic', 'pbkdf')
    for term in forbidden:
        pattern = re.compile(r'\b' + term + r'\w*', re.IGNORECASE)
        hits = []
        for ln, line in enumerate(code_only.split('\n'), 1):
            for m in pattern.finditer(line):
                hits.append((ln, m.group(), line.strip()[:80]))
        test(f"no {term!r} in functional code", hits, [])


def test_safety_grep_catches_real_code():
    section("Safety grep, tripwire still fires on real code (mutation proof)")
    # test_no_secret_material_in_code() now blanks string-literal contents so the
    # demo report's honest "seed"/"secret" disclaimer copy does not false-fire.
    # Prove that exemption did not blind the tripwire (make the green prove
    # itself by making it red): the shipped source greps clean, a real
    # secret-handling identifier in code is caught, and the same words inside a
    # display string are not caught.
    src = open(_SRC_PATH, encoding='utf-8').read()

    def _grep_forbidden(text):
        code = _strip_comments_and_docstrings(text)
        found = []
        for term in ('private', 'secret', 'seed', 'mnemonic', 'pbkdf'):
            pat = re.compile(r'\b' + term + r'\w*', re.IGNORECASE)
            if any(pat.search(ln) for ln in code.split('\n')):
                found.append(term)
        return found

    # Baseline: the shipped source greps clean (what the real test asserts).
    test("baseline: real source has no forbidden term in functional code",
         _grep_forbidden(src), [])
    # Mutations, a forbidden term used as code (identifier / call / attribute)
    # survives stripping and is caught, so the real test can still reach FAIL.
    test("mutation: 'seed_bytes =' identifier in code is caught",
         'seed' in _grep_forbidden(src + '\nseed_bytes = derive(w)\n'), True)
    test("mutation: 'PrivateKey(' call in code is caught",
         'private' in _grep_forbidden(src + '\npk = PrivateKey(raw)\n'), True)
    test("mutation: 'pbkdf2_hmac' attribute in code is caught",
         'pbkdf' in _grep_forbidden(src + '\nh = hashlib.pbkdf2_hmac(a)\n'), True)
    # Exemption: the same words inside a display string are not caught, so the
    # mirrored disclaimer copy is exempt (the whole reason for the change).
    test("exemption: 'seed'/'secret' inside a display string is not caught",
         _grep_forbidden(src + '\nx = "zero seed or other secret material"\n'), [])
    # Pinned known-miss (state what the check does not cover). An
    # identifier smuggled inside an f-string is blanked with the string content,
    # so the plain grep does not catch it. This is not a practical hole (the ast
    # import allowlist + the getattr/__import__/importlib blocklists cover how
    # such code would actually reach a secret), pinned so a future reader does not
    # "fix" the grep and reintroduce the overclaim.
    test("known-miss: an identifier inside an f-string is not caught by the grep",
         _grep_forbidden(src + '\ny = f"{seed_bytes.hex()}"\n'), [])


def test_import_allowlist():
    section("Safety grep, module imports exactly the five allowed stdlib modules")
    # Enforce the README "imports exactly five stdlib modules" claim structurally.
    # Walk the AST (covers `import os as o`, `import os, sys`, indented imports,
    # and cannot false-hit commented or quoted text) and assert the import set is
    # exactly {hashlib, hmac, json, struct, sys} with no `from X import`. This
    # closes the dynamic-import bypass (importlib / os / random / time) a source
    # grep would miss.
    src = open(_SRC_PATH, encoding='utf-8').read()
    tree = ast.parse(src)
    imported = set()
    from_modules = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split('.')[0])
        elif isinstance(node, ast.ImportFrom):
            from_modules.append(node.module)
    test("imports are exactly {hashlib, hmac, json, struct, sys}",
         imported, {'hashlib', 'hmac', 'json', 'struct', 'sys'})
    test("no 'from X import' anywhere in the module", from_modules, [])


def test_no_dangerous_imports():
    section("Safety grep, no dangerous imports or calls")

    src = open(_SRC_PATH, encoding='utf-8').read()

    dangerous_imports = [
        'socket', 'urllib', 'http', 'requests', 'ssl',
        'subprocess', 'pickle', 'marshal', 'ctypes', 'cffi', 'importlib',
    ]
    for mod in dangerous_imports:
        pattern = re.compile(
            r'^\s*(import\s+' + mod + r'\b|from\s+' + mod + r'\b)',
            re.MULTILINE,
        )
        test(f"no 'import {mod}'", pattern.search(src), None)

    dangerous_calls = ['exec(', 'eval(', 'compile(', '__import__(', 'getattr(',
                       'os.system', 'os.popen', 'subprocess.']
    for call in dangerous_calls:
        test(f"no {call!r} in source", call in src, False)


def test_no_file_writes():
    section("Safety grep, no file writes")

    src = open(_SRC_PATH, encoding='utf-8').read()
    code_only = _strip_comments_and_docstrings(src)

    # Any open(...) with a write-mode argument.
    write_open = re.search(
        r"open\([^)]*['\"][warx+][warx+]*['\"]", code_only)
    test("no open(..., 'w'|'a'|'x'|'+')", write_open, None)

    # Any .write( call on anything other than stdout (which xpubverify uses print for).
    # xpubverify uses print() exclusively, so .write() should not appear.
    test("no .write( call", '.write(' in code_only, False)


# ─────────────────────────────────────────────
# Section 6, JSON schema
# ─────────────────────────────────────────────

def test_json_schema():
    section("JSON schema sanity")

    result = xv.derive_addresses(TV1_ZPUB, receive_count=3, change_count=2)
    test("result is dict", type(result).__name__, 'dict')
    # Schema 2: the per-template shape, parity with the Bitcoin Witness
    # appliance's derivation output.
    expected_keys = {'schema_version', 'dispatch', 'dispatch_reason', 'version_name',
                     'network', 'declared_address_type', 'requested_address_type',
                     'source_extended_key', 'depth', 'child_index', 'child_hardened',
                     'account_index', 'parent_fingerprint', 'key_fingerprint',
                     'derivation_path', 'derivation_path_note', 'templates'}
    test("all expected keys present", set(result.keys()) >= expected_keys, True)
    test("schema_version is 2", result['schema_version'], 2)
    t0 = result['templates'][0]
    expected_template_keys = {'address_type', 'label', 'bip', 'path', 'selection',
                              'receive', 'change', 'descriptor_receive', 'descriptor_change'}
    test("template carries every expected key", set(t0.keys()) >= expected_template_keys, True)
    test("receive count", len(t0['receive']), 3)
    test("change count",  len(t0['change']),  2)

    # Schema-field assertions.
    test("source_extended_key matches input", result['source_extended_key'], TV1_ZPUB)
    test("key_fingerprint is hash160(pubkey)[:4] (TV1 zpub: fd13aac9)",
         result['key_fingerprint'], 'fd13aac9')
    test("parent_fingerprint (m/84'/0')", result['parent_fingerprint'], '7ef32bdb')
    test("child_hardened", result['child_hardened'], True)
    test("account_index", result['account_index'], 0)

    for a in t0['receive'] + t0['change']:
        test(f"{a} starts with bc1q", a.startswith('bc1q'), True)

    # JSON round-trip.
    s = json.dumps(result)
    parsed = json.loads(s)
    test("JSON round-trip preserves templates", parsed['templates'], result['templates'])
    test("JSON round-trip preserves source_extended_key",
         parsed['source_extended_key'], result['source_extended_key'])
    test("JSON round-trip preserves derivation_path",
         parsed['derivation_path'], result['derivation_path'])

    # derivation_path names one path only where one template is printed (the
    # declared or operator-chosen route), the template's standard path at the
    # account index read from the key. The four-candidate route claims none.
    xres = xv.derive_addresses(TV1_XPUB, receive_count=1, change_count=1)
    test("TV1 xpub (four candidates) derivation_path empty", xres['derivation_path'], "")
    test("TV1 xpub source_extended_key", xres['source_extended_key'], TV1_XPUB)

    yres = xv.derive_addresses(TV1_YPUB, receive_count=1, change_count=1)
    test("TV1 ypub derivation_path is the declared template path", yres['derivation_path'],
         "m/49'/0'/0'")
    test("TV1 ypub source_extended_key", yres['source_extended_key'], TV1_YPUB)

    tres = xv.derive_addresses(TV1_BIP86_XPUB, receive_count=1, change_count=1,
                                taproot=True)
    test("TV1 BIP86 (--taproot) derivation_path is the chosen template path",
         tres['derivation_path'], "m/86'/0'/0'")
    test("TV1 BIP86 (--taproot) source_extended_key", tres['source_extended_key'],
         TV1_BIP86_XPUB)


# ─────────────────────────────────────────────
# Section 7, CLI integration
# ─────────────────────────────────────────────

def _run_cli(argv, stdin_text=None):
    """Call cli_mode() with argv and return (exit_code, stdout_text, stderr_text)."""
    out = io.StringIO()
    err = io.StringIO()
    # Monkey-patch sys.stdin if needed.
    old_stdin = sys.stdin
    if stdin_text is not None:
        stdin = io.StringIO(stdin_text)
        # Make the fake stdin claim it's not a TTY.
        stdin.isatty = lambda: False
        sys.stdin = stdin
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = xv.cli_mode(argv)
    finally:
        sys.stdin = old_stdin
    return rc, out.getvalue(), err.getvalue()


def test_cli():
    section("CLI integration")

    rc, stdout, _ = _run_cli(['--version'])
    test("--version exit code", rc, 0)
    test("--version stdout",    stdout.strip(), xv.XPUBVERIFY_VERSION)

    rc, stdout, _ = _run_cli(['--self-test'])
    test("--self-test exit code", rc, 0)
    test("--self-test final line",
         "ALL SELF-TEST CHECKS PASSED" in stdout, True)

    rc, stdout, _ = _run_cli(['--json', TV1_ZPUB,
                              '--receive-count', '2', '--change-count', '1'])
    test("--json exit code", rc, 0)
    parsed = json.loads(stdout)
    test("--json schema_version",  parsed['schema_version'], 2)
    test("--json dispatch",        parsed['dispatch'], 'declared-policy')
    test("--json template address_type", _one(parsed)['address_type'], 'p2wpkh')
    test("--json receive length",  len(_one(parsed)['receive']), 2)
    test("--json receive[0]",      _one(parsed)['receive'][0], TV1_BIP84_RECEIVE[0])
    # Schema-field assertions on the JSON CLI output.
    test("--json source_extended_key", parsed['source_extended_key'], TV1_ZPUB)
    test("--json derivation_path (declared template path)", parsed['derivation_path'],
         "m/84'/0'/0'")

    # Plain-text mode.
    rc, stdout, _ = _run_cli([TV1_XPUB, '--receive-count', '1',
                              '--change-count', '1'])
    test("text mode exit code", rc, 0)
    test("text mode includes first BIP44 address",
         TV1_BIP44_RECEIVE[0] in stdout, True)

    # Taproot mode.
    rc, stdout, _ = _run_cli(['--taproot', TV1_BIP86_XPUB,
                              '--receive-count', '1', '--change-count', '1'])
    test("--taproot exit code", rc, 0)
    test("--taproot emits BIP86 address",
         TV1_BIP86_RECEIVE[0] in stdout, True)

    # stdin input.
    rc, stdout, _ = _run_cli(['--json'], stdin_text=TV1_ZPUB + '\n')
    test("stdin input exit code", rc, 0)
    parsed = json.loads(stdout)
    test("stdin input receive[0]",
         _one(parsed)['receive'][0], TV1_BIP84_RECEIVE[0])

    # A pasted output descriptor or a multisig cosigner file is
    # recognised and refused with the pointer BEFORE the 200-char length guard,
    # so the real inputs of that class (a ~300-char multisig descriptor, a
    # Coldcard cosigner file) get the descriptor message, not "too long" and
    # not a Base58 error. Paired with a bare key that still passes.
    ms_desc = ("wsh(sortedmulti(2,%s/0/*,%s/0/*,%s/0/*))#9jhunptn"
               % (TV1_XPUB, TV1_ZPUB, TV1_YPUB))
    test("fixture: the multisig descriptor is longer than the length guard",
         len(ms_desc) > 200, True)
    rc, _, stderr = _run_cli([ms_desc])
    test("multisig descriptor refused (exit 1)", rc, 1)
    test("multisig descriptor gets the descriptor pointer, not 'too long'",
         'output descriptor' in stderr and 'too long' not in stderr, True)
    test("multisig descriptor refusal points at a wallet that reads descriptors",
         'reads descriptors' in stderr, True)
    ss_desc = "wpkh(%s/0/*)#kj7aqcx6" % TV1_ZPUB
    rc, _, stderr = _run_cli([ss_desc])
    test("single-sig descriptor refused with the descriptor pointer (not a Base58 error)",
         rc == 1 and 'output descriptor' in stderr and 'Base58' not in stderr, True)
    cosigner_file = ("# Coldcard Multisig setup file\nName: demo\nPolicy: 2 of 3\n"
                     "Format: P2WSH\nDerivation: m/48'/0'/0'/2'\n73C5DA0A: %s\n" % TV1_XPUB)
    test("fixture: the cosigner file is longer than the length guard",
         len(cosigner_file) > 200, True)
    rc, _, stderr = _run_cli([], stdin_text=cosigner_file)
    test("cosigner file on stdin refused with the descriptor pointer",
         rc == 1 and 'cosigner file' in stderr and 'too long' not in stderr, True)
    rc, _, stderr = _run_cli(['--report', ms_desc])
    test("--report on a descriptor prints no report (refused, exit 1)", rc, 1)
    # A plain over-long non-descriptor paste still hits the length guard.
    rc, _, stderr = _run_cli(['z' * 250])
    test("a 250-char non-descriptor paste still gets the length guard",
         rc == 1 and 'too long' in stderr, True)
    # Mainnet only: a tpub is refused by name, never derived.
    _p = xv.base58_decode(TV1_XPUB)[:-4]
    _tp = b"\x04\x35\x87\xcf" + _p[4:]
    tpub = xv.base58_encode(_tp + xv.sha256(xv.sha256(_tp))[:4])
    rc, stdout, stderr = _run_cli([tpub])
    test("tpub refused (exit 1)", rc, 1)
    test("tpub refusal names tpub and testnet", 'tpub version bytes detected' in stderr and 'testnet' in stderr, True)
    test("tpub refusal derives nothing (no address on stdout)", 'n1M8ZVQtL7QoFvGMg24D6b2ojWvFXCGpoS' in stdout, False)
    # --taproot on a key that derives no template: nothing to select.
    rc, _, stderr = _run_cli(['--taproot', BIP32_V1_MASTER_XPUB])
    test("--taproot on a depth-0 root refused (nothing to select)",
         rc == 1 and 'nothing to select' in stderr, True)

    # Error paths: missing value for flag.
    rc, _, stderr = _run_cli(['--receive-count'])
    test("missing --receive-count value exit code", rc, 1)
    test("missing --receive-count value stderr",
         "ERROR" in stderr, True)

    # Unknown flag.
    rc, _, stderr = _run_cli(['--nope', TV1_ZPUB])
    test("unknown flag exit code", rc, 1)
    test("unknown flag stderr", "ERROR" in stderr, True)

    # Too many positional args.
    rc, _, stderr = _run_cli([TV1_ZPUB, TV1_XPUB])
    test("too many positionals exit code", rc, 1)
    test("too many positionals stderr", "ERROR" in stderr, True)

    # Invalid xpub.
    rc, _, stderr = _run_cli(['definitely-not-an-xpub'])
    test("bad xpub exit code", rc, 1)
    test("bad xpub stderr", "ERROR" in stderr, True)


# ─────────────────────────────────────────────
# Section 8, Independent reference cross-validation
# ─────────────────────────────────────────────
#
# The addresses hard-coded in this file are pulled from published BIP
# specs. If xpubverify's primitives contain a bug that happens to match
# the spec's worked example, a bug-vs-bug match would pass. The
# cross-check below breaks that circularity: we ask a different codebase
# (embit or bip32) to derive the same addresses
# and require byte-for-byte agreement with xpubverify.
#
# If none of the reference libraries is importable the check SKIPs with
# an install hint, it does not fail. xpubverify's own runtime guarantee
# is zero deps, and we do not want the default test suite to turn red on a
# fresh box. Release / audit procedure: install at least one reference
# library before declaring the suite green.


def _try_import_reference():
    """Return (impl_name, derive_fn) or None.

    derive_fn(xpub_string, branch, index, address_type, network) -> str
    """
    # 1. embit
    try:
        from embit import bip32 as _embit_bip32
        from embit.networks import NETWORKS as _embit_networks
        from embit import script as _embit_script

        def _embit_derive(xpub_s, branch, index, address_type, network):
            # embit auto-detects the SLIP-132 variant from the prefix.
            hd = _embit_bip32.HDKey.from_string(xpub_s)
            child = hd.derive([branch, index])
            pk = child.key
            net = (_embit_networks['test']
                   if network == 'testnet' else _embit_networks['main'])
            if address_type == 'p2pkh':
                return _embit_script.p2pkh(pk).address(net)
            if address_type == 'p2sh-p2wpkh':
                return _embit_script.p2sh(_embit_script.p2wpkh(pk)).address(net)
            if address_type == 'p2wpkh':
                return _embit_script.p2wpkh(pk).address(net)
            if address_type == 'p2tr':
                return _embit_script.p2tr(pk).address(net)
            raise ValueError(f"embit path: unknown address_type {address_type!r}")

        return ('embit', _embit_derive)
    except ImportError:
        pass

    # 2. bip32 (Darosior's minimal lib) + a manual address encoder via hashlib.
    try:
        from bip32 import BIP32
        # The bip32 library only accepts mainnet xpub / testnet tpub
        # version bytes. SLIP-132 ypub / zpub share the same BIP32 payload,
        # so we normalise the version bytes to xpub (0488B21E) before
        # handing the key to bip32 for derivation. The address encoder on
        # the way out still emits the correct mainnet address type.
        _XPUB_VERSION = bytes.fromhex('0488B21E')
        _TPUB_VERSION = bytes.fromhex('043587CF')

        def _normalize_to_xpub_or_tpub(xpub_s):
            raw = xv.base58_decode(xpub_s)
            payload = raw[:78]
            version = payload[0:4]
            if version.hex() == '043587cf':
                return xpub_s
            if version.hex() == '0488b21e':
                return xpub_s
            # Rewrite ypub / zpub to xpub bytes (their BIP32 payload is
            # version-agnostic, xpub and tpub already returned above). A fresh
            # checksum is computed over the rewritten payload.
            new_payload = _XPUB_VERSION + payload[4:]
            new_checksum = xv.sha256(xv.sha256(new_payload))[:4]
            return xv.base58_encode(new_payload + new_checksum)

        def _bip32_derive(xpub_s, branch, index, address_type, network):
            normalized = _normalize_to_xpub_or_tpub(xpub_s)
            hd = BIP32.from_xpub(normalized)
            pk = hd.get_pubkey_from_path([branch, index])
            if address_type == 'p2pkh':
                ver = 0x6F if network == 'testnet' else 0x00
                return xv.encode_p2pkh(pk, version_byte=ver)
            if address_type == 'p2sh-p2wpkh':
                ver = 0xC4 if network == 'testnet' else 0x05
                return xv.encode_p2sh_p2wpkh(pk, version_byte=ver)
            if address_type == 'p2wpkh':
                hrp = 'tb' if network == 'testnet' else 'bc'
                return xv.encode_p2wpkh(pk, hrp=hrp)
            if address_type == 'p2tr':
                hrp = 'tb' if network == 'testnet' else 'bc'
                return xv.encode_p2tr(pk, hrp=hrp)
            raise ValueError(f"bip32 path: unknown address_type {address_type!r}")

        return ('bip32', _bip32_derive)
    except ImportError:
        pass

    return None


def test_cross_validation():
    section("Independent-reference cross-validation")

    reference = _try_import_reference()
    if reference is None:
        skip("cross-validation",
             "no reference lib installed. Try: "
             "pip install embit   (or: pip install bip32)")
        return

    impl_name, derive_fn = reference
    print(f"  [using reference library: {impl_name}]")

    cases = [
        (TV1_ZPUB,       'p2wpkh',      'mainnet'),
        (TV1_XPUB,       'p2pkh',       'mainnet'),
        (TV1_YPUB,       'p2sh-p2wpkh', 'mainnet'),
        (TV1_BIP86_XPUB, 'p2tr',        'mainnet'),
    ]

    for xpub_s, address_type, network in cases:
        taproot = (address_type == 'p2tr')
        ours = xv.derive_addresses(xpub_s, receive_count=3, change_count=3,
                                   taproot=taproot)
        # The template of the reference's script type: the one declared
        # template (ypub / zpub), the operator-chosen one (--taproot), or the
        # matching candidate of the four (plain xpub).
        our_t = [t for t in ours['templates'] if t['address_type'] == address_type][0]
        for branch_name, branch_idx in (('receive', 0), ('change', 1)):
            for i in range(3):
                ref_addr = derive_fn(xpub_s, branch_idx, i, address_type, network)
                our_addr = our_t[branch_name][i]
                test(
                    f"{impl_name}: {address_type} {branch_name}[{i}]",
                    our_addr, ref_addr,
                )


# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────

def test_demo_report_and_descriptors():
    section("BIP380 descriptors + demo report (mirrors appliance format)")

    # BIP380 checksum, the official raw(deadbeef)#89f8spxm vector.
    test("descriptor_checksum official vector",
         xv.descriptor_checksum("raw(deadbeef)"), "89f8spxm")
    test("descriptor_checksum_ok accepts valid",
         xv.descriptor_checksum_ok("raw(deadbeef)#89f8spxm"), True)
    test("descriptor_checksum_ok rejects corrupt checksum",
         xv.descriptor_checksum_ok("raw(deadbeef)#89f8spxn"), False)
    test("descriptor_checksum_ok rejects missing '#'",
         xv.descriptor_checksum_ok("raw(deadbeef)"), False)

    # Descriptors ride on each template, valid + correctly wrapped per script
    # type, and the key is re-versioned to a plain xpub.
    rz = xv.derive_addresses(TV1_ZPUB, receive_count=3, change_count=2)
    tz = _one(rz)
    test("template carries both descriptors",
         'descriptor_receive' in tz and 'descriptor_change' in tz, True)
    # Result field: the BIP32 fingerprint of this key itself (hash160(pubkey)[:4]),
    # version-byte-independent, the value the appliance report shows as
    # "Account Key Fingerprint" for a depth-3 account key.
    test("result carries key_fingerprint (BIP32 fpr of this key)",
         rz.get('key_fingerprint'), 'fd13aac9')
    test("zpub -> wpkh( over a plain xpub", tz['descriptor_receive'].startswith('wpkh(xpub'), True)
    test("zpub receive descriptor checksum valid",
         xv.descriptor_checksum_ok(tz['descriptor_receive']), True)
    test("zpub change descriptor checksum valid",
         xv.descriptor_checksum_ok(tz['descriptor_change']), True)
    test("receive branch /0/*  +  change branch /1/*",
         ('/0/*)' in tz['descriptor_receive'], '/1/*)' in tz['descriptor_change']), (True, True))
    # No key-origin can be claimed from an account xpub, none is.
    test("descriptor claims no key-origin [..]", '[' in tz['descriptor_receive'], False)
    test("zpub receive descriptor is the design's #kj7aqcx6",
         tz['descriptor_receive'].endswith('#kj7aqcx6'), True)

    ry = xv.derive_addresses(TV1_YPUB)
    test("ypub -> sh(wpkh( + valid checksum",
         (_one(ry)['descriptor_receive'].startswith('sh(wpkh(xpub'),
          xv.descriptor_checksum_ok(_one(ry)['descriptor_receive'])), (True, True))
    rx = xv.derive_addresses(TV1_XPUB)
    test("xpub -> four descriptors, one per candidate, wrapped per template",
         [t['descriptor_receive'][:4] for t in rx['templates']], ['wpkh', 'pkh(', 'sh(w', 'tr(x'])
    test("xpub -> every candidate descriptor checksum valid (receive + change)",
         all(xv.descriptor_checksum_ok(t['descriptor_receive'])
             and xv.descriptor_checksum_ok(t['descriptor_change'])
             for t in rx['templates']), True)
    rt = xv.derive_addresses(TV1_BIP86_XPUB, taproot=True)
    test("taproot -> tr( + valid checksum",
         (_one(rt)['descriptor_receive'].startswith('tr(xpub'),
          xv.descriptor_checksum_ok(_one(rt)['descriptor_receive'])), (True, True))

    # The demo report honesty markers (paired presence/absence).
    rep = xv.render_demo_report(rz)
    test("report marked demo (banner at top and foot)",
         rep.count("*** DEMO REPORT"), 2)
    test("report states not air-gapped / not GPG-signed",
         "NOT AIR-GAPPED, NOT GPG-SIGNED" in rep, True)
    # Case-insensitive for robustness, the report body says "not a signature".
    test("report states self-checksum, not a signature",
         "not a signature" in rep.lower(), True)
    test("report makes no false 'is air-gapped' claim",
         "is air-gapped" in rep.lower(), False)
    test("report makes no false 'gpg-signed report' claim",
         "gpg-signed report" in rep.lower(), False)

    # Report fidelity: the demo mirrors the appliance Confidence Report per
    # dispatch class. A zpub is class B: box title, VERIFICATION
    # TYPE, "What this is for", the Account Key + Parent Fingerprint header, the
    # one declared template with its convention path, the declared-encoding key
    # row, and the OUTPUT DESCRIPTORS header. Assert each element is present.
    test("report has the appliance box title",
         "BITCOIN WITNESS — VERIFICATION CONFIDENCE REPORT" in rep, True)
    test("report names the verification type",
         "VERIFICATION TYPE:       Extended Public Key Verification" in rep, True)
    test("report carries the 'What this is for' clause",
         "What this is for:" in rep and "Nothing here can spend." in rep, True)
    test("report shows Account Key Fingerprint label + value (grid-aligned)",
         "Account Key Fingerprint: FD13AAC9" in rep, True)
    test("report shows the Parent Fingerprint line",
         "Parent Fingerprint:      7EF32BDB" in rep, True)
    test("class B report: the one declared template heading",
         "Native SegWit (P2WPKH), BIP84 convention" in rep, True)
    test("class B report: the template path is named as a convention",
         "Template used for this report: m/84'/0'/0'." in rep, True)
    test("class B report: the prefix is a declaration, not proof",
         "not a cryptographic proof of its derivation history" in rep, True)
    test("class B key row names exactly the declared encoding",
         "  zpub (as supplied, interpreted here as P2WPKH):" in rep, True)
    test("report carries none of the retired bare-key path wording",
         ("not determinable from a bare" in rep) or ("child-number implies account" in rep), False)
    test("report has the OUTPUT DESCRIPTORS section", "OUTPUT DESCRIPTORS" in rep, True)

    # The IMPORTANT + PRIVACY disclaimer block is carried verbatim from the
    # appliance report (deliberately mirrored from it), so assert both blocks and
    # their load-bearing sentences.
    test("report carries the IMPORTANT (zero secret material) disclaimer",
         "IMPORTANT: This report contains zero seed or other secret material." in rep,
         True)
    test("report carries the PRIVACY disclaimer (reveals every past/future addr)",
         "PRIVACY: The extended public keys and addresses above cannot spend," in rep
         and "reveal every past transaction and every future address" in rep, True)
    test("PRIVACY disclaimer flags the report as financially sensitive",
         "Treat this report as" in rep and "financially sensitive" in rep, True)
    test("report has the HOW TO RE-VERIFY section",
         "  HOW TO RE-VERIFY:" in rep, True)
    test("report re-verify names the descriptor as the resolving evidence",
         "use the public output descriptor your wallet exported" in rep, True)
    test("report re-verify no longer says 'Import the extended public key above'",
         "Import the extended public key above" in rep, False)
    test("report re-verify keeps the demo's self-checksum sentence",
         "The hash\n       is a self-checksum, not a signature." in rep, True)

    # The self-hash actually covers the body and matches. The foot line is
    # 'Report SHA-256: <hex>' as the final line (mirrors the appliance), and the
    # body it hashes is everything before that label.
    body, _, printed_line = rep.rpartition("Report SHA-256:")
    printed = printed_line.strip()
    test("self-hash == SHA-256 of the report body",
         xv.sha256(body.encode("utf-8")).hex(), printed)
    # ... and it is load-bearing: change one address, the hash changes.
    tampered = json.loads(json.dumps(rz))
    tampered['templates'][0]['receive'][0] = "bc1qtampered"
    printed2 = xv.render_demo_report(tampered).rpartition("Report SHA-256:")[2].strip()
    test("self-hash changes when an address changes", printed2 != printed, True)

    # Deterministic: same input -> byte-identical report (the re-verify story).
    test("report deterministic (re-render byte-identical)",
         xv.render_demo_report(
             xv.derive_addresses(TV1_ZPUB, receive_count=3, change_count=2)) == rep,
         True)
    test("report embeds the valid receive descriptor",
         tz['descriptor_receive'] in rep, True)

    # Class A report (a bare xpub, four candidates): the headings in order
    # 84 / 44 / 49 / 86, a bare key row, four labelled descriptors, no
    # "Template used" line, and the four required blocks BEFORE the first
    # address list. The key is the TV1 BIP84 account key
    # in its plain-xpub form (xpub6CatWdi..., FD13AAC9, parent 7EF32BDB), the
    # published fixture, so its four descriptor checksums are pinned.
    xpub_plain = xv._to_plain_xpub_from_info(xv.decode_extended_pubkey(TV1_ZPUB))
    test("fixture: plain form of the TV1 zpub is the design's xpub6CatWdi... key",
         xpub_plain.startswith("xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3Xyuv"), True)
    rep_x = xv.render_demo_report(
        xv.derive_addresses(xpub_plain, receive_count=3, change_count=3))
    heads = [ln.strip() for ln in rep_x.splitlines()
             if ln.startswith("  ") and ", BIP" in ln and ", m/" in ln]
    test("class A: four template headings in order 84/44/49/86", heads,
         ["Native SegWit (P2WPKH), BIP84, m/84'/0'/0'", "Legacy (P2PKH), BIP44, m/44'/0'/0'",
          "Nested SegWit (P2SH-P2WPKH), BIP49, m/49'/0'/0'", "Taproot (P2TR), BIP86, m/86'/0'/0'"])
    test("class A: bare key row 'xpub (as supplied):'",
         "  xpub (as supplied):" in rep_x, True)
    test("class A: no 'Template used for this report' line",
         "Template used for this report:" in rep_x, False)
    first_addr = rep_x.find("    Receive  #0:")
    test("class A: an address list is rendered", first_addr > 0, True)
    for blk in ("This key does not record its script type", "A multi-signature cosigner key",
                "Scope: this four-template view", "BEFORE USING AN ADDRESS:"):
        test("class A: required block before the first address: " + blk[:28],
             0 < rep_x.find(blk) < first_addr, True)
    test("class A: eight labelled descriptor lines, a receive and a change per template",
         all(("  %s receive:" % lbl) in rep_x and ("  %s change:" % lbl) in rep_x
             for lbl in ("Native SegWit", "Legacy", "Nested SegWit", "Taproot")), True)
    _chg = [ln.split(":", 1)[1].strip() for ln in rep_x.splitlines()
            if ln.startswith("  ") and " change:" in ln]
    test("class A: four change descriptors on /1/*, each with its own valid checksum",
         len(_chg) == 4 and all("/1/*)" in d and xv.descriptor_checksum_ok(d) for d in _chg), True)
    test("class A: the descriptor header no longer says change is 'the same with /1/*'",
         "same with /1/*" in rep_x, False)
    test("class A: re-verify step 2 derives the account child and tests the xpub",
         "confirm that the resulting extended public key equals the one in" in rep_x, True)
    test("class A: the SHA-256 step separates integrity from authorship",
         "it does not identify who made the report" in rep_x, True)
    test("class A: the four design checksums",
         all(cs in rep_x for cs in ("#kj7aqcx6", "#25r993xn", "#zkmlplxt", "#h57lx4a8")), True)
    test("class A: multisig note points at a descriptor-reading wallet (product divergence 3)",
         "Verify it in a wallet that" in rep_x and "multisig mode" not in rep_x, True)
    test("class A: Account Key + Parent Fingerprint header",
         "Account Key Fingerprint: FD13AAC9" in rep_x and "Parent Fingerprint:      7EF32BDB" in rep_x,
         True)

    # CLI wiring.
    rc, stdout, _ = _run_cli(['--report', TV1_ZPUB,
                              '--receive-count', '2', '--change-count', '1'])
    test("--report exit code", rc, 0)
    test("--report stdout marked DEMO", "*** DEMO REPORT" in stdout, True)
    rc, _, stderr = _run_cli(['--report', '--json', TV1_ZPUB])
    test("--report + --json rejected", rc, 1)
    test("--report + --json error names the conflict", "not both" in stderr, True)


def test_regression_fixes():
    section("Regression fixes, p2tr tweak reject + testnet keys refused by name")

    # encode_p2tr fail-closes on a TapTweak scalar >= n (BIP341), rather than
    # reducing it mod n. Force the tweak to n via a patched tagged_hash.
    _orig = xv.tagged_hash
    try:
        xv.tagged_hash = lambda tag, data: xv.N.to_bytes(32, 'big')  # tweak == n
        # On-curve fixture (the secp256k1 generator point) so the pubkey passes
        # point_from_pubkey and the test actually reaches the t>=n guard. An
        # off-curve fixture would raise earlier and pass even with the guard gone.
        _G = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        test_raises("encode_p2tr rejects TapTweak >= n (not % n)",
                    lambda: xv.encode_p2tr(bytes.fromhex(_G)))
    finally:
        xv.tagged_hash = _orig
    rt = xv.derive_addresses(TV1_BIP86_XPUB, taproot=True)
    test("real taproot key still derives after the guard",
         _one(rt)['receive'][0].startswith('bc1p'), True)

    # F6: point_from_pubkey refuses a non-{0x02,0x03} prefix (SEC1 2.3.4). Use a
    # real on-curve x (the generator's) with the prefix overwritten to 0x04: only
    # the prefix guard makes this raise, since without it 0x04 falls through the
    # parity branch and returns a valid point. An off-curve x would raise at the
    # on-curve check even with the guard gone, so it could not prove the guard.
    _bad04 = bytes([0x04]) + bytes.fromhex(_G)[1:]
    test_raises("point_from_pubkey rejects a 0x04-prefixed 33-byte key",
                lambda: xv.point_from_pubkey(_bad04))
    # And a genuine compressed key still decompresses fine.
    test("point_from_pubkey accepts a real 0x02 key",
         isinstance(xv.point_from_pubkey(bytes.fromhex(_G)), tuple), True)

    # Bitcoin mainnet only: a testnet key is refused by name, never derived.
    # Build a valid key per
    # SLIP-132 testnet public prefix by re-versioning the TV1 xpub payload.
    payload = xv.base58_decode(TV1_XPUB)[:-4]
    seen = set()
    for hexver, name in sorted(xv._SLIP132_TESTNET_PUBLIC_VERSIONS.items()):
        tp = bytes.fromhex(hexver) + payload[4:]
        key = xv.base58_encode(tp + xv.sha256(xv.sha256(tp))[:4])
        try:
            xv.derive_addresses(key, receive_count=1, change_count=1)
            raised = ''
        except ValueError as e:
            raised = str(e)
        test("%s (%s) refused, named as testnet" % (name, hexver),
             raised.startswith(name + ' version bytes detected') and 'testnet' in raised, True)
        test("%s refusal does not claim a private key was pasted" % name,
             'private key' in raised, False)
        seen.add(name)
    test("all five SLIP-132 testnet public prefixes covered", len(seen), 5)
    # The two mainnet SLIP-132 multisig cosigner prefixes are refused by name and
    # point at the descriptor, never at a single-key template.
    seen_ms = set()
    for hexver, name in sorted(xv._SLIP132_MULTISIG_PUBLIC_VERSIONS.items()):
        mp = bytes.fromhex(hexver) + payload[4:]
        key = xv.base58_encode(mp + xv.sha256(xv.sha256(mp))[:4])
        try:
            xv.derive_addresses(key, receive_count=1, change_count=1)
            raised = ''
        except ValueError as e:
            raised = str(e)
        test("%s (%s) refused, named as a multisig cosigner key" % (name, hexver),
             raised.startswith(name + ' version bytes detected') and 'cosigner' in raised, True)
        test("%s refusal does not claim a testnet or private key" % name,
             'testnet' in raised or 'private key' in raised, False)
        seen_ms.add(name)
    test("both SLIP-132 multisig public prefixes covered", len(seen_ms), 2)
    dz = _one(xv.derive_addresses(TV1_ZPUB))
    test("mainnet zpub -> descriptor uses the plain xpub",
         dz['descriptor_receive'].split('(')[1][:4], 'xpub')


def test_dispatch_classes_and_account_index():
    section("Dispatch classes: a refuse class derives nothing, the account index is read")
    # The tool classifies first and
    # derives only where a standard answer exists. A depth-0 root, a depth-3 key
    # with a non-hardened final child, and any other depth derive nothing and
    # print no address, the fingerprint header is depth-aware,
    # and the account index is read from the key, proven on a real
    # m/84'/0'/2' key. Paired presence/absence throughout, so
    # reintroducing any single-template or account-0 hardcode turns these red.

    # (1) A depth-0 master: root class.
    m = xv.derive_addresses(BIP32_V1_MASTER_XPUB, receive_count=1, change_count=1)
    test("depth-0 root: dispatch", m['dispatch'], 'root')
    test("depth-0 root: no template", m['templates'], [])
    test("depth-0 root: derivation_path empty", m['derivation_path'], '')
    test("depth-0 root: account_index None", m['account_index'], None)
    rep_m = xv.render_demo_report(m)
    test("depth-0 report: Master Fingerprint header",
         "Master Fingerprint:      3442193E" in rep_m, True)
    test("depth-0 report: no Account Key Fingerprint header",
         "Account Key Fingerprint:" in rep_m, False)
    test("depth-0 report: no Parent Fingerprint line",
         "Parent Fingerprint:" in rep_m, False)
    test("depth-0 report: no address printed",
         ("Receive  #" in rep_m) or ("Change   #" in rep_m), False)
    test("depth-0 report: no OUTPUT DESCRIPTORS section", "OUTPUT DESCRIPTORS" in rep_m, False)
    test("depth-0 report: the class C denial sentence",
         "It is not a standard BIP44, BIP49, BIP84, or BIP86 account key." in rep_m, True)
    test("depth-0 report: bare key row", "  xpub (as supplied):" in rep_m, True)
    test("depth-0 report: PRIVACY names the non-hardened descendants, not the wallet",
         "non-hardened descendants derivable from it" in rep_m and "of this wallet" not in rep_m, True)
    test("depth-0 report: 'public half' retired", "public half" in rep_m, False)
    test("depth-0 report: the SHA-256 step separates integrity from authorship",
         "it does not identify who made the report" in rep_m, True)
    # No-address renders are checked for address presence (a bech32 or base58 address
    # on a line of its own), not for the address label: a render that printed real
    # addresses under a different label must still fail here.
    _addr_re = re.compile(r"^\s*(?:\S.*?:\s+)?(bc1[qp][02-9ac-hj-np-z]{38,}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\s*$", re.M)
    test("depth-0 report: no address-shaped line anywhere", bool(_addr_re.search(rep_m)), False)
    _rep_a = xv.render_demo_report(xv.derive_addresses(TV1_XPUB, receive_count=3, change_count=3))
    test("class A report: the address regex does see the rendered addresses (control)",
         len(_addr_re.findall(_rep_a)) >= 24, True)
    rep_oc = xv.render_demo_report(xv.derive_addresses(TV1_BIP86_XPUB, receive_count=3, change_count=3, taproot=True))
    _oc_addr = rep_oc.find("    Receive  #0:")
    test("operator-chosen report: an address list is rendered", _oc_addr > 0, True)
    for blk in ("The operator selected the", "A multi-signature cosigner key",
                "Scope: this one-template view", "BEFORE USING AN ADDRESS:"):
        test("operator-chosen report: required block before the first address: " + blk[:28],
             0 < rep_oc.find(blk) < _oc_addr, True)
    test("operator-chosen report: one-template multisig wording, not the four-template one",
         "operator-chosen template does not apply" in rep_oc and "none of the four templates" not in rep_oc, True)
    test("operator-chosen report: the TEMPLATE STATUS line sits before the first address",
         0 < rep_oc.find("TEMPLATE STATUS: OPERATOR-SELECTED, NOT DETERMINED FROM THIS KEY") < _oc_addr, True)
    test("operator-chosen report: the address note sits before the first address",
         0 < rep_oc.find("These are mathematically valid addresses derived under the selected") < _oc_addr, True)
    test("operator-chosen report: exactly one template heading",
         rep_oc.count("  (operator-chosen)"), 1)
    test("depth-0 report: the class C re-verify steps", "Do not use a root xpub" in rep_m, True)
    test("depth-0 report: no-address PRIVACY wording (the root form)",
         "This root extended public key cannot spend. It reveals the" in rep_m
         and "and addresses above" not in rep_m, True)
    test("depth-0 report: still deterministic + self-hashed",
         xv.render_demo_report(m) == rep_m and "Report SHA-256:" in rep_m, True)

    # (2) A depth-3 key with a non-hardened final child (the TV1 zpub payload
    # re-checksummed with child index 0): its own header disproves an account
    # key, so it is refused, never answered with a fabricated hardened path.
    _p = xv.base58_decode(TV1_ZPUB)[:-4]
    _p0 = _p[:9] + (0).to_bytes(4, 'big') + _p[13:]
    nh = xv.base58_encode(_p0 + xv.sha256(xv.sha256(_p0))[:4])
    n = xv.derive_addresses(nh, receive_count=1, change_count=1)
    test("depth-3 non-hardened: dispatch / reason",
         (n['dispatch'], n['dispatch_reason']), ('unexpected-depth', 'depth-3-nonhardened'))
    test("depth-3 non-hardened: no template, no path", (n['templates'], n['derivation_path']), ([], ''))
    test("depth-3 non-hardened: child_hardened False, account_index None",
         (n['child_hardened'], n['account_index']), (False, None))
    rep_n = xv.render_demo_report(n)
    test("depth-3 non-hardened report: no fingerprint header at all",
         ("Account Key Fingerprint:" in rep_n) or ("Master Fingerprint:" in rep_n), False)
    test("depth-3 non-hardened report: names the real disqualifier",
         "but the final child is not hardened, so this is not" in rep_n, True)
    test("depth-3 non-hardened report: raw metadata block",
         "  Depth:              3" in rep_n and "  Child number:       0 (not hardened)" in rep_n, True)
    test("depth-3 non-hardened report: no address printed", "Receive  #" in rep_n, False)
    test("depth-3 non-hardened report: bare key row, no script type",
         "  zpub (as supplied):" in rep_n and "interpreted here as" not in rep_n, True)
    test("depth-3 non-hardened report: declared encoding shown as a hint, not applied",
         "Declared encoding:  P2WPKH" in rep_n, True)

    # (3) A depth-1 key (BIP32 V1 m/0', the Electrum segwit-export shape).
    d1 = xv.derive_addresses(BIP32_V1_M0H_XPUB, receive_count=1, change_count=1)
    test("depth-1 m/0': unexpected-depth, no template",
         (d1['dispatch'], d1['dispatch_reason'], d1['templates']), ('unexpected-depth', 'depth-1', []))
    rep_1 = xv.render_demo_report(d1)
    test("depth-1 report: 'This is a depth-1 extended public key'",
         "This is a depth-1 extended public key." in rep_1, True)
    test("depth-1 report: request block points at a descriptor-reading wallet",
         "import its complete public output" in rep_1 and "this tool accepts" in rep_1, True)
    test("depth-1 report: child number shown hardened", "Child number:       0' (hardened)" in rep_1, True)

    # (4) A depth-3 account-0 key (TV1 zpub): positive control.
    z = xv.derive_addresses(TV1_ZPUB, receive_count=1, change_count=1)
    test("account-0 zpub: declared-policy, account 0", (z['dispatch'], z['account_index']),
         ('declared-policy', 0))
    rep_z = xv.render_demo_report(z)
    test("account-0 report: 'consistent with an account-0 key'",
         "consistent with an account-0 key" in rep_z, True)

    # (5) A real account-2 key at m/84'/0'/2' (never a label-only fixture): the
    # path reads 2' on every surface and 0' is fabricated nowhere.
    z2 = xv.derive_addresses(TV1_ACCT2_ZPUB, receive_count=2, change_count=1)
    test("account-2 zpub: child_index reflects account 2", z2['child_index'], 0x80000002)
    test("account-2 zpub: account_index 2", z2['account_index'], 2)
    test("account-2 zpub: template path m/84'/0'/2'", _one(z2)['path'], "m/84'/0'/2'")
    test("account-2 zpub: derivation_path m/84'/0'/2'", z2['derivation_path'], "m/84'/0'/2'")
    test("account-2 zpub: parent fingerprint is the real m/84'/0' node",
         z2['parent_fingerprint'], '7ef32bdb')
    test("account-2 zpub: key fingerprint 93304cea", z2['key_fingerprint'], '93304cea')
    test("account-2 zpub: receive[0] (appliance-derived cross-check)",
         _one(z2)['receive'][0], TV1_ACCT2_BIP84_RECEIVE_0)
    rep_z2 = xv.render_demo_report(z2)
    test("account-2 report: 'consistent with an account-2 key'",
         "consistent with an account-2 key" in rep_z2, True)
    test("account-2 report: Template used for this report: m/84'/0'/2'",
         "Template used for this report: m/84'/0'/2'." in rep_z2, True)
    test("account-2 report: no fabricated 0' path anywhere", "m/84'/0'/0'" in rep_z2, False)
    x2 = xv.derive_addresses(TV1_ACCT2_XPUB, receive_count=1, change_count=1)
    test("account-2 xpub: four candidate paths all at index 2'",
         [t['path'] for t in x2['templates']],
         ["m/84'/0'/2'", "m/44'/0'/2'", "m/49'/0'/2'", "m/86'/0'/2'"])
    test("account-2 xpub: its Native SegWit candidate == the zpub's declared set",
         _tmpl(x2, 'p2wpkh')['receive'][0], TV1_ACCT2_BIP84_RECEIVE_0)


def test_dispatch_note_reaches_text_and_json():
    section("Dispatch note is single-sourced across the text output and JSON")
    # The path note is single-sourced across the surfaces
    # so they could not drift. The per-template shape keeps that discipline for the per-class
    # note: the text output and the JSON `derivation_path_note` share one helper
    # (the --report carries the design's fuller copy instead). Paired across
    # classes so the note is not a constant string that always looks right.
    z = xv.derive_addresses(TV1_ZPUB, receive_count=1, change_count=1)
    txt = xv._format_text(z)
    note = z.get('derivation_path_note', '')
    test("JSON carries derivation_path_note", bool(note), True)
    test("JSON note names the declared template and its path",
         'declares P2WPKH' in note and "m/84'/0'/0'" in note, True)
    test("JSON note says the prefix is a declaration, not proof",
         'not proof of its derivation history' in note, True)
    for _line in xv._dispatch_note(z):
        test("note line in text: " + _line[:34], _line in txt, True)
        test("note line in JSON: " + _line[:34], _line in note, True)
    test("text output carries the declared template heading",
         "Native SegWit (P2WPKH), BIP84, m/84'/0'/0'" in txt, True)

    m = xv.derive_addresses(BIP32_V1_MASTER_XPUB, receive_count=1, change_count=1)
    m_txt = xv._format_text(m)
    test("root JSON note: no address listed and no path claimed",
         'no address is listed and no path is claimed' in m['derivation_path_note'], True)
    test("root text output: 'No addresses derived.'", 'No addresses derived.' in m_txt, True)
    test("root text output prints no address line", '    #0' in m_txt, False)

    x = xv.derive_addresses(TV1_XPUB, receive_count=1, change_count=1)
    x_txt = xv._format_text(x)
    test("four-candidate JSON note: four templates, no path claimed",
         'four candidate templates are listed and no path is claimed' in x['derivation_path_note'],
         True)
    test("four-candidate text output: four headings",
         sum(1 for ln in x_txt.splitlines() if ', BIP' in ln and ', m/' in ln), 4)
    test("four-candidate text output: no line presents one set as the wallet's",
         'declared by the prefix' in x_txt or 'operator-chosen' in x_txt, False)
    t = xv.derive_addresses(TV1_BIP86_XPUB, receive_count=1, change_count=1, taproot=True)
    test("operator-chosen text output labels the selection",
         '(operator-chosen, not a claim about the key)' in xv._format_text(t), True)
    test("operator-chosen JSON note names --taproot as the operator's choice",
         "--taproot selected" in t['derivation_path_note']
         and "operator's choice" in t['derivation_path_note'], True)


def test_private_key_prefixes_all_named():
    section("All ten SLIP-132 private prefixes get a named refusal")
    # An earlier version of the alert covered 4 of the 10
    # SLIP-132 private version-byte values, so a pasted Yprv / Zprv / uprv /
    # vprv / Uprv / Vprv fell through to the generic unrecognised-version
    # message. Fail-closed either way (nothing is derived), so this is message
    # quality, not a safety gap, but the generic message tells a user who just
    # pasted a private key nothing about what they did.
    #
    # Drive the real decoder with a real Base58Check-encoded key per prefix,
    # not the lookup map, so this cannot pass on a map that nothing reads.
    body = xv.base58_decode(TV1_ZPUB)[:-4][4:]     # depth..key, minus version
    seen = set()
    for hexver, name in sorted(xv._SLIP132_PRIVATE_VERSIONS.items()):
        payload = bytes.fromhex(hexver) + body
        key = xv.base58_encode(payload + xv.sha256(xv.sha256(payload))[:4])
        try:
            xv.derive_addresses(key, receive_count=1, change_count=1)
            raised = ''
        except ValueError as e:
            raised = str(e)
        test("%s (%s) refused, and the message names it" % (name, hexver),
             name in raised and 'private key' in raised, True)
        seen.add(name)
    test("all ten SLIP-132 private prefixes covered", len(seen), 10)
    # Negative control: a version that is neither public nor a known private
    # prefix must still refuse, but must NOT claim a private key was pasted.
    bogus = bytes.fromhex('01020304') + body
    bogus_key = xv.base58_encode(bogus + xv.sha256(xv.sha256(bogus))[:4])
    try:
        xv.derive_addresses(bogus_key, receive_count=1, change_count=1)
        msg = ''
    except ValueError as e:
        msg = str(e)
    test("an unknown non-private version still refuses", bool(msg), True)
    test("...and does not falsely claim a private key was pasted",
         'private key' in msg, False)


def test_readme_json_block_matches_real_output():
    section("README JSON example is the real tool's output, not a hand copy")
    # The note is single-sourced across
    # --report, the text output and --json precisely so three surfaces could not
    # drift. The README then carries a FOURTH copy of the same payload, and it
    # was regenerated by hand with nothing asserting it stays equal. Correct
    # today, unenforced tomorrow, which is the drift the fix existed to prevent.
    # Precedent for gating a README claim structurally is already in this suite
    # (the stdlib-import-count check).
    #
    # The block documents `<zpub> --receive-count 2 --change-count 1`, so drive
    # exactly that and compare the parsed objects (not the bytes: key ORDER is
    # not a promise, and json.dumps indentation is).
    _readme_path = os.path.join(os.path.dirname(_SRC_PATH), 'README.md')
    if not os.path.exists(_readme_path):
        test("README.md is beside the source (the suite compares its JSON block to real output)",
             "missing", "present")
        return
    readme = open(_readme_path, encoding='utf-8').read()
    m = re.search(r'```json\n(\{.*?\n\})\n```', readme, re.S)
    test("README carries a JSON example block", m is not None, True)
    if m is None:
        return
    documented = json.loads(m.group(1))
    # Schema 2: the counts live on the template.
    _dt = documented['templates'][0]
    live = xv.derive_addresses(documented['source_extended_key'],
                               receive_count=len(_dt['receive']),
                               change_count=len(_dt['change']))
    test("README JSON block equals real tool output", live, documented)
    test("README JSON block is schema 2 with one declared template",
         documented.get('schema_version') == 2 and len(documented['templates']) == 1, True)
    # Non-vacuity: the comparison must be able to say NO.
    _mutated = dict(documented)
    _mutated['derivation_path_note'] = documented['derivation_path_note'] + ' X'
    test("control: a one-character change is detected",
         live == _mutated, False)
    # And the note field must actually be in the documented copy,
    # so a future regeneration cannot quietly drop it.
    test("README JSON block carries derivation_path_note",
         'derivation_path_note' in documented, True)


def test_third_party_notice_is_verbatim():
    section("Third-party MIT notice for the RIPEMD-160 port is reproduced verbatim")
    # The notice used to be a
    # summary. MIT's condition is that "the above copyright notice and this
    # permission notice shall be included", so a paraphrase does not satisfy a
    # condition whose subject is the notice itself.
    #
    # The first version of this test sampled six clause
    # substrings, and the warranty disclaimer was represented by its first line
    # only. Measured: deleting the entire second half of that paragraph left the
    # suite fully green, so a test whose section header says "verbatim" could
    # only say "six lines are somewhere in the file". It also could not see
    # reordering or insertion. Compare against the canonical text instead of
    # sampling it: LICENSE already ships the MIT body, so no new data is needed.
    src = open(_SRC_PATH, encoding='utf-8').read()
    _lic_path = os.path.join(os.path.dirname(_SRC_PATH), 'LICENSE')
    if not os.path.exists(_lic_path):
        test("LICENSE is beside the source (the suite compares the MIT notice against it)",
             "missing", "present")
        return
    lic = open(_lic_path, encoding='utf-8').read()

    def _norm(text):
        """Collapse to comparable words: strip comment markers, wrapping and case."""
        text = re.sub(r'(?m)^\s*#\s?', '', text)
        return re.sub(r'\s+', ' ', text).strip().lower()

    # The canonical MIT body runs from "Permission is hereby granted" to the end.
    _lic_body = _norm(lic[lic.index("Permission is hereby granted"):])
    _src_norm = _norm(src)
    test("the canonical MIT body appears in full, word for word",
         _lic_body in _src_norm, True)
    # Non-vacuity: the comparator must be able to say NO. Build a reference with
    # one clause removed and require it NOT to match, so a comparison that
    # trivially succeeds cannot pass for a real one.
    _clause = "fitness for a particular purpose and noninfringement. "
    _mutant = _lic_body.replace(_clause, "")
    test("non-vacuity control: the clause really was removed",
         _mutant != _lic_body, True)
    test("comparator says NO to a clause-deleted reference",
         _mutant in _src_norm, False)
    # Attribution is not in LICENSE (that is the project's own copyright line),
    # so it stays an explicit check.
    test("third-party attribution present",
         "Copyright (c) 2021 Pieter Wuille" in src, True)
    # The paraphrase that used to stand in for the notice.
    test("paraphrased notice is gone",
         'to use, copy, modify, merge, publish, distribute, sublicense,\n# and sell it' in src,
         False)


def test_bip32_ckdpub_spec_child():
    section("BIP32 CKDpub against a spec-published child (vector 1)")
    # The other BIP32-vector tests only DECODE the master xpubs, they never run
    # CKDpub against a spec-published child. Close that: BIP32 test vector 1,
    # chain m/0' -> CKDpub(1) -> m/0'/1 must re-serialise to the spec's exact
    # child xpub, using only the tool's own primitives. Index 1 is non-hardened,
    # so it is derivable from the public key.
    _V1_M0H = ("xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6"
               "LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw")
    _V1_M0H_1 = ("xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKk"
                 "NAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ")
    p = xv.decode_extended_pubkey(_V1_M0H)
    cpub, cchain = xv.derive_child_pubkey(p['pubkey'], p['chain_code'], 1)
    payload = (bytes.fromhex('0488B21E')          # xpub mainnet version
               + bytes([p['depth'] + 1])          # child depth (m/0' is 1 -> 2)
               + xv.hash160(p['pubkey'])[:4]      # parent fingerprint
               + (1).to_bytes(4, 'big')           # child number 1
               + cchain + cpub)
    child_xpub = xv.base58_encode(payload + xv.sha256(xv.sha256(payload))[:4])
    test("BIP32 vec1 CKDpub m/0' -> m/0'/1 re-serialises to the spec child",
         child_xpub, _V1_M0H_1)


def test_ripemd160_pure_fallback():
    section("RIPEMD-160 pure-Python fallback (official vectors + differential)")
    # The pure-Python fallback backs the "runs on any Python 3.8+" promise and is
    # the path most CI runners use (OpenSSL 3 often drops ripemd160). Test it
    # directly against the 8 short official vectors, and differentially against
    # hashlib when it still has ripemd160. The 1M-'a' vector is deliberately left
    # out (pure-Python over 1 MB is ~15k compress calls, real CI minutes), and the
    # short vectors plus the differential give the same regression power.
    official = [
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
        (b"abcdefghijklmnopqrstuvwxyz",
         "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "12a053384a9c0c88e405a06c27dcf49ada62eb2b"),
        (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
         "b0e20b6e3116640286ed3a87a5713079b21f5189"),
        (b"1234567890" * 8, "9b752e45573d4b39f4dbd3323cab82bf63326bfb"),
    ]
    for data, expected in official:
        test(f"_ripemd160_pure official vector (len {len(data)})",
             xv._ripemd160_pure(data).hex(), expected)
    # One aggregate differential vs OpenSSL (kept count-stable: one check either
    # way) across the message-length / padding boundaries.
    try:
        import hashlib
        hashlib.new('ripemd160')
        diff_ok = all(
            xv._ripemd160_pure(b"a" * n).hex()
            == hashlib.new('ripemd160', b"a" * n).hexdigest()
            for n in (0, 55, 56, 63, 64, 127, 128, 200))
        test("_ripemd160_pure matches OpenSSL across padding boundaries",
             diff_ok, True)
    except (ValueError, TypeError):
        test("differential vs OpenSSL skipped (platform ripemd160 unavailable)",
             True, True)


def main():
    print("=" * 60)
    print("  xpubverify.py v" + xv.XPUBVERIFY_VERSION + ", test suite")
    print("=" * 60)

    test_bip32_decode()
    test_derive_tv1()
    test_derive_tv1_taproot()
    test_derive_tv2()
    test_edge_cases()
    test_bip32_vec5_invalid()
    test_dispatch_classes_and_account_index()
    test_no_secret_material_in_code()
    test_safety_grep_catches_real_code()
    test_import_allowlist()
    test_no_dangerous_imports()
    test_no_file_writes()
    test_json_schema()
    test_cli()
    test_demo_report_and_descriptors()
    test_regression_fixes()
    test_dispatch_note_reaches_text_and_json()
    test_private_key_prefixes_all_named()
    test_readme_json_block_matches_real_output()
    test_third_party_notice_is_verbatim()
    test_bip32_ckdpub_spec_child()
    test_ripemd160_pure_fallback()
    test_cross_validation()

    print()
    print("=" * 60)
    if FAIL == 0:
        if SKIP == 0:
            print(f"  ALL {TOTAL} CHECKS PASSED")
        else:
            print(f"  {PASS}/{TOTAL} passed, {SKIP} SKIPPED, 0 FAILED")
    else:
        print(f"  {PASS}/{TOTAL} passed, {SKIP} SKIPPED, {FAIL} FAILED")
    print("=" * 60)
    # Floor guard: CI gates only on the exit code, so a silently shrunk suite
    # (a deleted test block) would otherwise pass green even though the check
    # count is a headline claim in the docs. The floor tracks the run mode: with
    # a reference lib installed the cross-validation block must also be present,
    # so the floor is the full cross-validated baseline, and without it, the
    # stdlib-only baseline. Raise these whenever the baselines rise.
    _min_checks = 429 if _try_import_reference() is not None else 406
    if TOTAL < _min_checks:
        print(f"  suite too small: ran {TOTAL} checks, expected at least "
              f"{_min_checks} (a shrunk suite must not pass silently)")
        return 1
    return 0 if FAIL == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
