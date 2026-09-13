#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Module: xpubverify.py
Purpose: Standalone watch-only Bitcoin address verification from an
         extended public key (xpub / ypub / zpub, Bitcoin mainnet).
xpubverify v1.0.0, https://bitcoinwitness.org
The authoritative version is the XPUBVERIFY_VERSION constant below.

Public key in. Addresses out. No secret material ever enters this tool,
because it doesn't need to.

This script derives receive and change addresses from an account-level
extended public key using BIP32 public-child derivation (CKDpub). It
cannot derive hardened children (those require the matching extended
private key, which this tool deliberately has no code path for).

What it derives depends on what the key is (it classifies first, and
derives only where a standard answer exists):

    depth-3 hardened xpub    four candidate templates, BIP84 / BIP44 /
                             BIP49 / BIP86 (a plain xpub does not record
                             its script type, so none is presented as the
                             wallet's, so resolve the template before use)
    depth-3 hardened ypub    one template, BIP49 nested SegWit (3...), as
                             the SLIP-0132 prefix declares (a hint, not proof)
    depth-3 hardened zpub    one template, BIP84 native SegWit (bc1q...),
                             as the SLIP-0132 prefix declares
    xpub with --taproot      one template, BIP86 Taproot (bc1p...), as the
                             operator's choice, not a claim about the key
    depth-0 root             nothing: every standard account path begins
                             with hardened derivation, which a public key
                             cannot perform. The tool says so and asks for
                             the account's descriptor or account-level key
    any other depth, or a    nothing: the key is not a standard account
    depth-3 non-hardened     key. The raw metadata is shown and a descriptor
    child                    or an explicit policy and path is requested

Supported input version bytes (Bitcoin mainnet only):
    0x0488B21E  xpub  (plain, no script type declared)
    0x049D7CB2  ypub  (declares BIP49 nested SegWit P2SH-P2WPKH)
    0x04B24746  zpub  (declares BIP84 native SegWit P2WPKH)
A testnet key (tpub / upub / vpub / Upub / Vpub) is refused by name. An
output descriptor or a multisig cosigner file is recognised and refused: this
tool parses no descriptor, and points at a wallet that does.

Dependencies: Python 3.8+ standard library only. No pip install required.

BIP references:
    BIP32, https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
    BIP44, https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki
    BIP49, https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki
    BIP84, https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki
    BIP86, https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki
    SLIP-132, https://github.com/satoshilabs/slips/blob/master/slip-0132.md

License: MIT (see LICENSE).
"""

import hashlib
import hmac
import json
import struct
import sys


XPUBVERIFY_VERSION = "1.0.0"


# ─────────────────────────────────────────────
# secp256k1 Elliptic Curve Parameters
# ─────────────────────────────────────────────

# Field prime
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
# Group order
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# Generator point
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (Gx, Gy)

# Point at infinity (identity element for the elliptic-curve group).
POINT_AT_INFINITY = None


# ─────────────────────────────────────────────
# Elliptic Curve Arithmetic (secp256k1)
# ─────────────────────────────────────────────

def _extended_gcd(a, b):
    """Extended Euclidean Algorithm."""
    if a == 0:
        return b, 0, 1
    g, x, y = _extended_gcd(b % a, a)
    return g, y - (b // a) * x, x


def modinv(a, m=P):
    """Modular multiplicative inverse."""
    if a < 0:
        a = a % m
    g, x, _ = _extended_gcd(a, m)
    if g != 1:
        raise ValueError("Modular inverse does not exist")
    return x % m


def point_add(p1, p2):
    """Add two points on the secp256k1 curve."""
    if p1 is POINT_AT_INFINITY:
        return p2
    if p2 is POINT_AT_INFINITY:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2:
        if y1 != y2:
            return POINT_AT_INFINITY
        # Point doubling
        lam = (3 * x1 * x1 * modinv(2 * y1)) % P
    else:
        lam = ((y2 - y1) * modinv(x2 - x1)) % P

    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_multiply(k, point=G):
    """Scalar multiplication using double-and-add.

    Only ever called with public scalars (CKDpub chain-code offsets, BIP86
    taproot tweaks), and there is no route in this tool for k to be derived
    from user-held key material.
    """
    result = POINT_AT_INFINITY
    addend = point

    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1

    return result


def point_from_pubkey(pubkey_bytes):
    """Decompress a 33-byte compressed public key to a curve point (x, y)."""
    if len(pubkey_bytes) != 33:
        raise ValueError(
            f"Expected 33-byte compressed public key, got {len(pubkey_bytes)}"
        )
    prefix = pubkey_bytes[0]
    # Reject any non-compressed prefix (SEC1 2.3.4: a compressed point must
    # start with 0x02 or 0x03). Without this, a 0x04/0x00/0xff-prefixed 33-byte
    # input falls through the parity branch below and returns the right point or
    # its negation at coin-flip odds, so a caller who mis-slices an uncompressed
    # key would silently derive a child of the wrong point.
    if prefix not in (0x02, 0x03):
        raise ValueError(
            f"invalid compressed-pubkey prefix 0x{prefix:02x} "
            "(SEC1 2.3.4: a compressed point starts with 0x02 or 0x03)")
    x = int.from_bytes(pubkey_bytes[1:], 'big')
    # Reject x not in the field (SEC1 2.3.4). Pre-fix `pow(x, 3, P)`
    # silently reduced an out-of-range x mod P, so a subsequent on-curve check
    # could accidentally accept a tampered pubkey whose x value happened to
    # land on the curve after the implicit modular reduction. SEC1 §2.3.4
    # requires `0 < x < P` for a valid compressed point.
    if not (0 < x < P):
        raise ValueError("Invalid public key: x not in field (must be 0 < x < P)")
    # y^2 = x^3 + 7 (mod P)
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if y_sq != pow(y, 2, P):
        raise ValueError("Invalid public key: not on curve")
    if (prefix == 0x02 and y % 2 != 0) or (prefix == 0x03 and y % 2 == 0):
        y = P - y
    return (x, y)


def compress_pubkey(point):
    """Compress a curve point to 33 bytes."""
    x, y = point
    prefix = b'\x02' if y % 2 == 0 else b'\x03'
    return prefix + x.to_bytes(32, 'big')


# ─────────────────────────────────────────────
# Hash Utilities
# ─────────────────────────────────────────────

def sha256(data):
    """SHA-256 hash."""
    return hashlib.sha256(data).digest()


# RIPEMD-160. Bitcoin addresses need HASH160 = RIPEMD160(SHA256(pubkey)).
# Modern OpenSSL 3 builds drop ripemd160 from the default provider, so
# hashlib.new('ripemd160') raises on some stock python.org / hardened installs.
# To keep the "stdlib-only, runs on any Python 3.8+" promise literally true, we
# fall back to a compact pure-Python RIPEMD-160, Pieter Wuille's reference
# implementation from Bitcoin Core's test framework (MIT, Copyright (c) 2021
# Pieter Wuille), byte-identical to OpenSSL, validated against the official
# RIPEMD vectors and the full address test suite. Reached only when hashlib
# lacks it.
#
# Third-party MIT notice for the RIPEMD-160 port. The MIT licence requires that
# "the above copyright notice and this permission notice shall be included", so
# it is reproduced verbatim below rather than summarised: a paraphrase does not
# satisfy a condition whose subject is the notice itself.
#
# Copyright (c) 2021 Pieter Wuille
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
_RMD_ML = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
           7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
           3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
           1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
           4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13)
_RMD_MR = (5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
           6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
           15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
           8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
           12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11)
_RMD_RL = (11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
           7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
           11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
           11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
           9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6)
_RMD_RR = (8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
           9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
           9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
           15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
           8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11)
_RMD_KL = (0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e)
_RMD_KR = (0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0)


def _rmd_f(x, y, z, i):
    """The f1..f5 nonlinear functions from the RIPEMD-160 specification."""
    if i == 0:
        return x ^ y ^ z
    if i == 1:
        return (x & y) | (~x & z)
    if i == 2:
        return (x | ~y) ^ z
    if i == 3:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _rmd_rol(x, i):
    """Rotate the bottom 32 bits of x left by i bits."""
    return ((x << i) | ((x & 0xffffffff) >> (32 - i))) & 0xffffffff


def _rmd_compress(h0, h1, h2, h3, h4, block):
    """Compress the 5-word state with one 64-byte block (dual left/right paths)."""
    al, bl, cl, dl, el = h0, h1, h2, h3, h4
    ar, br, cr, dr, er = h0, h1, h2, h3, h4
    x = [int.from_bytes(block[4 * i:4 * (i + 1)], 'little') for i in range(16)]
    for j in range(80):
        rnd = j >> 4
        al = _rmd_rol(al + _rmd_f(bl, cl, dl, rnd) + x[_RMD_ML[j]] + _RMD_KL[rnd], _RMD_RL[j]) + el
        al, bl, cl, dl, el = el, al, bl, _rmd_rol(cl, 10), dl
        ar = _rmd_rol(ar + _rmd_f(br, cr, dr, 4 - rnd) + x[_RMD_MR[j]] + _RMD_KR[rnd], _RMD_RR[j]) + er
        ar, br, cr, dr, er = er, ar, br, _rmd_rol(cr, 10), dr
    return ((h1 + cl + dr) & 0xffffffff, (h2 + dl + er) & 0xffffffff,
            (h3 + el + ar) & 0xffffffff, (h4 + al + br) & 0xffffffff,
            (h0 + bl + cr) & 0xffffffff)


def _ripemd160_pure(data):
    """Pure-Python RIPEMD-160 (no OpenSSL). Byte-identical to the C implementation."""
    st = (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0)
    for b in range(len(data) >> 6):
        st = _rmd_compress(*st, data[64 * b:64 * (b + 1)])
    pad = b"\x80" + b"\x00" * ((119 - len(data)) & 63)
    fin = data[len(data) & ~63:] + pad + (8 * len(data)).to_bytes(8, 'little')
    for b in range(len(fin) >> 6):
        st = _rmd_compress(*st, fin[64 * b:64 * (b + 1)])
    return b"".join((h & 0xffffffff).to_bytes(4, 'little') for h in st)


def ripemd160(data):
    """RIPEMD-160 hash. Prefers the platform hashlib/OpenSSL, and falls back to the
    pure-Python implementation above where OpenSSL 3 has dropped ripemd160."""
    try:
        return hashlib.new('ripemd160', data).digest()
    except (ValueError, TypeError):
        return _ripemd160_pure(data)


def hash160(data):
    """HASH160: RIPEMD160(SHA256(data))."""
    return ripemd160(sha256(data))


def tagged_hash(tag, data):
    """BIP340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data)."""
    tag_hash = sha256(tag.encode('utf-8'))
    return sha256(tag_hash + tag_hash + data)


# ─────────────────────────────────────────────
# Base58Check (xpub / ypub / zpub / tpub / P2PKH / P2SH)
# ─────────────────────────────────────────────

B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
_B58_INDEX = {c: i for i, c in enumerate(B58_ALPHABET)}


def base58_encode(data):
    """Encode bytes to Base58."""
    n = int.from_bytes(data, 'big')
    result = ''
    while n > 0:
        n, remainder = divmod(n, 58)
        result = B58_ALPHABET[remainder] + result
    # Preserve leading zero bytes.
    for byte in data:
        if byte == 0:
            result = '1' + result
        else:
            break
    return result


def base58_decode(s):
    """Decode a Base58 string to bytes. Rejects non-Base58 characters."""
    if not isinstance(s, str):
        raise ValueError(
            f"expected Base58 string, got {type(s).__name__}"
        )
    if s == '':
        raise ValueError("empty string is not a valid Base58 input")
    n = 0
    for char in s:
        if char not in _B58_INDEX:
            raise ValueError(
                f"invalid Base58 character {char!r}: extended keys use "
                f"the alphabet [1-9A-HJ-NP-Za-km-z] (no 0/O/I/l)."
            )
        n = n * 58 + _B58_INDEX[char]
    # Convert integer back to bytes.
    num_bytes = (n.bit_length() + 7) // 8
    decoded = n.to_bytes(num_bytes, 'big') if num_bytes else b''
    # Restore leading zero bytes lost by the integer round-trip.
    leading_ones = 0
    for c in s:
        if c == '1':
            leading_ones += 1
        else:
            break
    return b'\x00' * leading_ones + decoded


def base58check_encode(payload, version_byte):
    """Encode `payload` with a single version byte + 4-byte double-SHA256 checksum."""
    versioned = bytes([version_byte]) + payload
    checksum = sha256(sha256(versioned))[:4]
    return base58_encode(versioned + checksum)


# ─────────────────────────────────────────────
# Bech32 / Bech32m (BIP173 / BIP350)
# ─────────────────────────────────────────────

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST = 1
BECH32M_CONST = 0x2bc830a3


def _bech32_polymod(values):
    """Internal function for Bech32 checksum computation."""
    GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i in range(5):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp):
    """Expand the HRP for checksum computation."""
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_create_checksum(hrp, data, spec):
    """Create a Bech32 or Bech32m checksum."""
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ spec
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(data, frombits, tobits, pad=True):
    """General power-of-2 base conversion."""
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def bech32_encode(hrp, witver, witprog):
    """Encode a Bech32 address (witness version 0)."""
    # _convertbits returns None on invalid input,
    # pre-fix the `[witver] + None` concat raised an opaque TypeError from
    # deep in the call stack. Explicit ValueError surface matches the rest
    # of this module and gives the caller a useful error.
    converted = _convertbits(witprog, 8, 5)
    if converted is None:
        raise ValueError("invalid witness program (bit-conversion failed)")
    data = [witver] + converted
    checksum = _bech32_create_checksum(hrp, data, BECH32_CONST)
    return hrp + '1' + ''.join([BECH32_CHARSET[d] for d in data + checksum])


def bech32m_encode(hrp, witver, witprog):
    """Encode a Bech32m address (witness version 1+)."""
    # See bech32_encode above.
    converted = _convertbits(witprog, 8, 5)
    if converted is None:
        raise ValueError("invalid witness program (bit-conversion failed)")
    data = [witver] + converted
    checksum = _bech32_create_checksum(hrp, data, BECH32M_CONST)
    return hrp + '1' + ''.join([BECH32_CHARSET[d] for d in data + checksum])


# ─────────────────────────────────────────────
# Address encoders
# ─────────────────────────────────────────────

def encode_p2pkh(pubkey, version_byte=0x00):
    """BIP44 legacy P2PKH address.

    Mainnet version_byte = 0x00 → '1...' addresses.
    Testnet version_byte = 0x6F → 'm...' or 'n...' addresses.
    """
    return base58check_encode(hash160(pubkey), version_byte)


def encode_p2sh_p2wpkh(pubkey, version_byte=0x05):
    """BIP49 nested SegWit (P2SH-wrapped P2WPKH).

    Mainnet version_byte = 0x05 → '3...' addresses.
    Testnet version_byte = 0xC4 → '2...' addresses.
    """
    # Witness program: OP_0 <20-byte-key-hash>
    witness_program = b'\x00\x14' + hash160(pubkey)
    script_hash = hash160(witness_program)
    return base58check_encode(script_hash, version_byte)


def encode_p2wpkh(pubkey, hrp="bc"):
    """BIP84 native SegWit P2WPKH (bech32, witness version 0).

    hrp = 'bc' for mainnet (bc1q...), 'tb' for testnet (tb1q...).
    """
    return bech32_encode(hrp, 0, hash160(pubkey))


def encode_p2tr(pubkey, hrp="bc"):
    """BIP86 Taproot P2TR (bech32m, witness version 1).

    Implements the BIP86 key-path tweak: the output key is the
    internal public key tweaked by the BIP341 TapTweak hash computed
    from the internal key's x-coordinate.
    """
    # x-only internal key (drop the y-parity prefix byte).
    x_only = pubkey[1:]
    tweak = tagged_hash("TapTweak", x_only)
    # BIP341 is fail-closed: a tweak scalar t >= n is invalid and must be
    # rejected, not reduced mod n. Unreachable for any real key (Pr ~ 2^-128),
    # but reducing would silently accept an out-of-range tweak, and rejecting matches
    # the Bitcoin Witness appliance's Schnorr path.
    tweak_int = int.from_bytes(tweak, 'big')
    if tweak_int >= N:
        raise ValueError("TapTweak scalar >= curve order (invalid per BIP341)")

    # Decompress the internal key. BIP340 requires an even-y internal key,
    # if y is odd, negate the point before tweaking.
    internal_point = point_from_pubkey(pubkey)
    x_int, y_int = internal_point
    if y_int % 2 != 0:
        internal_point = (x_int, P - y_int)

    tweak_point = point_multiply(tweak_int)
    output_point = point_add(internal_point, tweak_point)
    if output_point is POINT_AT_INFINITY:
        raise ValueError("Tweaked Taproot key is the point at infinity")

    output_x = output_point[0].to_bytes(32, 'big')
    return bech32m_encode(hrp, 1, output_x)


# ─────────────────────────────────────────────
# Extended-key version-byte table (SLIP-132)
# ─────────────────────────────────────────────
#
# The version bytes identify the input prefix (first four chars of the
# Base58Check string). A ypub / zpub prefix also declares an intended address
# encoding under SLIP-0132 (a hint by whatever serialised the key, not a proof
# of its derivation). A plain xpub declares nothing: BIP44, BIP49, BIP84 and
# BIP86 account keys all serialise under it. Multisig SLIP-132 variants (Ypub /
# Zpub capitalised), testnet versions (tpub / upub / vpub / Upub / Vpub, this
# tool is mainnet only) and non-standard versions are rejected with an explicit error.

VERSION_TABLE = {
    # version bytes  : (version_name, network,   address_type,    address_encoder,    encoder_args)
    bytes.fromhex('0488B21E'): ('xpub', 'mainnet', 'p2pkh',         encode_p2pkh,       {'version_byte': 0x00}),
    bytes.fromhex('049D7CB2'): ('ypub', 'mainnet', 'p2sh-p2wpkh',   encode_p2sh_p2wpkh, {'version_byte': 0x05}),
    bytes.fromhex('04B24746'): ('zpub', 'mainnet', 'p2wpkh',        encode_p2wpkh,      {'hrp': 'bc'}),
}

# Testnet public version bytes, named so a pasted testnet key gets a refusal
# that says what it is. xpubverify is Bitcoin mainnet only (the Bitcoin Witness
# appliance it mirrors enforces mainnet, and every address this tool prints for
# an operator is a mainnet address). Never processed, only named.
# Mainnet SLIP-132 multisig public prefixes (P2SH-P2WSH and P2WSH cosigner keys).
_SLIP132_MULTISIG_PUBLIC_VERSIONS = {
    '0295b43f': 'Ypub',   # multisig P2SH-P2WSH (mainnet)
    '02aa7ed3': 'Zpub',   # multisig P2WSH (mainnet)
}
_SLIP132_TESTNET_PUBLIC_VERSIONS = {
    '043587cf': 'tpub',   # P2PKH or P2SH (testnet)
    '044a5262': 'upub',   # P2WPKH in P2SH (testnet)
    '045f1cf6': 'vpub',   # P2WPKH (testnet)
    '024289ef': 'Upub',   # multisig P2WSH in P2SH (testnet)
    '02575483': 'Vpub',   # multisig P2WSH (testnet)
}

# The four conventional single-key templates over one account key, in the
# order the report shows them (a fixed order, 84 / 44 / 49 / 86, with no
# likelihood attached to it). Each row: address_type, label, BIP,
# purpose, encoder, encoder arguments.
_TEMPLATES = (
    ('p2wpkh',      'Native SegWit (P2WPKH)',      'BIP84', 84, encode_p2wpkh,      {'hrp': 'bc'}),
    ('p2pkh',       'Legacy (P2PKH)',              'BIP44', 44, encode_p2pkh,       {'version_byte': 0x00}),
    ('p2sh-p2wpkh', 'Nested SegWit (P2SH-P2WPKH)', 'BIP49', 49, encode_p2sh_p2wpkh, {'version_byte': 0x05}),
    ('p2tr',        'Taproot (P2TR)',              'BIP86', 86, encode_p2tr,        {'hrp': 'bc'}),
)
_TEMPLATE_BY_TYPE = {_row[0]: _row for _row in _TEMPLATES}
_TEMPLATE_TYPES = tuple(_row[0] for _row in _TEMPLATES)

# Dispatch classes (the same five the Bitcoin Witness appliance uses).
DISPATCH_FOUR_CANDIDATES = 'four-candidates'
DISPATCH_DECLARED_POLICY = 'declared-policy'
DISPATCH_OPERATOR_CHOSEN = 'operator-chosen'
DISPATCH_ROOT = 'root'
DISPATCH_UNEXPECTED_DEPTH = 'unexpected-depth'

# The --json contract version: 2 = the per-template shape (templates[] carries
# the addresses and descriptors), the same numbering the Bitcoin Witness
# appliance uses for its own derivation output, whose top-level field set
# differs in one name (key_depth there, depth here). A consumer checks this
# field before reading.
JSON_SCHEMA_VERSION = 2

_HARDENED_BIT = 0x80000000


# ─────────────────────────────────────────────
# Extended public key decoder
# ─────────────────────────────────────────────

def decode_extended_pubkey(s):
    """Decode an extended public key string (xpub / ypub / zpub, mainnet).

    Returns a dict with ten keys:
        version               (bytes, 4)   raw version bytes
        version_name          (str)        'xpub' / 'ypub' / 'zpub'
        network               (str)        'mainnet' (this tool is mainnet only)
        declared_address_type (str|None)   what the SLIP-0132 prefix declares:
                                           None (xpub), 'p2sh-p2wpkh' (ypub),
                                           'p2wpkh' (zpub)
        address_type          (str)        the version-byte default (a plain
                                           xpub reads as p2pkh here), kept for
                                           decoder callers, not a claim
        depth                 (int)        BIP32 depth
        parent_fingerprint  (bytes, 4)   parent key fingerprint
        child_index         (int)        child index at this depth
        chain_code          (bytes, 32)  chain code
        pubkey              (bytes, 33)  compressed public key (prefix 02/03)

    Raises ValueError on any structural or checksum problem, if the input
    is actually an extended private key (all ten SLIP-0132 private prefixes
    are rejected by name), or if it is a testnet public key (tpub / upub /
    vpub / Upub / Vpub, rejected by name: mainnet only).
    """
    if not isinstance(s, str):
        raise ValueError(
            f"expected an extended public key string, got {type(s).__name__}"
        )
    if not s:
        raise ValueError("extended public key string is empty")

    raw = base58_decode(s)
    if len(raw) != 82:
        raise ValueError(
            f"expected 82-byte Base58Check payload, got {len(raw)} bytes "
            f"(extended public keys are always 78 bytes + 4-byte checksum)"
        )

    payload = raw[:78]
    checksum = raw[78:82]
    if sha256(sha256(payload))[:4] != checksum:
        raise ValueError(
            "Base58Check checksum does not match. The extended public key "
            "is mistyped, truncated, or corrupted."
        )

    version = payload[0:4]
    if version not in VERSION_TABLE:
        # Give a specific diagnostic for the "pasted a private key" case, which
        # is the one worth naming: the generic unrecognised-version message
        # below is a correct refusal but tells the reader nothing about why.
        # An earlier version of this table covered 4 of the 10
        # SLIP-132 private prefixes, so a pasted Yprv / Zprv / uprv / vprv /
        # Uprv / Vprv fell through to the generic message. All ten are listed
        # here, named, so the message can say which form was pasted.
        # Source: SLIP-0132 registered version-bytes table.
        priv = _SLIP132_PRIVATE_VERSIONS.get(version.hex())
        if priv is not None:
            raise ValueError(
                f"{priv} version bytes detected ({version.hex()}). That is an "
                f"extended private key. This tool is watch-only: it reads only "
                f"xpub / ypub / zpub. Never paste a private key into any "
                f"tool you did not intend to spend with."
            )
        # A SLIP-132 multisig cosigner key (Ypub / Zpub) is named, never processed:
        # no single-key template applies to a cosigner key, and its addresses depend
        # on the other cosigners, so the refusal points at the descriptor.
        msig = _SLIP132_MULTISIG_PUBLIC_VERSIONS.get(version.hex())
        if msig is not None:
            raise ValueError(
                f"{msig} version bytes detected ({version.hex()}). That is a SLIP-132 "
                f"multi-signature cosigner key. None of the single-key templates "
                f"applies to it and its addresses depend on the other cosigners. "
                f"Verify it in a wallet that reads the complete descriptor or "
                f"cosigner file, since this tool reads bare keys only."
            )
        # Mainnet only. A testnet key is named, never processed, so the
        # reader learns which prefix they pasted rather than "unrecognised".
        tnet = _SLIP132_TESTNET_PUBLIC_VERSIONS.get(version.hex())
        if tnet is not None:
            raise ValueError(
                f"{tnet} version bytes detected ({version.hex()}). That is a "
                f"testnet extended public key. xpubverify is Bitcoin mainnet only: "
                f"it reads xpub / ypub / zpub."
            )
        raise ValueError(
            f"unrecognised extended key version {version.hex()}. "
            f"xpubverify supports mainnet xpub (0488B21E), ypub (049D7CB2) "
            f"and zpub (04B24746)."
        )

    version_name, network, address_type, _enc, _enc_args = VERSION_TABLE[version]

    depth = payload[4]
    parent_fingerprint = payload[5:9]
    child_index = struct.unpack('>I', payload[9:13])[0]
    chain_code = payload[13:45]
    pubkey = payload[45:78]

    if pubkey[0] not in (0x02, 0x03):
        raise ValueError(
            f"key payload does not start with 0x02 or 0x03 (got "
            f"0x{pubkey[0]:02x}). This is not a compressed public key."
        )

    # Also sanity-check that the point lies on the curve.
    # `point_from_pubkey` raises if not on curve.
    point_from_pubkey(pubkey)

    # BIP32 test vector 5, structural header coherence guard. The checksum proves
    # transport integrity and
    # the on-curve check proves the key payload is a valid point, but neither
    # catches a self-contradictory header: a master key (depth 0) has no parent and
    # no child index. embit and Bitcoin Core both refuse these, and a verify-don't-trust
    # tool must surface a checksum-valid-but-incoherent key as corruption rather than
    # silently derive addresses from it (vec5 "zero depth with non-zero parent
    # fingerprint" / "... non-zero index"). Note: the version/payload-mismatch vec5
    # cases are already refused above, the 0x02/0x03 pubkey-prefix check rejects an
    # xpub carrying a private payload, and the VERSION_TABLE allowlist rejects any
    # unknown version, so only this depth-0 coherence guard is added here.
    if depth == 0:
        if parent_fingerprint != b'\x00\x00\x00\x00':
            raise ValueError(
                "Invalid extended key: depth is 0 (a master key) but the parent "
                "fingerprint is non-zero, a master key has no parent (BIP32)."
            )
        if child_index != 0:
            raise ValueError(
                "Invalid extended key: depth is 0 (a master key) but the child "
                "index is non-zero, a master key has no child index (BIP32)."
            )

    return {
        'version':            version,
        'version_name':       version_name,
        'network':            network,
        # The script type the SLIP-0132 prefix declares: None for a plain xpub
        # (which declares nothing), 'p2sh-p2wpkh' for a ypub, 'p2wpkh' for a
        # zpub. derive_addresses dispatches on this field.
        'declared_address_type': None if version_name == 'xpub' else address_type,
        # The version-byte default (a plain xpub read as p2pkh), kept for
        # callers of the decoder only. It is not a claim about the key and the
        # derivation does not read it.
        'address_type':       address_type,
        'depth':              depth,
        'parent_fingerprint': parent_fingerprint,
        'child_index':        child_index,
        'chain_code':         chain_code,
        'pubkey':             pubkey,
    }


# ─────────────────────────────────────────────
# BIP32 public child key derivation (CKDpub)
# ─────────────────────────────────────────────

def derive_child_pubkey(parent_pubkey, parent_chain, index):
    """BIP32 CKDpub, non-hardened public child key derivation.

    Given a parent compressed public key (33 bytes), a parent chain code
    (32 bytes), and a non-hardened index in [0, 2^31), returns the tuple
    (child_pubkey_compressed, child_chain_code).

    Hardened derivation (index >= 2^31) requires the matching extended
    private key and is explicitly rejected, this tool has no code path
    that can produce a hardened child.
    """
    if not isinstance(index, int) or index < 0:
        raise ValueError(f"child index must be a non-negative int, got {index!r}")
    if index >= 0x80000000:
        raise ValueError(
            "cannot derive a hardened child (index >= 2^31) from a public "
            "key alone. Hardened derivation requires the matching xprv, "
            "which xpubverify does not accept."
        )

    data = parent_pubkey + struct.pack('>I', index)
    I = hmac.new(parent_chain, data, hashlib.sha512).digest()  # noqa: E741, BIP32 spec convention, uppercase I matches BIP-doc wording in the canonical key-derivation algorithm
    IL = int.from_bytes(I[:32], 'big')

    if IL >= N:
        raise ValueError("derived offset is out of range, try the next index")

    parent_point = point_from_pubkey(parent_pubkey)
    child_point = point_add(parent_point, point_multiply(IL))
    if child_point is POINT_AT_INFINITY:
        raise ValueError("derived point is at infinity, try the next index")

    child_pubkey = compress_pubkey(child_point)
    child_chain = I[32:]
    return child_pubkey, child_chain


# ─────────────────────────────────────────────
# High-level: derive a set of addresses from an extended public key
# ─────────────────────────────────────────────

def _wrap(text, width=72, indent=''):
    """Greedy word wrap (no textwrap import: the tool's stdlib import set is
    pinned to five modules and documented as such)."""
    lines = []
    cur = ''
    for word in text.split():
        if cur and len(cur) + 1 + len(word) > width - len(indent):
            lines.append(indent + cur)
            cur = word
        else:
            cur = (cur + ' ' + word) if cur else word
    if cur:
        lines.append(indent + cur)
    return lines


def classify_extended_key(info, taproot=False):
    """Classify a decoded key into one of the five dispatch classes.

    The two deriving account routes are gated on depth 3 and a hardened final
    child (the account-key conjunct), never on depth alone, so a depth-3 key
    whose final child is not hardened (its own serialisation disproves an
    account key) is refused rather than answered with a fabricated hardened
    path. Returns (dispatch, reason). `reason` is a short token the outputs use
    to word the refusal: 'depth-0', 'depth-3-nonhardened', 'depth-N', or for
    the deriving classes 'depth-3-hardened', 'slip132', 'override'."""
    depth = info['depth']
    if depth == 0:
        return DISPATCH_ROOT, 'depth-0'
    if depth != 3:
        return DISPATCH_UNEXPECTED_DEPTH, 'depth-%d' % depth
    if info['child_index'] < _HARDENED_BIT:
        return DISPATCH_UNEXPECTED_DEPTH, 'depth-3-nonhardened'
    if info['version_name'] != 'xpub':
        return DISPATCH_DECLARED_POLICY, 'slip132'
    if taproot:
        return DISPATCH_OPERATOR_CHOSEN, 'override'
    return DISPATCH_FOUR_CANDIDATES, 'depth-3-hardened'


def _template_path(address_type, account_index):
    """The template's standard path at the account index read from the key,
    m/<purpose>'/0'/<account>' (coin 0' = Bitcoin mainnet, the tool's scope).
    A convention for that template, not a claim about the key's origin."""
    return "m/%d'/0'/%d'" % (_TEMPLATE_BY_TYPE[address_type][3], account_index)


def derive_all_templates(info, receive_count, change_count, address_types,
                         account_index, selection):
    """Derive addresses under each template in `address_types` from one decoded
    key. The child public keys are derived once per index and every template's
    encoder is applied to the same child, so the sets are encodings of the same
    keys, never separate derivations. Each template dict carries:
        address_type, label, bip, path (the standard path at the account index
        read from the key, or '' when none is claimed), selection ('candidate',
        'declared' or 'operator-chosen'), receive[], change[],
        descriptor_receive, descriptor_change (complete, checksummed, plain-xpub
        key, no key origin)."""
    r_pub, r_chain = derive_child_pubkey(info['pubkey'], info['chain_code'], 0)
    c_pub, c_chain = derive_child_pubkey(info['pubkey'], info['chain_code'], 1)
    r_children = [derive_child_pubkey(r_pub, r_chain, i)[0] for i in range(receive_count)]
    c_children = [derive_child_pubkey(c_pub, c_chain, i)[0] for i in range(change_count)]
    plain = _to_plain_xpub_from_info(info)
    templates = []
    for atype in address_types:
        _, label, bip, _purpose, encoder, encoder_args = _TEMPLATE_BY_TYPE[atype]
        desc_r, desc_c = _template_descriptors(atype, plain)
        templates.append({
            'address_type':       atype,
            'label':              label,
            'bip':                bip,
            'path':               (_template_path(atype, account_index)
                                   if account_index is not None else ''),
            'selection':          selection,
            'receive':            [encoder(p, **encoder_args) for p in r_children],
            'change':             [encoder(p, **encoder_args) for p in c_children],
            'descriptor_receive': desc_r,
            'descriptor_change':  desc_c,
        })
    return templates


def derive_addresses(xpub_string, receive_count=10, change_count=5, taproot=False):
    """Classify an extended public key and derive receive and change addresses
    under every template a standard answer exists for.

    Args:
        xpub_string:     a mainnet xpub / ypub / zpub (SLIP-132 encoded).
        receive_count:   branch-0 addresses per template (default 10).
        change_count:    branch-1 addresses per template (default 5).
        taproot:         select the BIP86 Taproot template only, as the
                         operator's choice (not a claim about the key).
                         Requires a depth-3 hardened xpub: it is a category
                         error on a ypub / zpub, and an error on a key that
                         derives no template (root, unexpected depth).

    Returns a JSON-serialisable dict (schema_version 2):
        {
          "schema_version":         2,
          "dispatch":               "four-candidates",   # see classify_extended_key
          "dispatch_reason":        "depth-3-hardened",
          "version_name":           "xpub",
          "network":                "mainnet",
          "declared_address_type":  null,                 # 'p2wpkh' for a zpub, 'p2sh-p2wpkh' for a ypub
          "requested_address_type": null,                 # 'p2tr' when --taproot applied
          "source_extended_key":    "<the input verbatim>",
          "depth":                  3,
          "child_index":            2147483648,
          "child_hardened":         true,
          "account_index":          0,                    # read from the key, null off the account classes
          "parent_fingerprint":     "7ef32bdb",
          "key_fingerprint":        "fd13aac9",           # hash160(this key's pubkey)[:4]
          "derivation_path":        "",                   # the one template path on the single-template routes, else ""
          "derivation_path_note":   "<the class explanation, single-sourced with the text output>",
          "templates":              [ {...}, ... ],       # 4, 1 or 0, see derive_all_templates
        }
    There are no flat receive / change / address_type / descriptors keys at
    the top level: a consumer that expects one address set fails visibly
    rather than presenting one candidate as "the" addresses.

    `key_fingerprint` is the BIP32 fingerprint of
    this key itself, version-byte-independent. For a depth-3 account key it is
    the appliance report's "Account Key Fingerprint", and for a depth-0 root it is
    the wallet's master fingerprint, which the old name mislabelled.

    `derivation_path` names one path only where one template is printed (a
    ypub / zpub, or --taproot): the template's standard path at the account
    index read from the key, a convention the prefix declares and does not
    prove. The four-candidate route claims none (each template heading carries
    its own path), and the refuse classes claim none. The single-template
    routes name the concrete standard path for the declared policy, the same
    rule the Bitcoin Witness appliance report applies.
    """
    for label, count in (('receive_count', receive_count),
                         ('change_count', change_count)):
        # The second clause `isinstance(count,
        # bool)` is intentional, Python `bool` is a subclass of `int`,
        # so `True` and `False` would pass the first `isinstance(count,
        # int)` check and then evaluate as 1/0 in `count < 1`, silently
        # treating a programming-error `derive_addresses(xpub,
        # receive_count=True)` as `receive_count=1`. The `or
        # isinstance(count, bool)` short-circuits that path with a
        # ValueError. Test coverage in test_xpubverify.py.
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            raise ValueError(
                f"{label} must be a positive int, got {count!r}"
            )
        if count > 10000:
            raise ValueError(
                f"{label}={count} exceeds the 10000 safety cap"
            )

    info = decode_extended_pubkey(xpub_string)

    if taproot and info['version_name'] != 'xpub':
        raise ValueError(
            "--taproot requires an xpub (BIP86 uses 0488B21E version "
            "bytes). Do not pass ypub / zpub with --taproot."
        )
    dispatch, reason = classify_extended_key(info, taproot=taproot)
    if taproot and dispatch != DISPATCH_OPERATOR_CHOSEN:
        raise ValueError(
            "--taproot selects the Taproot template of a depth-3 hardened "
            "account key. This key derives no template (%s), so there is "
            "nothing to select. Run without --taproot to see its metadata."
            % reason
        )

    hardened = info['child_index'] >= _HARDENED_BIT
    account_index = ((info['child_index'] - _HARDENED_BIT)
                     if (info['depth'] == 3 and hardened) else None)
    if dispatch == DISPATCH_FOUR_CANDIDATES:
        types, selection = list(_TEMPLATE_TYPES), 'candidate'
    elif dispatch == DISPATCH_DECLARED_POLICY:
        types, selection = [info['declared_address_type']], 'declared'
    elif dispatch == DISPATCH_OPERATOR_CHOSEN:
        types, selection = ['p2tr'], 'operator-chosen'
    else:
        types, selection = [], None
    templates = (derive_all_templates(info, receive_count, change_count, types,
                                      account_index, selection)
                 if types else [])
    derivation_path = templates[0]['path'] if len(templates) == 1 else ''

    result = {
        'schema_version':         JSON_SCHEMA_VERSION,
        'dispatch':               dispatch,
        'dispatch_reason':        reason,
        'version_name':           info['version_name'],
        'network':                info['network'],
        'declared_address_type':  info['declared_address_type'],
        'requested_address_type': 'p2tr' if taproot else None,
        'source_extended_key':    xpub_string,
        'depth':                  info['depth'],
        'child_index':            info['child_index'],
        'child_hardened':         hardened,
        'account_index':          account_index,
        'parent_fingerprint':     info['parent_fingerprint'].hex(),
        # BIP32 fingerprint of this key itself, first 4 bytes of
        # hash160(compressed pubkey). Distinct from parent_fingerprint.
        # Version-byte-independent (zpub/ypub/xpub share the same pubkey), so it
        # matches the appliance's "Account Key Fingerprint" for the same key.
        'key_fingerprint':        hash160(info['pubkey'])[:4].hex(),
        'derivation_path':        derivation_path,
        'templates':              templates,
    }
    # The class explanation, in the payload itself rather than only in the
    # README: a consumer reading the JSON alone cannot otherwise tell what an
    # empty templates[] or an empty derivation_path means. Single-sourced with
    # the text surface (the --report carries the fuller design copy).
    result['derivation_path_note'] = ' '.join(_dispatch_note(result))
    return result


def _dispatch_note(result):
    """The per-class explanation, as unindented lines, single-sourced across
    the text output and the JSON `derivation_path_note`. Position-neutral
    wording (it must read correctly on a surface where the addresses print
    below it and inside a JSON string, where "above" means nothing)."""
    dispatch = result.get('dispatch')
    acct = result.get('account_index')
    tmpl = result.get('templates') or []
    if dispatch == DISPATCH_FOUR_CANDIDATES:
        return _wrap(
            "Bare xpub at depth 3 with a hardened child-number: it does not record "
            "its script type, so four candidate templates are listed and no path is "
            "claimed for the key. Each template's path is the standard path for "
            "that template at the account index read from the key (account %d), "
            "a convention, not the key's origin. At most one template is the "
            "wallet's policy: resolve it before using an address." % acct)
    if dispatch == DISPATCH_DECLARED_POLICY and tmpl:
        return _wrap(
            "The %s prefix declares %s under SLIP-0132, so one template is listed, "
            "at that template's standard path for account %d, %s. The prefix is a "
            "declaration by whatever serialised the key, not proof of its "
            "derivation history."
            % (result.get('version_name'), tmpl[0]['address_type'].upper(),
               acct, tmpl[0]['path']))
    if dispatch == DISPATCH_OPERATOR_CHOSEN and tmpl:
        return _wrap(
            "--taproot selected the Taproot (P2TR) template for this run, at its "
            "standard path for account %d, %s. That is the operator's choice, not "
            "a claim about the key." % (acct, tmpl[0]['path']))
    if dispatch == DISPATCH_ROOT:
        return _wrap(
            "Depth-0 root key: every standard account path begins with hardened "
            "derivation, which a public key cannot perform, so no address is "
            "listed and no path is claimed. Import the account's complete public "
            "output descriptor into a wallet that reads descriptors, or supply "
            "its account-level extended public key.")
    if result.get('dispatch_reason') == 'depth-3-nonhardened':
        why = ("Depth 3 but the child-number is not hardened, so this is not a "
               "BIP44, BIP49, BIP84, or BIP86 account key: ")
    else:
        why = ("Depth %s: neither a standard depth-3 account key nor a depth-0 "
               "root, so " % result.get('depth'))
    return _wrap(
        why + "no address is listed and no path is claimed. Import the account's "
        "complete public output descriptor into a wallet that reads descriptors, "
        "or supply an account-level key together with its policy and path.")


# ─────────────────────────────────────────────
# BIP380 output-descriptor checksum
# ─────────────────────────────────────────────
#
# Verbatim the canonical Bitcoin Core algorithm, anchored to the official
# `raw(deadbeef)#89f8spxm` vector in the self-test. Ported from the Bitcoin
# Witness appliance so a descriptor xpubverify prints re-imports byte-for-byte
# into the same wallets the appliance targets. Pure stdlib.

_DESC_INPUT_CHARSET = (
    "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
    "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
)
_DESC_CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_DESC_GENERATOR = [0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd]


def _descsum_polymod(symbols):
    chk = 1
    for value in symbols:
        top = chk >> 35
        chk = (chk & 0x7ffffffff) << 5 ^ value
        for i in range(5):
            chk ^= _DESC_GENERATOR[i] if ((top >> i) & 1) else 0
    return chk


def descriptor_checksum(descriptor_body):
    """Return the 8-char BIP380 checksum for a descriptor body (no trailing '#')."""
    symbols, groups = [], []
    for c in descriptor_body:
        v = _DESC_INPUT_CHARSET.find(c)
        if v < 0:
            raise ValueError(f"character {c!r} not in descriptor charset")
        symbols.append(v & 31)
        groups.append(v >> 5)
        if len(groups) == 3:
            symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if len(groups) == 1:
        symbols.append(groups[0])
    elif len(groups) == 2:
        symbols.append(groups[0] * 3 + groups[1])
    symbols += [0] * 8
    checksum = _descsum_polymod(symbols) ^ 1
    return "".join(_DESC_CHECKSUM_CHARSET[(checksum >> (5 * (7 - i))) & 31]
                   for i in range(8))


def descriptor_checksum_ok(desc_with_sum):
    """True iff '<body>#<8-char-sum>' carries a valid BIP380 checksum."""
    if "#" not in desc_with_sum:
        return False
    body, _, sum_part = desc_with_sum.rpartition("#")
    if len(sum_part) != 8 or any(c not in _DESC_CHECKSUM_CHARSET for c in sum_part):
        return False
    try:
        return descriptor_checksum(body) == sum_part
    except ValueError:
        return False


def _to_plain_xpub_from_info(info):
    """The plain mainnet xpub (0x0488b21e) form of a decoded key, byte-identical
    in depth / parent-fp / child-index / chaincode / pubkey. BIP380 descriptors
    carry the plain form: a SLIP-0132 prefix inside a descriptor is redundant
    and non-standard (Bitcoin Core rejects it)."""
    payload = (b"\x04\x88\xb2\x1e" + bytes([info['depth']]) + info['parent_fingerprint']
               + struct.pack('>I', info['child_index']) + info['chain_code'] + info['pubkey'])
    return base58_encode(payload + sha256(sha256(payload))[:4])


# address_type -> (descriptor-function prefix, suffix)
_DESC_WRAP = {
    'p2pkh':       ('pkh(', ')'),
    'p2sh-p2wpkh': ('sh(wpkh(', '))'),
    'p2wpkh':      ('wpkh(', ')'),
    'p2tr':        ('tr(', ')'),
}


def _template_descriptors(address_type, plain_xpub):
    """(receive, change) complete checksummed BIP380 descriptors for one
    template over the plain-xpub form of the key. No key origin (the report
    claims no path for the key, and a descriptor with a fabricated origin would
    state one). Receive is /0/*, change is /1/*. Re-importable for watch-only use
    into Sparrow / Bitcoin Core / Specter, where each descriptor's own addresses
    cross-check against the ones printed alongside it."""
    open_, close_ = _DESC_WRAP[address_type]
    out = []
    for branch in (0, 1):
        body = f"{open_}{plain_xpub}/{branch}/*{close_}"
        out.append(f"{body}#{descriptor_checksum(body)}")
    return out[0], out[1]


# ─────────────────────────────────────────────
# demo verification report (--report)
# ─────────────────────────────────────────────
#
# A human-readable report that demonstrates the Bitcoin Witness Confidence
# Report format, produced by this free watch-only tool. It is deterministic
# (no clock, no randomness): re-running the identical command reproduces the
# bytes and the self-hash exactly, which is the property it exists to teach.
#
# It is a demo and it says so, at the top and again beside the hash. It is not
# the appliance's Confidence Report: not produced air-gapped, not GPG-signed.
# The self-hash is a self-checksum (re-run and compare), not a signature. Every
# path through render_demo_report() carries these statements, and the test suite
# asserts they are present and that the report claims no assurance it lacks.

_DEMO_BANNER = "*** DEMO REPORT: NOT AIR-GAPPED, NOT GPG-SIGNED ***"
_HDR_W = 25  # header-grid label column width (matches the appliance report's label column)


# SLIP-0132 registered private version bytes, all ten. Mirrors the public
# VERSION_TABLE above, used only to give a pasted private key a diagnostic that
# names it, never to process one. xpubverify performs no private-key operation
# of any kind, so nothing downstream may ever read this map for anything else.
_SLIP132_PRIVATE_VERSIONS = {
    # mainnet
    '0488ade4': 'xprv',   # P2PKH or P2SH
    '049d7878': 'yprv',   # P2WPKH in P2SH
    '0295b005': 'Yprv',   # multisig P2WSH in P2SH
    '04b2430c': 'zprv',   # P2WPKH
    '02aa7a99': 'Zprv',   # multisig P2WSH
    # testnet
    '04358394': 'tprv',   # P2PKH or P2SH
    '044a4e28': 'uprv',   # P2WPKH in P2SH
    '024285b5': 'Uprv',   # multisig P2WSH in P2SH
    '045f18bc': 'vprv',   # P2WPKH
    '02575048': 'Vprv',   # multisig P2WSH
}


# ── Report copy per dispatch class. Mirrors the Bitcoin Witness appliance
# report block for block: the same explainer, multisig note, Scope, BEFORE
# USING, descriptor intro
# and re-verify steps. They are constants, not a shared import, because this
# tool is one standalone file. They are kept in step with the appliance's report
# copy, minus the product divergences: the DEMO banner and
# caveat, the Device / Air-Gap / Date lines, the address counts, and the
# multisig pointer, which here names a wallet that reads the descriptor (this
# tool parses none) where the appliance names its own multisig mode.
_R_4A_EXPLAINER = [
    "  This key does not record its script type, so four standard templates",
    "  are shown. For a conventional single-sig wallet, one template will",
    "  usually be the policy the wallet watches. An xpub alone cannot prove",
    "  which one.",
    "",
    "  Each heading names a template and the standard path for that template,",
    "  with the account number read from this key. None of them is a claim",
    "  about this key's original derivation path. A wallet can deliberately",
    "  use the same key material under more than one policy.",
]
_R_MULTISIG_NOTE = [
    "  A multi-signature cosigner key can look exactly like this one. If",
    "  that is what you pasted, none of the four templates applies and its",
    "  addresses depend on the other cosigners. Verify it in a wallet that",
    "  reads the complete descriptor or cosigner file, since this tool",
    "  reads bare keys only.",
]
# The operator-chosen route (--taproot, one template) shows one template, so its
# multisig note and Scope block say so instead of "four".
_R_MULTISIG_NOTE_ONE = [
    "  A multi-signature cosigner key can look exactly like this one. If",
    "  that is what you pasted, the operator-chosen template does not apply",
    "  and its addresses depend on the other cosigners. Verify it in a wallet",
    "  that reads the complete descriptor or cosigner file, since this tool",
    "  reads bare keys only.",
]
_R_OC_SCOPE = [
    "  Scope: this one-template view shows the operator-chosen template only.",
    "  It does not determine which template the wallet uses, multisig policy,",
    "  nonstandard derivation paths, account discovery, or the original",
    "  wallet's gap limit. It covers this key's receive (/0/i) and change",
    "  (/1/i) chains only, for the addresses shown.",
]
# The operator-chosen route's status line and address note (mirrors the appliance).
_R_OC_STATUS = "  TEMPLATE STATUS: OPERATOR-SELECTED, NOT DETERMINED FROM THIS KEY"
_R_OC_ADDRESS_NOTE = [
    "  These are mathematically valid addresses derived under the selected",
    "  template. They are not evidence that the originating wallet watches",
    "  this template. Do not use them to receive funds until the complete",
    "  address has been confirmed on that wallet.",
]
_R_4A_SCOPE = [
    "  Scope: this four-template view is intended for conventional single-key",
    "  accounts. It does not determine multisig policy, nonstandard",
    "  derivation paths, other script types beyond the four shown, account",
    "  discovery, or the original wallet's gap limit. It covers this key's",
    "  receive (/0/i) and change (/1/i) chains only, for the addresses shown.",
    "  Other account numbers are not covered.",
]
_R_4A_BEFORE_USING = [
    "  BEFORE USING AN ADDRESS: do not hand one out as a receiving address",
    "  until you have resolved the template. If these came from your own",
    "  single-key account xpub and you hold the matching private keys, the",
    "  coins at them remain spendable. Your current wallet may not discover",
    "  them automatically, and a hardware signer may refuse to sign for an",
    "  address whose script type or path does not match the policy it was set",
    "  up with.",
]
_R_4A_DESC_INTRO = [
    "  Two complete descriptors per template above, one for the receive",
    "  chain (/0/*) and one for the change chain (/1/*), each with its own",
    "  checksum. A checksum covers the exact text before it, so a receive",
    "  descriptor cannot be edited into a change descriptor and keep its",
    "  checksum. Import only the pair whose template you resolved. No key",
    "  origin is included, because this report claims no path for the key.",
    "  Verify each checksum before you import. If the multi-signature note",
    "  above applies to your key, importing any of these single-key",
    "  descriptors produces a watch-only wallet that will not discover the",
    "  multisig wallet's transactions. It may appear empty rather than show",
    "  an error.",
]
_R_4A_REVERIFY = [
    "  None of these steps needs a network or an address lookup.",
    "    1. Best: use the public output descriptor your wallet exported. It",
    "       states the script policy outright. Bitcoin Core prints descriptors",
    "       with 'listdescriptors'. Its 'private' option defaults to false,",
    "       which is the public form you want.",
    "    2. If no descriptor is available: on an air-gapped verifier that",
    "       holds the seed, derive the candidate parent for each template",
    "       above. Compare its fingerprint with this key's Parent Fingerprint,",
    "       then derive the account child number recorded in this key and",
    "       confirm that the resulting extended public key equals the one in",
    "       this report. A match identifies a tested standard template for",
    "       this account. It does not prove that no nonstandard path exists.",
    "    3. After the policy is resolved, import the matching pair of complete",
    "       descriptors into a watch-only wallet that supports their script",
    "       type, and confirm its Receive #0 matches the address shown here.",
    "    4. Recompute this report's SHA-256 and confirm it matches. This",
    "       confirms that the report body has not changed since the hash was",
    "       made. By itself, it does not identify who made the report or",
    "       establish the key's path, policy, history, or balance.",
]
# The demo's own hash sentence (product divergence: this tool's report is a
# deterministic demo with a self-checksum, the appliance's is an air-gapped,
# optionally GPG-signed record).
_R_DEMO_HASH_NOTE = [
    "       This report is deterministic: re-running the identical command",
    "       reproduces every byte above the hash and the hash itself. The hash",
    "       is a self-checksum, not a signature.",
]
_R_4C_PURPOSE = (
    "this is a root-level extended public key. It is not sufficient by itself "
    "to verify a standard Bitcoin account. Export the account's public output "
    "descriptor, or its account-level public key together with its verified "
    "policy and path. Nothing here can spend.")
_R_4C_BODY = [
    "  This is a depth-0 BIP32 root extended public key: the root node's",
    "  public key together with its chain code.",
    "  It is not a standard BIP44, BIP49, BIP84, or BIP86 account key.",
    "",
    "  No standard account address set can be derived from this key alone.",
    "  Each standard account path begins with hardened derivation, for",
    "  example m/84'/0'/0'. Hardened derivation requires private key",
    "  material, which an xpub does not carry, so this root xpub cannot derive",
    "  it.",
    "",
    "  No receiving or change addresses are printed. Printing the key's",
    "  non-hardened direct children would risk presenting valid-looking",
    "  addresses from a nonstandard branch as the addresses your wallet",
    "  watches.",
    "",
    "  Some wallet formats do watch direct non-hardened descendants of their",
    "  own root, such as m/0/i and m/1/i, and some derive accounts beneath it",
    "  first. This report cannot tell which yours does, and cannot infer a",
    "  script policy from a root xpub. Check against the wallet that produced",
    "  this key.",
    "",
    "  A multi-signature cosigner key can also produce a key of this shape.",
    "  If the key is a cosigner, its addresses depend on the other cosigners",
    "  and the wallet policy. Verify it in a wallet that reads the complete",
    "  descriptor or cosigner file, since this tool reads bare keys only.",
    "",
    "  If you meant to supply an account key: in Bitcoin Core, 'listdescriptors'",
    "  shows the descriptor policy to export, and 'gethdkeys' lists HD keys",
    "  and the descriptors that use them. Neither the root key nor 'gethdkeys'",
    "  is a substitute for the specific complete descriptor you want to verify.",
]
_R_4C_REVERIFY = [
    "    1. Export the complete public output descriptor for the account you",
    "       want to verify. A descriptor states the script policy, the key",
    "       expression, and its receive/change derivation pattern.",
    "    2. If your wallet exports only an account-level xpub, record its",
    "       claimed script policy and path alongside it. Do not use a root xpub",
    "       as a substitute for a standard account xpub.",
    "    3. Import the complete descriptor into an offline watch-only verifier",
    "       that supports its policy, and compare complete receive and change",
    "       addresses against the hardware wallet.",
    "    4. Recompute this report's SHA-256 and confirm it matches. This",
    "       confirms that the report body has not changed since the hash was",
    "       made. By itself, it does not identify who made the report.",
]
_R_4E_REQUEST = [
    "  To verify a specific account, import its complete public output",
    "  descriptor into a wallet that reads descriptors (this tool accepts",
    "  none), or supply an account-level extended public key together with",
    "  its policy and path. If this is a multi-signature cosigner key (a bare",
    "  BIP48 cosigner is a depth-4 key and lands here), its addresses depend",
    "  on the other cosigners: verify it in a wallet that reads the complete",
    "  descriptor or cosigner set, since this tool reads bare keys only.",
]
# Descriptor-line labels per template (the OUTPUT DESCRIPTORS block).
_R_SHORT = {
    'p2wpkh':      "Native SegWit",
    'p2pkh':       "Legacy",
    'p2sh-p2wpkh': "Nested SegWit",
    'p2tr':        "Taproot",
}
# Declared-policy copy per SLIP-0132 prefix: (encoding words, script code, purpose).
_R_DECLARED = {
    'p2wpkh':      ("Native SegWit P2WPKH", "P2WPKH", 84),
    'p2sh-p2wpkh': ("Nested SegWit P2SH-P2WPKH", "P2SH-P2WPKH", 49),
}
# The IMPORTANT + PRIVACY footer (mirrors the appliance verbatim). The PRIVACY
# sentence has a no-address variant for the renders that print no address.
_R_FOOTER_TOP = [
    "  IMPORTANT: This report contains zero seed or other secret material.",
    "  Store alongside your seed backup. Hand to your estate attorney.",
    "  Include in your inheritance package.",
    "",
]
_R_PRIVACY_ACCOUNT = [
    "  PRIVACY: The extended public keys and addresses above cannot spend,",
    "  but they reveal every past transaction and every future address of",
    "  this account to anyone who holds them. Treat this report as",
    "  financially sensitive, and share it only with people you intend to",
    "  have that visibility.",
]


def _r_privacy_no_address(depth):
    # A key reveals what it can derive, its non-hardened descendants. A root cannot
    # derive the standard account branches behind hardened path components, so the
    # earlier "of this wallet" wording overclaimed (mirrors the appliance).
    if depth == 0:
        return [
            "  PRIVACY: This root extended public key cannot spend. It reveals the",
            "  non-hardened descendants derivable from it, but it cannot derive",
            "  standard account branches behind hardened path components. Treat it",
            "  as financially sensitive and share it only with people you intend to",
            "  have that visibility.",
        ]
    return [
        "  PRIVACY: The extended public key above cannot spend, but it reveals",
        "  every past transaction and every future address derivable from it",
        "  (its non-hardened descendants) to anyone who holds it. Treat this",
        "  report as financially sensitive, and share it only with people you",
        "  intend to have that visibility.",
    ]


def _r_addr_lines(template):
    out = []
    for i, a in enumerate(template['receive']):
        out.append(f"    Receive  #{i}:  {a}")
    for i, a in enumerate(template['change']):
        out.append(f"    Change   #{i}:  {a}")
    return out


def _r_desc_pair(template):
    """The two labelled descriptor lines of one template, receive (/0/*) and
    change (/1/*), each carrying its own checksum (mirrors the appliance)."""
    short = _R_SHORT[template['address_type']]
    return [f"  {short + ' receive:':<24}{template['descriptor_receive']}",
            f"  {short + ' change:':<24}{template['descriptor_change']}"]


def _r_child_label(child_index, hardened):
    n = child_index & 0x7fffffff
    return f"{n}' (hardened)" if hardened else f"{n} (not hardened)"


def _hdr(label, value):
    """One aligned 'Label:            value' header-grid row (appliance-report alignment)."""
    return f"{(label + ':'):<{_HDR_W}}{value}"


def render_demo_report(result):
    """Render the demo watch-only verification report, mirroring the Bitcoin
    Witness appliance Confidence Report ("Extended Public Key Verification"
    type) block for block, per dispatch class: the four candidate templates for
    a bare account xpub, the one declared template for a ypub / zpub, the one
    operator-chosen template under --taproot, and no address at all for a root
    or an unexpected depth (the metadata and a request instead). The aligned
    header grid, the depth-aware fingerprint header, the OUTPUT DESCRIPTORS
    block and the IMPORTANT + PRIVACY disclaimers match the appliance.

    It stays a demo and says so (banner top and foot): not air-gapped, not
    GPG-signed, and the Report SHA-256 is a self-checksum (re-run and compare),
    not a signature. It is deterministic (no clock, no randomness): re-running
    the identical command reproduces the bytes and the self-hash exactly, which
    is this demo's whole re-verify story (so the header grid carries no real
    timestamp)."""
    dispatch = result['dispatch']
    templates = result['templates']
    version_name = result['version_name']
    depth = result['depth']
    hardened = result['child_hardened']
    is_account = (depth == 3 and hardened)
    key_fp = result['key_fingerprint'].upper()
    parent_fp = result['parent_fingerprint'].upper()
    declared = result.get('declared_address_type')
    acct = result.get('account_index')

    L = []
    # Box header (mirrors the appliance report).
    L.append("╭" + "─" * 62 + "╮")
    L.append("         BITCOIN WITNESS — VERIFICATION CONFIDENCE REPORT")
    L.append("╰" + "─" * 62 + "╯")
    L.append("")
    # demo honesty banner + caveat (top).
    L.append(_DEMO_BANNER)
    L.append("  This demonstrates the Bitcoin Witness Confidence Report format,")
    L.append("  produced by the free, watch-only xpubverify tool. It proves only")
    L.append("  that any addresses below derive from the extended public key")
    L.append("  shown, not where that key came from, and nothing about funds.")
    L.append("  It is not air-gapped and not GPG-signed. The Report SHA-256 at the")
    L.append("  foot is a self-checksum (re-run and compare), not a signature. For")
    L.append("  a real air-gapped, GPG-signed Confidence Report, use the Bitcoin")
    L.append("  Witness appliance: https://bitcoinwitness.org")
    L.append("")
    # Header grid (aligned, deterministic values, no clock).
    L.append(_hdr("Date", "(deterministic demo, no timestamp, the appliance stamps a real UTC time)"))
    L.append(_hdr("Device", "xpubverify (free watch-only tool)"))
    L.append(_hdr("Bitcoin Witness Version", f"xpubverify v{XPUBVERIFY_VERSION}"))
    L.append(_hdr("Network", "Bitcoin mainnet"))
    L.append(_hdr("Air-Gap Status", "DEMO (online-capable free tool, not the air-gapped appliance)"))
    L.append("")
    L.append(_hdr("VERIFICATION TYPE", "Extended Public Key Verification"))
    L.append("─" * 66)
    L.append("")

    # ── per-class pieces: the purpose line, the DERIVATION RESULTS body, the
    # key row, the descriptor lines and the re-verify steps.
    key_row = f"  {version_name} (as supplied):"
    desc_lines = []
    body = []
    reverify = list(_R_4A_REVERIFY)
    has_addresses = False
    if dispatch == DISPATCH_FOUR_CANDIDATES:
        purpose = ("this key alone does not say which script template its wallet "
                   "uses, so this report shows four candidates and resolves none. "
                   "Resolve the template first, then import the matching complete "
                   "public descriptor to watch that account. Nothing here can spend.")
        body += _R_4A_EXPLAINER + [""] + _R_MULTISIG_NOTE + [""]
        body += _R_4A_SCOPE + [""] + _R_4A_BEFORE_USING
        for t in templates:
            body += ["", f"  {t['label']}, {t['bip']}, {t['path']}"]
            body += _r_addr_lines(t)
            has_addresses = True
        desc_lines += _R_4A_DESC_INTRO
        for t in templates:
            desc_lines += [""] + _r_desc_pair(t)
    elif dispatch == DISPATCH_DECLARED_POLICY and templates:
        t = templates[0]
        words, code, purpose_n = _R_DECLARED[t['address_type']]
        acct_txt = "account-%d" % acct if isinstance(acct, int) else "account"
        purpose = (f"this key's \"{version_name}\" prefix declares one script template, so "
                   f"this report shows that one address set. The prefix is a "
                   f"declaration by whatever serialised the key, not proof of its "
                   f"derivation history. Compare the addresses against the wallet "
                   f"that produced this key. Nothing here can spend.")
        body += _wrap(
            f"This key begins \"{version_name}\". Under the SLIP-0132 convention that "
            f"declares an intended {words} address encoding, so one address set is "
            f"shown. The prefix is a declaration by whatever serialised this key, not "
            f"a cryptographic proof of its derivation history. Compare the complete "
            f"addresses below against the wallet that produced this key.", 72, "  ")
        body += ["", f"  {t['label']}, {t['bip']} convention"]
        body += _r_addr_lines(t)
        has_addresses = True
        body += [""] + _wrap(
            f"Template used for this report: {t['path']}. This key's depth and "
            f"hardened child number are consistent with an {acct_txt} key at that "
            f"standard path. The {version_name} version bytes signal the {code} address "
            f"encoding, but do not encode purpose {purpose_n}', coin type 0', or prove "
            f"that this was the path used when the key was created.", 72, "    ")
        key_row = f"  {version_name} (as supplied, interpreted here as {code}):"
        desc_lines += _wrap(
            "The two complete descriptors for the template above, one for the receive "
            "chain (/0/*) and one for the change chain (/1/*), each with its own "
            "checksum. No key origin is included: the path above is the template's "
            "convention, not a claim about this key's derivation. Verify each "
            "checksum before you import.", 72, "  ")
        desc_lines += [""] + _r_desc_pair(t)
    elif dispatch == DISPATCH_OPERATOR_CHOSEN and templates:
        t = templates[0]
        purpose = ("this key alone does not say which script template its wallet "
                   "uses. The operator selected one template for this report, so "
                   "one address set is shown under it. That selection is a label on "
                   "this report, not a claim about the key. Nothing here can spend.")
        body += _wrap(
            f"This key does not record its script type. The operator selected the "
            f"{t['label']} template for this report, so one address set is shown "
            f"under it. This is the operator's choice, not a claim about the key: a "
            f"wallet that uses a different template will not show these addresses. "
            f"Compare the complete addresses below against the wallet that produced "
            f"this key.", 72, "  ")
        # Every required block sits before the address list it qualifies, in the
        # one-template wording. The status line and the address note make the
        # selection unmissable (mirrors the appliance).
        body += ["", _R_OC_STATUS]
        body += [""] + _R_MULTISIG_NOTE_ONE
        body += [""] + _R_OC_SCOPE
        body += [""] + _R_4A_BEFORE_USING
        body += [""] + _R_OC_ADDRESS_NOTE
        body += ["", f"  {t['label']}, {t['bip']}, {t['path']}  (operator-chosen)"]
        body += _r_addr_lines(t)
        has_addresses = True
        desc_lines += _wrap(
            "The two complete descriptors for the operator-chosen template above, one "
            "for the receive chain (/0/*) and one for the change chain (/1/*), each "
            "with its own checksum. No key origin is included, because this report "
            "claims no path for the key. Verify each checksum before you import.", 72, "  ")
        desc_lines += [""] + _r_desc_pair(t)
    elif dispatch == DISPATCH_ROOT:
        purpose = _R_4C_PURPOSE
        body += _R_4C_BODY
        if declared in _R_DECLARED:
            body += [""] + _wrap(
                f"The {version_name} prefix declares a {_R_DECLARED[declared][1]} "
                f"address encoding under SLIP-0132. That is a hint about intended use, "
                f"not applied here: no address is derived from a root key.", 72, "  ")
        reverify = list(_R_4C_REVERIFY)
    else:
        purpose = (f"this is a depth-{depth} extended public key. It is neither a "
                   f"standard account key nor a root, so this report derives no "
                   f"addresses from it. Supply the account's complete public output "
                   f"descriptor, or its account-level public key with its verified "
                   f"policy and path. Nothing here can spend.")
        if result.get('dispatch_reason') == 'depth-3-nonhardened':
            body += [
                "  This key is depth 3 but the final child is not hardened, so this is not",
                "  a BIP44, BIP49, BIP84, or BIP86 account key. This report cannot tell",
                "  what it denotes, and derives no addresses from it.",
            ]
        else:
            body += [
                f"  This is a depth-{depth} extended public key. It is neither a standard",
                "  depth-3 account key nor a depth-0 root, so this report cannot tell",
                "  what it denotes, and derives no addresses from it.",
            ]
        body += [
            "",
            f"  Depth:              {depth}",
            f"  Parent Fingerprint: {parent_fp}",
            f"  Child number:       {_r_child_label(result['child_index'], hardened)}",
        ]
        if declared in _R_DECLARED:
            body += [f"  Declared encoding:  {_R_DECLARED[declared][1]} (SLIP-0132 "
                     f"{version_name} prefix, a hint, not applied)"]
        body += [""] + _R_4E_REQUEST
        reverify = list(_R_4C_REVERIFY)

    # What this is for (wrapped at the appliance's column).
    for i, ln in enumerate(_wrap(purpose, 52)):
        L.append(_hdr("What this is for", ln) if i == 0 else " " * _HDR_W + ln)
    L.append("")
    # Fingerprint header: Master for a root (with its gloss), Account Key + Parent
    # for a depth-3 hardened account key, neither for a non-account key.
    if depth == 0:
        L.append(_hdr("Master Fingerprint", key_fp))
        L.append("  (The BIP32 fingerprint computed from this depth-0 public key. For a")
        L.append("   root key this is the wallet's master fingerprint.)")
        L.append("")
    elif is_account:
        L.append(_hdr("Account Key Fingerprint", key_fp))
        L.append("")
        L.append(_hdr("Parent Fingerprint", parent_fp))
        L.append("")
    # DERIVATION RESULTS
    L.append("DERIVATION RESULTS")
    L.append("─" * 66)
    L.append("")
    L += body
    # EXTENDED PUBLIC KEYS
    L.append("")
    L.append("EXTENDED PUBLIC KEYS")
    L.append("─" * 66)
    L.append("")
    L.append(key_row)
    L.append(f"    {result['source_extended_key']}")
    L.append("")
    # OUTPUT DESCRIPTORS (none for a render that derives nothing)
    if desc_lines:
        L.append("OUTPUT DESCRIPTORS  (receive /0/* and change /1/*, separate checksums)")
        L.append("─" * 66)
        L.append("")
        L += desc_lines
        L.append("")
    # IMPORTANT + PRIVACY block (mirrors the appliance report verbatim).
    L.append("═" * 68)
    L += _R_FOOTER_TOP
    L += _R_PRIVACY_ACCOUNT if has_addresses else _r_privacy_no_address(depth)
    L.append("═" * 68)
    L.append("")
    # HOW TO RE-VERIFY: the design's steps per class, then the demo's own hash note.
    L.append("  HOW TO RE-VERIFY:")
    L += reverify
    L += _R_DEMO_HASH_NOTE
    L.append("")
    L.append("  Independently verified on [ verifier signs and dates here ]. Trust the math.")
    L.append("")
    L.append("  " + _DEMO_BANNER)
    body_text = "\n".join(L) + "\n"
    digest = sha256(body_text.encode("utf-8")).hex()
    return body_text + f"Report SHA-256: {digest}"


# ─────────────────────────────────────────────
# Self-test (embedded vectors)
# ─────────────────────────────────────────────
#
# Test Vector 1 comes from the canonical BIP39 12-word
# "abandon abandon ... about" (no passphrase). Extended public keys at
# m/44'/0'/0', m/49'/0'/0', m/84'/0'/0', m/86'/0'/0'. The first three
# receive addresses are published for BIP44 / BIP49 / BIP84 and the
# first BIP86 address matches the canonical Taproot vector.

_TV1_XPUB = ("xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5W"
             "SWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj")
_TV1_YPUB = ("ypub6Ww3ibxVfGzLrAH1PNcjyAWenMTbbAosGNB6VvmSEgytSER9azLDW"
             "CxoJwW7Ke7icmizBMXrzBx9979FfaHxHcrArf3zbeJJJUZPf663zsP")
_TV1_ZPUB = ("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3"
             "EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs")
_TV1_BIP86_XPUB = ("xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxar"
                   "j2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj"
                   "92pReUsQ")

_TV1_BIP84_RECEIVE = [
    "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
    "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g",
    "bc1qp59yckz4ae5c4efgw2s5wfyvrz0ala7rgvuz8z",
]
_TV1_BIP44_RECEIVE = [
    "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
    "1Ak8PffB2meyfYnbXZR9EGfLfFZVpzJvQP",
    "1MNF5RSaabFwcbtJirJwKnDytsXXEsVsNb",
]
_TV1_BIP49_RECEIVE_0 = "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"
_TV1_BIP86_RECEIVE_0 = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"

# BIP32 Vector 1 master xpub. Used to confirm the decoder handles the
# "depth-0, empty parent fingerprint" corner correctly.
_BIP32_TV1_MASTER_XPUB = (
    "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2g"
    "Z29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
)


def _self_test():
    """Run the embedded test vectors. Returns 0 on all-green, 1 otherwise."""
    print("xpubverify.py v" + XPUBVERIFY_VERSION + ", self-test")
    print("-" * 55)

    failures = 0

    def _check(label, got, expected):
        nonlocal failures
        if got == expected:
            print(f"  [PASS] {label}")
        else:
            failures += 1
            print(f"  [FAIL] {label}")
            print(f"         expected: {expected!r}")
            print(f"         got:      {got!r}")

    def _check_raises(label, fn):
        nonlocal failures
        try:
            fn()
        except ValueError:
            print(f"  [PASS] {label}")
            return
        except Exception as e:
            failures += 1
            print(f"  [FAIL] {label}: expected ValueError, got {type(e).__name__}: {e}")
            return
        failures += 1
        print(f"  [FAIL] {label}: expected ValueError, no exception raised")

    # TV1 zpub → one declared template, BIP84 native SegWit, at the template's
    # standard path for the account index read from the key (0').
    z = derive_addresses(_TV1_ZPUB, receive_count=3, change_count=1)
    _check("TV1 zpub schema_version", z['schema_version'], 2)
    _check("TV1 zpub version_name", z['version_name'], 'zpub')
    _check("TV1 zpub dispatch", z['dispatch'], DISPATCH_DECLARED_POLICY)
    _check("TV1 zpub one template", len(z['templates']), 1)
    _check("TV1 zpub template address_type", z['templates'][0]['address_type'], 'p2wpkh')
    _check("TV1 BIP84 receive[0..2]", z['templates'][0]['receive'], _TV1_BIP84_RECEIVE)
    # Schema-field assertions.
    _check("TV1 zpub source_extended_key", z['source_extended_key'], _TV1_ZPUB)
    _check("TV1 zpub derivation_path (template path)", z['derivation_path'], "m/84'/0'/0'")
    _check("TV1 zpub account_index read from the key", z['account_index'], 0)
    _check("TV1 zpub key_fingerprint", z['key_fingerprint'], 'fd13aac9')
    _check("TV1 zpub: no flat receive key", 'receive' in z, False)

    # TV1 xpub → four candidate templates in order 84 / 44 / 49 / 86, no path
    # claimed for the key, and the Legacy candidate carries the BIP44 vector.
    x = derive_addresses(_TV1_XPUB, receive_count=3, change_count=1)
    _check("TV1 xpub dispatch", x['dispatch'], DISPATCH_FOUR_CANDIDATES)
    _check("TV1 xpub four templates in order",
           [t['address_type'] for t in x['templates']],
           ['p2wpkh', 'p2pkh', 'p2sh-p2wpkh', 'p2tr'])
    _check("TV1 xpub claims no path", x['derivation_path'], "")
    _check("TV1 xpub template paths at account 0",
           [t['path'] for t in x['templates']],
           ["m/84'/0'/0'", "m/44'/0'/0'", "m/49'/0'/0'", "m/86'/0'/0'"])
    _check("TV1 BIP44 receive[0..2]", x['templates'][1]['receive'], _TV1_BIP44_RECEIVE)
    _check("TV1 xpub every descriptor checksum valid",
           all(descriptor_checksum_ok(t['descriptor_receive'])
               and descriptor_checksum_ok(t['descriptor_change'])
               for t in x['templates']), True)

    # TV1 ypub → one declared template, BIP49 nested SegWit
    y = derive_addresses(_TV1_YPUB, receive_count=1, change_count=1)
    _check("TV1 ypub dispatch", y['dispatch'], DISPATCH_DECLARED_POLICY)
    _check("TV1 ypub template address_type", y['templates'][0]['address_type'], 'p2sh-p2wpkh')
    _check("TV1 BIP49 receive[0]", y['templates'][0]['receive'][0], _TV1_BIP49_RECEIVE_0)
    _check("TV1 ypub derivation_path (template path)", y['derivation_path'], "m/49'/0'/0'")

    # TV1 xpub + --taproot → one operator-chosen template, BIP86 P2TR
    t = derive_addresses(_TV1_BIP86_XPUB, receive_count=1, change_count=1,
                         taproot=True)
    _check("TV1 BIP86 dispatch", t['dispatch'], DISPATCH_OPERATOR_CHOSEN)
    _check("TV1 BIP86 template selection", t['templates'][0]['selection'], 'operator-chosen')
    _check("TV1 BIP86 receive[0]", t['templates'][0]['receive'][0], _TV1_BIP86_RECEIVE_0)
    _check("TV1 BIP86 derivation_path (template path)", t['derivation_path'], "m/86'/0'/0'")
    # The same xpub without --taproot: four candidates, Taproot candidate identical.
    four = derive_addresses(_TV1_BIP86_XPUB, receive_count=1, change_count=1)
    _check("TV1 BIP86 xpub without --taproot: four candidates", four['dispatch'],
           DISPATCH_FOUR_CANDIDATES)
    _check("TV1 BIP86 Taproot candidate == operator-chosen set",
           four['templates'][3]['receive'], t['templates'][0]['receive'])

    # Refuse-and-request classes derive nothing.
    m = derive_addresses(_BIP32_TV1_MASTER_XPUB, receive_count=1, change_count=1)
    _check("depth-0 root: dispatch", m['dispatch'], DISPATCH_ROOT)
    _check("depth-0 root: no template", m['templates'], [])
    _check("depth-0 root: no path claimed", m['derivation_path'], "")
    _check_raises("--taproot on a root refused (nothing to select)",
                  lambda: derive_addresses(_BIP32_TV1_MASTER_XPUB, taproot=True))
    # A depth-3 key with a non-hardened final child: re-checksum the TV1 zpub
    # payload with child index 0 (its own header disproves an account key).
    _p = base58_decode(_TV1_ZPUB)[:-4]
    _p = _p[:9] + (0).to_bytes(4, 'big') + _p[13:]
    nh3 = base58_encode(_p + sha256(sha256(_p))[:4])
    n = derive_addresses(nh3, receive_count=1, change_count=1)
    _check("depth-3 non-hardened: dispatch", n['dispatch'], DISPATCH_UNEXPECTED_DEPTH)
    _check("depth-3 non-hardened: reason", n['dispatch_reason'], 'depth-3-nonhardened')
    _check("depth-3 non-hardened: no template", n['templates'], [])

    # Mainnet only: a tpub is refused by name, never derived.
    _p = base58_decode(_TV1_XPUB)[:-4]
    _tp = bytes.fromhex('043587cf') + _p[4:]
    tpub = base58_encode(_tp + sha256(sha256(_tp))[:4])
    try:
        derive_addresses(tpub, receive_count=1, change_count=1)
        _tmsg = ''
    except ValueError as e:
        _tmsg = str(e)
    _check("tpub refused and named (mainnet only)",
           _tmsg.startswith('tpub version bytes detected') and 'testnet' in _tmsg, True)

    # A pasted descriptor / cosigner file is recognised (not parsed) so the CLI
    # can refuse it with the pointer before the length guard.
    _check("descriptor shape recognised (single-sig, 130 chars)",
           _looks_like_descriptor_or_cosigner_file("wpkh(%s/0/*)#kj7aqcx6" % _TV1_XPUB), True)
    _check("cosigner file shape recognised (Coldcard lines)",
           _looks_like_descriptor_or_cosigner_file(
               "Name: demo\nPolicy: 2 of 3\nFormat: P2WSH\nDerivation: m/48'/0'/0'/2'\n"
               "AAAAAAAA: %s\n" % _TV1_XPUB), True)
    _check("a bare key is not mistaken for a descriptor",
           _looks_like_descriptor_or_cosigner_file(_TV1_ZPUB), False)

    # BIP32 Vector 1 master, decode without deriving.
    m = decode_extended_pubkey(_BIP32_TV1_MASTER_XPUB)
    _check("BIP32 TV1 master depth", m['depth'], 0)
    _check("BIP32 TV1 master parent_fingerprint",
           m['parent_fingerprint'].hex(), '00000000')
    _check("BIP32 TV1 master child_index", m['child_index'], 0)
    _check("BIP32 TV1 master chain_code length", len(m['chain_code']), 32)
    _check("BIP32 TV1 master pubkey length", len(m['pubkey']), 33)

    # Bad-checksum rejection (flip last char).
    bad_cs = _TV1_ZPUB[:-1] + ('B' if _TV1_ZPUB[-1] != 'B' else 'C')
    _check_raises("rejects checksum-corrupted zpub",
                  lambda: decode_extended_pubkey(bad_cs))

    # xprv rejection (wrong version bytes, first 4 chars "xprv").
    _check_raises(
        "rejects xprv-class version bytes",
        lambda: decode_extended_pubkey(
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        ),
    )

    # Hardened CKDpub rejection.
    z_info = decode_extended_pubkey(_TV1_ZPUB)
    _check_raises(
        "rejects hardened child index",
        lambda: derive_child_pubkey(z_info['pubkey'], z_info['chain_code'],
                                    0x80000000),
    )

    # Invalid Base58 character.
    _check_raises(
        "rejects Base58 input containing '0'",
        lambda: decode_extended_pubkey(_TV1_ZPUB[:-1] + '0'),
    )

    # --taproot with a zpub should be rejected.
    _check_raises(
        "rejects --taproot on a zpub",
        lambda: derive_addresses(_TV1_ZPUB, taproot=True),
    )

    print("-" * 55)
    if failures == 0:
        print("ALL SELF-TEST CHECKS PASSED")
        return 0
    print(f"{failures} SELF-TEST CHECK(S) FAILED")
    return 1


# ─────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────

_USAGE = """\
xpubverify v{version}. Public key in. Addresses out.

Usage:
  python3 xpubverify.py <xpub|ypub|zpub>
  python3 xpubverify.py --json <xpub|ypub|zpub>
  python3 xpubverify.py --report <xpub|ypub|zpub>
  python3 xpubverify.py --receive-count 20 --change-count 10 <zpub>
  python3 xpubverify.py --taproot <xpub-at-m/86'/0'/0'>
  python3 xpubverify.py --self-test

What is derived depends on the key. A depth-3 hardened xpub yields four
candidate templates (BIP84 / BIP44 / BIP49 / BIP86: a plain xpub does not
record its script type, so none is presented as the wallet's). A ypub or
zpub yields the one template its prefix declares. A depth-0 root, or any
other depth, yields no address: the tool says why and asks for the
account's complete descriptor or its account-level key. Bitcoin mainnet
only: a testnet key (tpub / upub / vpub / Upub / Vpub) is refused. An output
descriptor or a multisig cosigner file is recognised and refused, with a
pointer to a wallet that reads it (this tool parses no descriptor).

If the extended public key is not supplied as a positional argument and
stdin is not a terminal, it is read from stdin.

Flags:
  --receive-count N   Receive (branch 0) addresses per template. Default 10.
  --change-count N    Change (branch 1) addresses per template.  Default 5.
  --taproot           Select the BIP86 Taproot template only, as the operator's
                      choice (a label on the output, not a claim about the key).
                      Requires a depth-3 hardened xpub.
  --json              Emit a single JSON object (schema_version 2: the addresses
                      and descriptors live in templates[]).
  --report            Emit a demo watch-only verification report: the template
                      addresses plus BIP380 output descriptors and a deterministic
                      self-hash. It demonstrates the Bitcoin Witness Confidence
                      Report format, it is not air-gapped and not GPG-signed.
  --self-test         Run embedded test vectors and exit.
  --version           Print the tool version and exit.
  --help, -h          Show this help and exit.
"""


def _looks_like_descriptor_or_cosigner_file(s):
    """Recognition only, never parsing: a pasted output descriptor (wpkh(...),
    wsh(sortedmulti(...)), a [fingerprint/path] key origin, a #checksum) or a
    multisig cosigner file (Coldcard 'Policy:' / 'Format:' / 'Derivation:'
    lines, a BSMS record) is not a bare extended key. A bare xpub / ypub / zpub
    is Base58 only: it never contains a bracket, a hash sign or a second line.
    This runs BEFORE the length guard in cli_mode, because a real multisig
    descriptor (~300 chars) or cosigner file would otherwise be refused as
    merely "too long", which would tell the reader nothing about what they
    pasted or where it belongs."""
    t = s.strip()
    if any(c in t for c in '()[]#'):
        return True
    low = t.lower()
    if '\n' in t and any(k in low for k in ('policy:', 'format:', 'derivation:', 'bsms')):
        return True
    return False


_DESCRIPTOR_REFUSAL = (
    "ERROR: that looks like an output descriptor or a multisig cosigner file, "
    "not a bare extended public key.\n"
    "xpubverify reads bare xpub / ypub / zpub keys only and derives nothing "
    "from a descriptor. A descriptor states its own policy, so import it into "
    "a wallet that reads descriptors (Sparrow, Bitcoin Core, Specter) and "
    "compare that wallet's addresses with your signing device. A multisig "
    "wallet's addresses depend on every cosigner, so verify it there with the "
    "complete descriptor or cosigner file, never from one cosigner's key alone."
)


def _parse_value_flag(argv, name):
    """Pop `--name VALUE` from argv if present. Returns (value, remaining_argv)."""
    out = None
    i = 0
    filtered = []
    while i < len(argv):
        if argv[i] == name:
            if i + 1 >= len(argv):
                raise ValueError(f"{name} requires a value")
            out = argv[i + 1]
            i += 2
            continue
        filtered.append(argv[i])
        i += 1
    return out, filtered


def _parse_bool_flag(argv, *names):
    """Pop a bare boolean flag from argv. Returns (present, remaining_argv)."""
    present = False
    filtered = []
    for a in argv:
        if a in names:
            present = True
            continue
        filtered.append(a)
    return present, filtered


def _format_text(result):
    """Human-readable output block for non-JSON CLI mode: the key's metadata,
    the class explanation (single-sourced with the JSON note), then one block
    per template, or no address at all for a refuse class."""
    lines = []
    lines.append("=" * 60)
    lines.append("  xpubverify v" + XPUBVERIFY_VERSION +
                 ", watch-only address derivation")
    lines.append("=" * 60)
    lines.append(f"  Source:             {result['version_name']} ({result['network']})")
    lines.append(f"  Depth:              {result['depth']}")
    lines.append(f"  Parent fingerprint: {result['parent_fingerprint']}")
    lines.append(f"  Key fingerprint:    {result['key_fingerprint']}")
    lines.append(f"  Child number:       "
                 f"{_r_child_label(result['child_index'], result['child_hardened'])}")
    lines.append(f"  Dispatch:           {result['dispatch']}")
    # The same explanation the JSON carries. Without it this block prints a
    # bare depth and child number and claims nothing either way.
    for _n in _dispatch_note(result):
        lines.append("  " + _n)
    lines.append("")
    if not result['templates']:
        lines.append("  No addresses derived.")
        lines.append("")
        return "\n".join(lines)
    for t in result['templates']:
        head = f"  {t['label']}, {t['bip']}"
        if t['path']:
            head += f", {t['path']}"
        if t['selection'] == 'declared':
            head += "  (declared by the prefix, a hint not a proof)"
        elif t['selection'] == 'operator-chosen':
            head += "  (operator-chosen, not a claim about the key)"
        lines.append(head)
        lines.append("  Receive addresses:")
        for i, a in enumerate(t['receive']):
            lines.append(f"    #{i:<3}  {a}")
        lines.append("  Change addresses:")
        for i, a in enumerate(t['change']):
            lines.append(f"    #{i:<3}  {a}")
        lines.append("")
    return "\n".join(lines)


def cli_mode(argv=None):
    """CLI entrypoint. Returns a process exit code."""
    if argv is None:
        argv = list(sys.argv[1:])
    else:
        argv = list(argv)

    if '--help' in argv or '-h' in argv:
        print(_USAGE.format(version=XPUBVERIFY_VERSION))
        return 0

    if '--version' in argv:
        print(XPUBVERIFY_VERSION)
        return 0

    if '--self-test' in argv:
        return _self_test()

    try:
        receive_raw, argv = _parse_value_flag(argv, '--receive-count')
        change_raw, argv = _parse_value_flag(argv, '--change-count')
        json_out, argv = _parse_bool_flag(argv, '--json')
        report_out, argv = _parse_bool_flag(argv, '--report')
        taproot, argv = _parse_bool_flag(argv, '--taproot')
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    if json_out and report_out:
        print("ERROR: choose either --json or --report, not both.",
              file=sys.stderr)
        return 1

    # Reject unrecognised dash-prefixed flags up front.
    for a in argv:
        if a.startswith('--') or (a.startswith('-') and len(a) > 1 and not a[1].isdigit()):
            print(f"ERROR: unrecognised flag {a!r}. Run with --help for usage.",
                  file=sys.stderr)
            return 1

    try:
        receive_count = int(receive_raw) if receive_raw is not None else 10
        change_count = int(change_raw) if change_raw is not None else 5
    except ValueError:
        print("ERROR: --receive-count and --change-count must be integers.",
              file=sys.stderr)
        return 1

    if len(argv) > 1:
        print("ERROR: too many positional arguments. Pass exactly one "
              "extended public key, or pipe it on stdin.", file=sys.stderr)
        return 1

    if argv:
        xpub_string = argv[0].strip()
    elif sys.stdin is not None and not sys.stdin.isatty():
        try:
            # Read a bounded amount: an extended key is ~111 chars, so there is
            # no reason to slurp an unbounded pipe (cat /dev/zero | ...) into
            # RAM. The bound is 4096 rather than the old 202 so that a pasted
            # descriptor (~300 chars) or a Coldcard cosigner file arrives whole
            # enough to be recognised and refused with the pointer below, not
            # truncated into a bare "too long" error.
            xpub_string = sys.stdin.read(4097).strip()
        except UnicodeDecodeError:
            print("ERROR: input is not text. An extended public key is an "
                  "ASCII string (xpub/ypub/zpub…), did you pipe a binary "
                  "file?", file=sys.stderr)
            return 1
    else:
        print("ERROR: no extended public key provided.", file=sys.stderr)
        print("Run 'python3 xpubverify.py --help' for usage.", file=sys.stderr)
        return 1

    if not xpub_string:
        print("ERROR: extended public key string is empty.", file=sys.stderr)
        return 1
    # Recognise a pasted output descriptor or multisig cosigner file BEFORE the
    # length guard: the real inputs of that class are longer than 200 chars, so
    # the guard alone would report "too long" and never say what was pasted or
    # where it belongs. Recognition only: nothing is parsed or derived.
    if _looks_like_descriptor_or_cosigner_file(xpub_string):
        print(_DESCRIPTOR_REFUSAL, file=sys.stderr)
        return 1
    # An extended public key is a fixed ~111-char Base58 string, so reject anything
    # far longer before the (quadratic) Base58 decode, so a huge accidental paste
    # is a fast clean error rather than a multi-second CPU grind.
    if len(xpub_string) > 200:
        print(f"ERROR: input too long for an extended public key "
              f"({'more than 4096' if len(xpub_string) > 4096 else len(xpub_string)} "
              f"chars, expected ~111).", file=sys.stderr)
        return 1

    try:
        result = derive_addresses(
            xpub_string,
            receive_count=receive_count,
            change_count=change_count,
            taproot=taproot,
        )
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    # Force UTF-8 on stdout before emitting: the --report box-drawing characters
    # are outside legacy code pages (e.g. Windows cp1252 on a `> file` redirect
    # before Python 3.15 / PEP 686), and SECURITY.md promises no tracebacks in CLI
    # mode. The hasattr guard matters because the test harness redirects stdout to
    # io.StringIO, which has no reconfigure().
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass
    try:
        if report_out:
            print(render_demo_report(result))
        elif json_out:
            print(json.dumps(result, indent=2))
        else:
            print(_format_text(result))
    except BrokenPipeError:
        # A downstream reader (e.g. `| head`) closed the pipe early. Exit quietly
        # rather than surface a traceback (SECURITY.md: no tracebacks in CLI mode),
        # close stdout so the interpreter's exit-time flush does not re-raise.
        try:
            sys.stdout.close()
        except Exception:
            pass
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(cli_mode())
