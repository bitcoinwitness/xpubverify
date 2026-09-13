---
name: Bug report
about: A reproducible bug that is not a security or verification-correctness issue
title: ''
labels: bug
assignees: ''
---

<!--
Before filing: if this is a security vulnerability, a cryptographic bug, or an
incorrect address-derivation or verification result, do not file it here. Report
it privately per SECURITY.md (email security@bitcoinwitness.org).

Never paste a funded mnemonic or a production extended public key. Use a public
test vector (see VERIFY.md).
-->

**What happened**
A clear description of the bug.

**How to reproduce**
The exact command and input (use a public test-vector extended key, never a funded one):

```
python3 xpubverify.py ...
```

**Expected vs actual output**
- Expected:
- Actual:

**Environment**
- xpubverify version (`python3 xpubverify.py --version`):
- Python version (`python3 --version`):
- OS:

**Anything else**
Logs (with any sensitive data removed) or other context.
