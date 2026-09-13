<!--
Thanks for the pull request. Keep the tool standard-library only, watch-only,
and free of network, file-write and code-execution primitives (CONTRIBUTING.md).
Never paste a funded mnemonic or a production extended public key anywhere in
this PR. Use public test vectors (VERIFY.md).
-->

## What this changes

A short description of the change and why it is needed.

## Checklist

- [ ] `python3 xpubverify.py --self-test` passes
- [ ] `python3 test_xpubverify.py` is green (and with `embit` installed, if you have it)
- [ ] Every changed behaviour has a test that would fail without the change
- [ ] Any new address or descriptor output was cross-checked against an independent
      implementation (Sparrow, Bitcoin Core, or a reference BIP32 library)
- [ ] `README.md`, `SECURITY.md`, `VERIFY.md` and `CHANGELOG.md` still match the code,
      including the test-count figures
- [ ] No new imports outside the Python standard library
