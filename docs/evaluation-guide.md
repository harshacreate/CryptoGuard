# Validating encrypted file metadata

Can malformed encrypted files be rejected before expensive password-based key derivation?

## Run the check

Use the repository's setup instructions to install its dependencies, then run from the repository root.

```sh
python -m pytest tests/test_portfolio_upgrade.py tests/test_cryptoguard.py -q
```

## Read the result

The new regression test changes the declared plaintext size and confirms that validation rejects it before deriving a key. Existing round-trip, tampering, fixed-vector, and legacy-file tests check compatibility. AES-GCM adds a 16-byte authentication tag, so ciphertext size must equal plaintext size plus 16.

## Record the experiment

Keep the commit ID, Python version, dependency versions, command, input data source, and output together. Record failed runs too. Report measured results with their test conditions.

## Explain the work

Be ready to explain the research question, the implementation you worked on, one failure caught by a test, and what the evidence cannot establish.

## Limits

This is a local file-format study. Password quality and the security of the machine still affect protection. Timing measurements depend on hardware and load.
