# FCT-ForgeProof Verify

Checks a workspace file against a signed receipt from `https://forgeproof.flyingcloudtech.com`. Any error fails the step.

```yaml
- uses: actions/checkout@v4
- uses: FlyingCloudTech/fct-forgeproof-verify@FULL_COMMIT_SHA
  with:
    file: dist/artifact.zip
    receipt-id: "123"
    signer-spki-sha256: ${{ vars.FORGEPROOF_SIGNER_PIN }}
```

Use a reviewed commit SHA and a runner that supports Node 24. The pin is the lowercase hex SHA-256 of the signer's Ed25519 SPKI DER. Get it through a trusted channel, not from the receipt.

The action verifies the file digest, entry hash, signature and pinned key. It also matches the response's `id`, which is not signed. It does not verify other unsigned fields, the earlier chain, or whether signed statements are true.

Only the receipt ID is sent. Lookups are limited to 10 seconds and 64 KiB.

CLI: `GITHUB_WORKSPACE="$PWD" node verify.mjs FILE ID PIN`

Offline tests: `node --test`
