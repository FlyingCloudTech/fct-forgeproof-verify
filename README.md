# FCT-ForgeProof Verify

Checks a workspace file against a signed receipt from `https://forgeproof.flyingcloudtech.com`. Any error fails the step.

[GitHub Marketplace](https://github.com/marketplace/actions/fct-forgeproof-verify) · [Release v1.0.0](https://github.com/FlyingCloudTech/fct-forgeproof-verify/releases/tag/v1.0.0)

Add this step after your build creates the file. Use a runner that supports Node.js 24.

```yaml
- uses: FlyingCloudTech/fct-forgeproof-verify@0d5dc5761521641a8c5e053ed58dcc6ed0c5048b
  with:
    file: dist/artifact.zip
    receipt-id: "123"
    signer-spki-sha256: ${{ vars.FORGEPROOF_SIGNER_PIN }}
```

Replace the example path and receipt ID with your own. Set the `FORGEPROOF_SIGNER_PIN` configuration variable to the lowercase hex SHA-256 digest of the trusted signer's Ed25519 SPKI DER public key. Get that value through a trusted channel and never copy it from the receipt.

The action verifies the file digest, entry hash, signature and pinned key. It also matches the response's `id`, which is not signed. It does not verify other unsigned fields, the earlier chain, or whether signed statements are true.

Only the receipt ID is sent. Lookups are limited to 10 seconds and 64 KiB.

Run locally with `GITHUB_WORKSPACE="$PWD" node verify.mjs FILE ID PIN`

Run offline tests with `node --test`
