import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { run } from "./verify.mjs";

const sha = value => createHash("sha256").update(value).digest("hex");
const workspace = mkdtempSync(join(tmpdir(), "forgeproof-"));
writeFileSync(join(workspace, "a.txt"), "synthetic");
after(() => rmSync(workspace, { recursive: true }));

const signer = generateKeyPairSync("ed25519");
const other = generateKeyPairSync("ed25519");
const spki = pair => pair.publicKey.export({ type: "spki", format: "der" });

function receipt(pair = signer, content = "synthetic") {
  const fileHash = sha(content);
  const signedAt = "2026-01-02T03:04:05.000Z";
  const entryHash = sha(`${fileHash}|Test|Example|US|genesis|${signedAt}`);
  return {
    id: 7, receiptVersion: "v1", fileHash, entryHash, prevEntryHash: null, signedAt,
    modelName: "Test", modelProvider: "Example", countryOfOrigin: "US",
    publicKey: spki(pair).toString("base64"),
    signature: sign(null, Buffer.from(`${entryHash}|${fileHash}|${signedAt}`), pair.privateKey).toString("base64"),
  };
}
const attempt = (body, options) => run({
  file: "a.txt", id: "7", pin: sha(spki(signer)), workspace,
  fetchImpl: async () => Response.json(body), ...options,
});

test("accepts a valid receipt from the fixed endpoint", () => attempt(null, {
  fetchImpl: async (url, options) => {
    assert.equal(url, "https://forgeproof.flyingcloudtech.com/api/lookup?q=7");
    assert.equal(options.redirect, "error");
    return Response.json(receipt());
  },
}));

for (const [name, body, error] of [
  ["forged signature", { ...receipt(), signature: receipt(other).signature }, /receipt signature/],
  ["untrusted key", receipt(other), /Untrusted/],
  ["tampered field", { ...receipt(), modelName: "Changed" }, /Entry hash/],
  ["different file", receipt(signer, "other"), /File digest/],
  ["different ID", { ...receipt(), id: 8 }, /ID mismatch/],
]) test(`rejects ${name}`, () => assert.rejects(attempt(body), error));

test("rejects unsafe inputs and bad responses", async () => {
  await assert.rejects(attempt(receipt(), { file: ".." }), /outside/);
  await assert.rejects(attempt(receipt(), { id: "7&q=8" }), /receipt ID/);
  await assert.rejects(attempt("x".repeat(65536)), /too large/);
});
