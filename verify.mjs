import { createHash, createPublicKey, verify } from "node:crypto";
import { createReadStream, realpathSync, statSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";

const LOOKUP = "https://forgeproof.flyingcloudtech.com/api/lookup?q=";
const MAX_BYTES = 65536;
const HEX = /^[a-f0-9]{64}$/;
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/;

// Only these fixed messages are logged; other errors may hold untrusted text.
class CheckError extends Error {}
function check(ok, message) {
  if (!ok) throw new CheckError(message);
}
const sha256 = value => createHash("sha256").update(value).digest("hex");
const isHash = value => typeof value === "string" && HEX.test(value);

function decode(value, size, label) {
  const bytes = Buffer.from(typeof value === "string" ? value : "", "base64");
  check(bytes.length === size && bytes.toString("base64") === value, `Invalid ${label}`);
  return bytes;
}

async function hashFile(file, workspace) {
  check(file && workspace, "File and GITHUB_WORKSPACE are required");
  const root = realpathSync(workspace);
  const path = realpathSync(resolve(root, file));
  const rel = relative(root, path);
  check(rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel), "File is outside GITHUB_WORKSPACE");
  check(statSync(path).isFile(), "Expected a regular file");
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest("hex");
}

async function lookup(id, fetchImpl) {
  const response = await fetchImpl(LOOKUP + id, {
    redirect: "error", signal: AbortSignal.timeout(10_000),
  });
  check(response.status === 200 && response.body, "Receipt lookup failed");
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    check(size <= MAX_BYTES, "Receipt response too large");
    chunks.push(chunk);
  }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)));
}

function checkReceipt(r, id, pin, fileHash) {
  check(r?.id === Number(id), "Receipt ID mismatch");
  check(r.receiptVersion === "v1", "Unsupported receipt version");
  check(r.fileHash === fileHash || r.fileHash === `sha256:${fileHash}`, "File digest mismatch");
  check(r.prevEntryHash === null || isHash(r.prevEntryHash), "Invalid predecessor hash");
  const names = [r.modelName, r.modelProvider, r.countryOfOrigin];
  for (const v of names) {
    check(typeof v === "string" && v.trim() && !/[|\u0000-\u001f\u007f]/u.test(v) &&
      Buffer.from(v).toString() === v, "Invalid or ambiguous model field");
  }
  let time = r.signedAt ?? r.createdAt;
  check(typeof time === "string" && TIME.test(time) && Number.isFinite(Date.parse(time)), "Invalid timestamp");
  if (r.signedAt == null) time = new Date(time).toISOString();

  const entry = sha256([r.fileHash, ...names, r.prevEntryHash ?? "genesis", time].join("|"));
  check(entry === r.entryHash, "Entry hash mismatch");
  const der = decode(r.publicKey, 44, "public key");
  check(sha256(der) === pin, "Untrusted signing key");
  const key = createPublicKey({ key: der, type: "spki", format: "der" });
  check(key.asymmetricKeyType === "ed25519" &&
    key.export({ type: "spki", format: "der" }).equals(der), "Expected canonical Ed25519 SPKI");
  const signature = decode(r.signature, 64, "signature encoding");
  check(verify(null, Buffer.from(`${entry}|${r.fileHash}|${time}`), key, signature), "Invalid receipt signature");
}

export async function run({ file, id, pin, workspace, fetchImpl = fetch }) {
  check(/^[1-9]\d{0,14}$/.test(id), "Invalid receipt ID");
  check(isHash(pin), "Invalid signer pin");
  const fileHash = await hashFile(file, workspace);
  checkReceipt(await lookup(id, fetchImpl), id, pin, fileHash);
}

if (process.argv[1] && pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url) {
  const { env, argv } = process;
  const [file, id, pin] = argv.length > 2 ? argv.slice(2)
    : [env.INPUT_FILE, env["INPUT_RECEIPT-ID"], env["INPUT_SIGNER-SPKI-SHA256"]];
  try {
    await run({ file, id, pin, workspace: env.GITHUB_WORKSPACE });
    console.log("Verified file digest, entry hash, signature and pinned key.");
  } catch (error) {
    console.error(error instanceof CheckError ? error.message : "Verification could not be completed");
    process.exitCode = 1;
  }
}
