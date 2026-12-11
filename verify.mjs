// This module adapts the extension's own verification code (@freedomofpress/webcat) to the build.
// Errors come back as the upstream WebcatErrorCode member name (VERIFY_FAILED, not the
// ERR_WEBCAT_... string), except schema errors, which keep the group so site/app.js can tell
// enrollment from manifest.
import { canonicalizeJCS } from "@freedomofpress/crypto-browser";
import { defaults } from "@freedomofpress/webcat/config";
import { canonicalForm } from "@freedomofpress/webcat/webcat/canonicalize";
import { WebcatErrorCode } from "@freedomofpress/webcat/webcat/interfaces/errors";
import * as upstream from "@freedomofpress/webcat/webcat/validators";

export { extractHostname, extractRawHash } from "@freedomofpress/webcat/webcat/parsers";

export const b64url = (s) => new Uint8Array(Buffer.from(s, "base64url"));
export const hex = (u8) => Buffer.from(u8).toString("hex");
export const sha256 = async (u8) =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", u8));

// originstate.ts #enrollmentMatches: every enrollment hashes under RFC 8785.
export async function enrollmentHash(enrollment) {
  try {
    return hex(await sha256(new TextEncoder().encode(canonicalizeJCS(enrollment))));
  } catch {
    return null;
  }
}

// canonicalize.ts: a manifest signs under RFC 8785 when it carries manifest_schema, OLPC otherwise.
export function canonicalize(manifest) {
  try {
    return canonicalForm(manifest);
  } catch {
    return null;
  }
}

const NAMES = Object.fromEntries(Object.entries(WebcatErrorCode).flatMap(([group, codes]) =>
  Object.entries(codes).map(([name, c]) => [c, name.startsWith("SCHEMA_") ? `${group.toUpperCase()}_${name}` : name])));
const code = (e) => NAMES[e.code] ?? e.code;
const failure = (e) => ({ error: code(e), detail: e.details?.join(" ") || undefined });

// validate* return the short code or null.
export const validateSigsumEnrollment = (e) => { const r = upstream.validateSigsumEnrollment(e, defaults.minEnrollmentSchema); return r && code(r); };
export const validateSigstoreEnrollment = (e) => { const r = upstream.validateSigstoreEnrollment(e, defaults.minEnrollmentSchema); return r && code(r); };
export const validateManifest = (m) => { const r = upstream.validateManifest(m, defaults.minManifestSchema); return r && code(r); };

// verify* return { validUntil } on success or { error, detail } on failure.
const outcome = async (p) => { const r = await p; return typeof r === "number" ? { validUntil: r } : failure(r); };
export const verifySigsumManifest = (e, m, s) => outcome(upstream.verifySigsumManifest(e, m, s));
export const verifySigstoreManifest = (e, m, s) => outcome(upstream.verifySigstoreManifest(e, m, s));

// extensionValue decodes a Fulcio extension. Fulcio v1 wrote a raw OCTET STRING; v2 writes a DER UTF8String.
export function extensionValue(cert, oid) {
  const ext = cert.extension(oid);
  if (!ext) return undefined;
  const inner = ext.valueObj.subs?.[0];
  return new TextDecoder().decode(inner?.value ?? ext.value);
}
