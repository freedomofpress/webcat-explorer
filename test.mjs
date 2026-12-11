// This self-check runs offline. It fails if the adapter drifts from the extension or the chain.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { canonicalize, enrollmentHash, extractHostname, extractRawHash, hex, validateManifest, verifySigsumManifest } from "./verify.mjs";

// Manifests: RFC 8785 with manifest_schema, OLPC without (OLPC cannot encode floats).
assert.equal(canonicalize({ b: 1, a: [true, null, 'x"y\\z'], c: { z: "", y: -2 } }), '{"a":[true,null,"x\\"y\\\\z"],"b":1,"c":{"y":-2,"z":""}}');
assert.equal(canonicalize({ f: 1.5 }), null);
assert.equal(canonicalize({ f: 1.5, manifest_schema: 1 }), '{"f":1.5,"manifest_schema":1}');
// Enrollments: always RFC 8785. Vector sigsum-multisig-reordered-and-indented from
// webcat-infra-chain crates/felidae-oracle/test_vectors/enrollment.json.
const vector = JSON.parse('{"logs":{"_FHNjmIYoaONpH7QAjDwWAgW7RO6MwOsXeuRFUiQgCU":"https://log.example.com"},"max_age":86400,"policy":"AAAA","threshold":2,"signers":["11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw"],"enrollment_schema":1,"type":"sigsum"}');
assert.equal(await enrollmentHash(vector), "b494ac0fb1c53c1b91c9de913203532de8d7389e80a59aa0134580a3312ef30d");
assert.equal(await enrollmentHash({ b: 2, a: 1 }), createHash("sha256").update('{"a":1,"b":2}').digest("hex"));
assert.equal(extractHostname("canonical/.com.legoktm.git"), "git.legoktm.com");
assert.equal(hex(extractRawHash("0a20" + "ab".repeat(32))), "ab".repeat(32));
assert.throws(() => extractRawHash("0b20" + "ab".repeat(32)));
// Error codes keep the extension's names minus the prefix; schema errors keep their group.
assert.equal(validateManifest({ files: {} }), "FILES_MISSING");
assert.equal(validateManifest({ manifest_schema: 9 }), "MANIFEST_SCHEMA_UNSUPPORTED");
assert.deepEqual(await verifySigsumManifest(vector, {}, null), { error: "SIGNATURES_MISSING", detail: undefined });
console.log("ok");
