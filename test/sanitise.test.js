import { test } from "node:test";
import assert from "node:assert/strict";
import { sanitise, unwrap, api, mask } from "../index.js";

// Built at runtime so no credential-shaped literal sits in the repo.
const fakeKey = (p) => `${p}_${"A1b2C3d4".repeat(5)}xyz`;
const pem = ["-----BEGIN PRIVATE KEY-----", "MIGTAgEAMBMGByqGSM49AgEGCCqGSM49", "-----END PRIVATE KEY-----"].join("\n");

test("masks secret fields wherever they are nested", () => {
    const out = sanitise({ key: { id: "k1", prefix: "sns_abcd" }, secret: fakeKey("sns"), rows: [{ token: "raw-device-token-value", n: 1 }] });
    assert.equal(out.secret, "sns_**********");
    assert.equal(out.rows[0].token, "raw-**********");
    assert.equal(out.rows[0].n, 1);
    // `key` here is metadata, not a string: walked, and its 8-char prefix kept.
    assert.deepEqual(out.key, { id: "k1", prefix: "sns_abcd" });
});

test("masks a whole sns_/snp_ credential in any string", () => {
    const out = sanitise({ note: `use ${fakeKey("snp")} now`, list: [fakeKey("sns")] });
    assert.equal(out.note, "use snp_********** now");
    assert.equal(out.list[0], "sns_**********");
    assert.ok(!JSON.stringify(out).includes("A1b2C3d4"));
});

test("removes a PEM private key quoted back", () => {
    const out = sanitise({ error: `bad key: ${pem}` });
    assert.equal(out.error, "bad key: [private key removed]");
});

test("short values are fully masked", () => {
    assert.equal(mask("abc"), "**********");
    assert.equal(mask(""), "");
});

test("unwrap returns data, keeping a non-default message", () => {
    assert.deepEqual(unwrap(200, { success: true, message: "request was successful", data: [1] }), [1]);
    assert.deepEqual(unwrap(200, { success: true, message: "store the secret now: it is not shown again", data: { a: 1 } }),
        { message: "store the secret now: it is not shown again", data: { a: 1 } });
    assert.deepEqual(unwrap(403, { success: false, error_message: "forbidden", error_code: 403 }),
        { success: false, error_message: "forbidden", error_code: 403, http_status: 403 });
    assert.equal(unwrap(502, null, "<html>bad gateway</html>").http_status, 502);
});

test("api() unwraps and sanitises every answer centrally", async () => {
    const calls = [];
    const fetchFn = async (url, opts) => {
        calls.push({ url, opts });
        return new Response(JSON.stringify({ success: true, message: "store the secret now", data: { key: { prefix: "sns_abcd" }, secret: fakeKey("sns") } }), { status: 200 });
    };
    const cfg = { url: "https://sns.example.test", token: "t", org: "", app: "" };
    const out = await api("POST", "/admin/v1/apps/x/keys", { body: { name: "n" }, app: "ledger" }, cfg, fetchFn);
    assert.equal(out.data.secret, "sns_**********");
    assert.equal(calls[0].opts.headers["X-SNS-App"], "ledger");
    assert.equal(calls[0].opts.headers.Authorization, "Bearer t");
});
