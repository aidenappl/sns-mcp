import { test } from "node:test";
import assert from "node:assert/strict";
import { TOOLS, runTool } from "../index.js";

const tool = (n) => TOOLS.find((t) => t.name === n);
function fake(cfg = { org: "appleby", app: "ledger", token: "test-token" }) {
    const calls = [];
    return { calls, ctx: { cfg, api: async (m, p, o) => { calls.push({ m, p, o }); return { ok: true }; } } };
}
const msg = { title: "t", body: "b" };

test("sns_send refuses without confirm: true and never calls the API", async () => {
    const { calls, ctx } = fake();
    const out = await runTool(tool("sns_send"), { external_ids: ["u1"], content: msg }, ctx);
    assert.equal(out.success, false);
    assert.match(out.error, /confirm: true/);
    assert.equal(calls.length, 0);
});

test("sns_send with confirm sends one target, the app header and the idempotency key", async () => {
    const { calls, ctx } = fake();
    await runTool(tool("sns_send"), { external_ids: ["u1"], content: msg, confirm: true, idempotency_key: "k1" }, ctx);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].p, "/v1/messages");
    assert.deepEqual(calls[0].o.body.target, { external_ids: ["u1"] });
    assert.equal(calls[0].o.app, "ledger");
    assert.equal(calls[0].o.headers["Idempotency-Key"], "k1");
    const both = await runTool(tool("sns_send"), { external_ids: ["u1"], subscription_ids: ["s"], content: msg, confirm: true }, ctx);
    assert.match(both.error, /exactly one/);
});

test("sns_send_test allows 1-10 subscription ids only", async () => {
    const { calls, ctx } = fake();
    const ids = Array.from({ length: 11 }, (_, i) => `id-${i}`);
    assert.equal((await runTool(tool("sns_send_test"), { subscription_ids: ids, content: msg }, ctx)).success, false);
    assert.equal((await runTool(tool("sns_send_test"), { subscription_ids: [], content: msg }, ctx)).success, false);
    assert.equal(calls.length, 0);
    await runTool(tool("sns_send_test"), { subscription_ids: ids.slice(0, 10), content: msg }, ctx);
    assert.deepEqual(calls[0].o.body.target, { subscription_ids: ids.slice(0, 10) });
});

test("subscription lookups take ids, never raw tokens", async () => {
    const { calls, ctx } = fake();
    const out = await runTool(tool("sns_get_subscription"), { id: "a".repeat(64) }, ctx);
    assert.match(out.error, /UUID/);
    assert.equal(calls.length, 0);
    await runTool(tool("sns_get_subscription"), { id: "0190c5a2-1b2c-7d3e-8f40-123456789abc" }, ctx);
    assert.equal(calls[0].p, "/v1/subscriptions/0190c5a2-1b2c-7d3e-8f40-123456789abc");
});

test("org and app selectors default from config and can be overridden", async () => {
    const { calls, ctx } = fake();
    await runTool(tool("sns_list_members"), {}, ctx);
    await runTool(tool("sns_list_members"), { org: "trailblaze" }, ctx);
    await runTool(tool("sns_get_app"), {}, ctx);
    assert.equal(calls[0].p, "/admin/v1/orgs/appleby/members");
    assert.equal(calls[1].p, "/admin/v1/orgs/trailblaze/members");
    assert.equal(calls[2].p, "/admin/v1/apps/ledger");
    const none = fake({ org: "", app: "", token: "test-token" });
    const out = await runTool(tool("sns_list_members"), {}, none.ctx);
    assert.match(out.error, /SNS_ORG/);
});

test("path segments are escaped", async () => {
    const { calls, ctx } = fake();
    await runTool(tool("sns_list_user_subscriptions"), { external_id: "a/b?c" }, ctx);
    assert.equal(calls[0].p, "/v1/users/a%2Fb%3Fc/subscriptions");
});

test("sns_record_outcome names exactly one subject and takes subscription ids only", async () => {
    const { calls, ctx } = fake();
    assert.match((await runTool(tool("sns_record_outcome"), { name: "x" }, ctx)).error, /exactly one/);
    assert.match((await runTool(tool("sns_record_outcome"), { name: "x", external_id: "u", subscription_id: "0190c5a2-1b2c-7d3e-8f40-123456789abc" }, ctx)).error, /exactly one/);
    assert.match((await runTool(tool("sns_record_outcome"), { name: "x", subscription_id: "a".repeat(64) }, ctx)).error, /UUID/);
    assert.equal(calls.length, 0);
    await runTool(tool("sns_record_outcome"), { name: "expense_confirmed", external_id: "u1", value: 42, id: "0190c5a2-1b2c-7d3e-8f40-123456789abc" }, ctx);
    assert.equal(calls[0].p, "/v1/outcomes");
    assert.equal(calls[0].o.app, "ledger");
    assert.deepEqual(JSON.parse(JSON.stringify(calls[0].o.body)), { external_id: "u1", name: "expense_confirmed", value: 42, id: "0190c5a2-1b2c-7d3e-8f40-123456789abc" });
});

test("sns_add_identity_key refuses a private key and never calls the API", async () => {
    const { calls, ctx } = fake();
    const priv = ["-----BEGIN", "PRIVATE KEY-----\nsns_test_xxx\n-----END", "PRIVATE KEY-----"].join(" ");
    const out = await runTool(tool("sns_add_identity_key"), { kid: "k1", public_key_pem: priv }, ctx);
    assert.equal(out.success, false);
    assert.equal(calls.length, 0);
    await runTool(tool("sns_add_identity_key"), { kid: "k1", public_key_pem: "-----BEGIN PUBLIC KEY-----\nsns_test_xxx\n-----END PUBLIC KEY-----" }, ctx);
    assert.equal(calls[0].p, "/admin/v1/apps/ledger/identity-keys");
});

test("SSO provider tools never send a client secret", async () => {
    const { calls, ctx } = fake();
    await runTool(tool("sns_create_sso_provider"), { slug: "forta", display_name: "Forta", issuer_url: "https://id.example.test",
        client_id: "sns-web", client_secret: "sns_test_xxx" }, ctx);
    assert.equal("client_secret" in calls[0].o.body, false);
    assert.equal(calls[0].o.body.enabled, false);
    assert.equal("client_secret" in tool("sns_update_sso_provider").input, false);
});

test("without SNS_API_TOKEN only sns_health runs; every other tool explains the fix", async () => {
    const { calls, ctx } = fake({ org: "appleby", app: "ledger" });
    const out = await runTool(tool("sns_me"), {}, ctx);
    assert.equal(out.success, false);
    assert.match(out.error, /SNS_API_TOKEN is not set: mint an snp_ personal token .* dev secrets/);
    assert.equal(calls.length, 0);
    await runTool(tool("sns_health"), {}, ctx);
    assert.equal(calls.length, 1);
});

const SUB = "0190c5a2-1b2c-7d3e-8f40-123456789abc";

test("test-device tools take ids, send the label only when given", async () => {
    const { calls, ctx } = fake();
    assert.match((await runTool(tool("sns_mark_test_subscription"), { id: "a".repeat(64) }, ctx)).error, /UUID/);
    assert.match((await runTool(tool("sns_unmark_test_subscription"), { id: "tok" }, ctx)).error, /UUID/);
    assert.equal(calls.length, 0);
    await runTool(tool("sns_mark_test_subscription"), { id: SUB, label: "My phone" }, ctx);
    await runTool(tool("sns_mark_test_subscription"), { id: SUB }, ctx);
    await runTool(tool("sns_unmark_test_subscription"), { id: SUB }, ctx);
    assert.deepEqual(calls.map((c) => `${c.m} ${c.p}`), [
        `PUT /admin/v1/apps/ledger/subscriptions/${SUB}/test`,
        `PUT /admin/v1/apps/ledger/subscriptions/${SUB}/test`,
        `DELETE /admin/v1/apps/ledger/subscriptions/${SUB}/test`,
    ]);
    assert.deepEqual(calls[0].o.body, { label: "My phone" });
    assert.deepEqual(calls[1].o.body, {});
});

test("sns_list_subscriptions passes is_test, false included", async () => {
    const { calls, ctx } = fake();
    await runTool(tool("sns_list_subscriptions"), { is_test: false }, ctx);
    assert.equal(calls[0].o.query.is_test, false);
});

test("sns_admin_send: test mode is 1-10 ids, real mode needs confirm", async () => {
    const { calls, ctx } = fake();
    const ids = Array.from({ length: 11 }, (_, i) => `id-${i}`);
    assert.equal((await runTool(tool("sns_admin_send"), { mode: "test", subscription_ids: ids, content: msg }, ctx)).success, false);
    assert.equal((await runTool(tool("sns_admin_send"), { mode: "test", external_ids: ["u1"], content: msg }, ctx)).success, false);
    assert.match((await runTool(tool("sns_admin_send"), { mode: "real", external_ids: ["u1"], content: msg }, ctx)).error, /confirm/);
    assert.equal((await runTool(tool("sns_admin_send"), { mode: "bulk", external_ids: ["u1"], content: msg, confirm: "ledger" }, ctx)).success, false);
    assert.equal(calls.length, 0);
    await runTool(tool("sns_admin_send"), { mode: "test", subscription_ids: [SUB], content: msg, idempotency_key: "k1" }, ctx);
    await runTool(tool("sns_admin_send"), { mode: "real", external_ids: ["u1"], content: msg, confirm: "ledger" }, ctx);
    assert.equal(calls[0].p, "/admin/v1/apps/ledger/messages");
    assert.deepEqual(calls[0].o.body, { target: { subscription_ids: [SUB] }, content: msg, mode: "test" });
    assert.equal(calls[0].o.headers["Idempotency-Key"], "k1");
    assert.deepEqual(calls[1].o.body, { target: { external_ids: ["u1"] }, content: msg, mode: "real", confirm: "ledger" });
});
