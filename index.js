#!/usr/bin/env node
// sns-mcp: an MCP server for SNS, appleby.cloud's push notification service
// (sns.appleby.cloud, API at sns-api.appleby.cloud). NOT AWS SNS.
//
// One file, like monitor-mcp and lattice-mcp. Every tool is a row in TOOLS
// naming the sns-api route it calls; test/parity.test.js fails when a route in
// routes.json has neither a tool nor a documented reason in SKIPS. Every call
// goes through api(), which unwraps sns-api's envelope and masks key material
// (sanitise) before anything reaches a transcript.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(join(__dirname, "package.json"), "utf-8"));

// --- Configuration ---
//
// SNS_API_TOKEN: an snp_ personal token (sns-web or POST
//   /admin/v1/accounts/{account}/tokens). Its scopes (read, send:test, send,
//   admin) intersected with the account's org roles decide what every tool
//   may do; sns-api enforces it, this server never widens it.
// SNS_API_URL: default https://sns-api.appleby.cloud.
// SNS_ORG / SNS_APP: default org and app selectors (slug or id). Every tool
//   that takes `org` or `app` can override them per call. /v1 tools send the
//   app as X-SNS-App, which an snp_ token needs to name the app it acts on.

export function config(env = process.env) {
    return {
        url: (env.SNS_API_URL || "https://sns-api.appleby.cloud").replace(/\/+$/, ""),
        token: env.SNS_API_TOKEN || "",
        org: env.SNS_ORG || "",
        app: env.SNS_APP || "",
    };
}

// --- Masking ---
//
// sns-api never returns a stored secret, but three writes return one once
// (a minted sns_ key, a minted snp_ token) and a raw device token can come
// back in an error message that quotes input. Anything that reaches a model's
// context is in a transcript forever, so masking is central (in api(), for
// every tool) and has no off switch.
//
// A secret is masked to its first 4 characters plus a fixed tail, so it stays
// recognisable ("sns_**********") without disclosing its length.

const SECRET_FIELDS = new Set([
    "secret", "key", "token", "api_key", "private_key", "password",
    "access_token", "refresh_token", "client_secret", "signing_secret",
]);

// A full sns_ or snp_ credential: the prefix plus 43 base64url characters.
// The 8-character `prefix` sns-api lists keys and tokens by stays visible.
const CREDENTIAL = /\b(sns|snp)_[A-Za-z0-9_-]{20,}/g;
// A PEM block (an APNs .p8 key quoted back in an error).
const PEM = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;

export function mask(value) {
    if (typeof value !== "string" || value === "") return value;
    if (value.length < 6) return "**********";
    return `${value.slice(0, 4)}**********`;
}

function scrub(s) {
    return s.replace(PEM, "[private key removed]").replace(CREDENTIAL, (m) => mask(m));
}

// sanitise walks a decoded response and masks every credential: values of
// SECRET_FIELDS (when they are strings; sns-api's `token` is also the name of
// a token's metadata object, which is walked, not masked), and any string
// anywhere that is a whole sns_/snp_ credential or a PEM private key.
export function sanitise(node) {
    if (typeof node === "string") return scrub(node);
    if (node === null || typeof node !== "object") return node;
    if (Array.isArray(node)) return node.map((v) => sanitise(v));
    const out = {};
    for (const [k, v] of Object.entries(node)) {
        out[k] = SECRET_FIELDS.has(k) && typeof v === "string" ? mask(v) : sanitise(v);
    }
    return out;
}

// --- API ---

const DEFAULT_MESSAGE = "request was successful";

// unwrap turns sns-api's envelope into what a tool returns. Success:
// {success, message, data} becomes data, with the message kept only when it
// says something ("store the secret now ..."). Errors: {success: false, error,
// error_message, error_code} keep their fields plus the HTTP status.
export function unwrap(status, parsed, raw) {
    if (status >= 200 && status < 300) {
        if (parsed && typeof parsed === "object" && "success" in parsed && "data" in parsed) {
            const msg = typeof parsed.message === "string" ? parsed.message : "";
            return msg && msg !== DEFAULT_MESSAGE ? { message: msg, data: parsed.data } : parsed.data;
        }
        return parsed;
    }
    if (parsed && typeof parsed === "object") return { ...parsed, success: false, http_status: status };
    return { success: false, http_status: status, error_message: raw ? String(raw).slice(0, 500) : `HTTP ${status}` };
}

// api is the one chokepoint: every tool's request goes through it, and its
// answer is unwrapped and sanitised here, so a new tool is masked by default.
export async function api(method, path, { query, body, app, headers } = {}, cfg = config(), fetchFn = fetch) {
    let url;
    try {
        url = new URL(cfg.url + path);
    } catch {
        return { success: false, error: `SNS_API_URL is not a valid URL: ${cfg.url}` };
    }
    for (const [k, v] of Object.entries(query || {})) {
        if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, String(v));
    }
    const h = {
        "User-Agent": `sns-mcp/${pkg.version}`,
        ...headers,
    };
    if (cfg.token) h.Authorization = `Bearer ${cfg.token}`;
    if (app) h["X-SNS-App"] = app;
    const opts = { method, headers: h, signal: AbortSignal.timeout(30000) };
    if (body !== undefined) {
        h["Content-Type"] = "application/json";
        opts.body = JSON.stringify(body);
    }
    try {
        const res = await fetchFn(url.toString(), opts);
        const raw = await res.text();
        let parsed = null;
        try { parsed = raw ? JSON.parse(raw) : null; } catch { parsed = null; }
        return sanitise(unwrap(res.status, parsed, raw));
    } catch (err) {
        return sanitise({ success: false, error: String(err?.message || err) });
    }
}

// --- Selectors ---

class ToolError extends Error {}

function pick(value, fallback, what) {
    const v = (value || fallback || "").trim();
    if (!v) throw new ToolError(`${what} is required: pass it, or set ${what === "org" ? "SNS_ORG" : "SNS_APP"}`);
    return v;
}

const seg = (s) => encodeURIComponent(s);

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// --- Shared input fields ---

const appArg = z.string().optional().describe("App slug or id. Default: SNS_APP. With an snp_ token, /v1 tools send it as X-SNS-App.");
const orgArg = z.string().optional().describe("Org slug or id. Default: SNS_ORG.");
const role = z.enum(["owner", "admin", "developer", "sender", "viewer"]);

const content = z.object({
    title: z.string().optional(),
    subtitle: z.string().optional(),
    body: z.string().optional(),
    url: z.string().optional().describe("Opens on tap: a deep link or https URL."),
    media: z.object({ type: z.enum(["image", "gif", "audio", "video"]), url: z.string() }).optional(),
    actions: z.array(z.object({
        id: z.string(), title: z.string(),
        type: z.enum(["default", "destructive", "text_input", "auth_required"]).optional(),
        url: z.string().optional(),
    })).max(3).optional(),
    thread_key: z.string().optional(),
    collapse_key: z.string().optional(),
    category: z.string().optional(),
    data: z.record(z.string(), z.any()).optional().describe("App data delivered with the push. data.sns is reserved."),
    ttl_seconds: z.number().int().min(0).max(2419200).optional(),
    priority: z.enum(["high", "normal"]).optional(),
    kind: z.enum(["alert", "background"]).optional(),
    content_available: z.boolean().optional(),
    badge: z.object({ set: z.number().int().optional(), increment: z.number().int().optional() }).optional(),
    ios: z.object({
        interruption_level: z.enum(["passive", "active", "time-sensitive", "critical"]).optional(),
        relevance_score: z.number().min(0).max(1).optional(),
        sound: z.string().optional(),
        summary_arg: z.string().optional(),
    }).optional(),
    sender: z.object({
        id: z.string().describe("Required, at most 128 bytes."),
        display_name: z.string().describe("Required, at most 100 characters."),
        avatar_url: z.string().optional().describe("https only."),
    }).optional().describe("A message from a person (APL-760): the SNS SDK shows it as a communication notification. Alerts only."),
}).describe("The platform-neutral message (sns-api README, \"Send\"). An alert needs a title or body.");

// --- Annotations ---

const READ = { readOnlyHint: true, openWorldHint: false };
const WRITE = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false };
const IDEMPOTENT_WRITE = { ...WRITE, idempotentHint: true };
const DESTRUCTIVE = { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false };
// Reaches outside SNS: pushes to real devices, or calls Apple or OneSignal.
const OUTWARD = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true };

// --- Tools ---
//
// Each tool names the sns-api route it calls (`route`, "METHOD /template",
// exactly as routes.json lists it). Several tools may share a route
// (sns_send and sns_send_test). `run(args, ctx)` builds the request;
// ctx = { api, cfg } so tests can run tools against a fake API.

export const TOOLS = [
    // ---- Health and identity ----
    {
        name: "sns_health", route: "GET /healthcheck", annotations: READ,
        description: "SNS health (no auth): database reachable, queue_due (deliveries due now, across every app) and the running version. Start here when sends look stuck.",
        input: {},
        run: (_, { api }) => api("GET", "/healthcheck"),
    },
    {
        name: "sns_me", route: "GET /admin/v1/me", annotations: READ,
        description: "Who this token is: the actor and account, whether it is a platform admin, and each org it reaches with its role and the permissions this token has there (its role intersected with the token's scopes). Check this before any write to know what the token may do.",
        input: {},
        run: (_, { api }) => api("GET", "/admin/v1/me"),
    },

    // ---- Messages (/v1, app-scoped) ----
    {
        name: "sns_send", route: "POST /v1/messages", annotations: OUTWARD,
        description: "Send a push to a REAL audience: users by external id, or more than a handful of subscriptions. ASK-FIRST: never call this without the user approving the exact target and content in this conversation, and pass confirm: true only then. Needs the token's `send` scope. For trying a message on your own devices use sns_send_test. Pass an idempotency_key so a retry can't send twice.",
        input: {
            app: appArg,
            external_ids: z.array(z.string()).optional().describe("The app's own user ids. Exactly one of external_ids or subscription_ids."),
            subscription_ids: z.array(z.string()).optional().describe("SNS subscription ids."),
            content,
            idempotency_key: z.string().optional().describe("Sent as Idempotency-Key: the same key returns the first send's result (duplicate: true)."),
            confirm: z.boolean().optional().describe("Must be true: the user approved this exact send."),
        },
        run: (a, { api, cfg }) => {
            if (a.confirm !== true) throw new ToolError("sns_send reaches real devices: get the user's approval for this target and content, then call again with confirm: true (or use sns_send_test for up to 10 of your own subscription ids)");
            const target = targetOf(a);
            return api("POST", "/v1/messages", {
                app: pick(a.app, cfg.app, "app"),
                body: { target, content: a.content },
                headers: a.idempotency_key ? { "Idempotency-Key": a.idempotency_key } : undefined,
            });
        },
    },
    {
        name: "sns_send_test", route: "POST /v1/messages", annotations: OUTWARD,
        description: "Send a test push to at most 10 subscriptions by id (your own test devices). Allowed with the `send:test` scope; no confirmation needed beyond knowing the ids are test devices. With a token that has send:test but not send, every id must be marked as a test device (sns_list_subscriptions is_test: true; sns_mark_test_subscription) or sns-api answers 403 (APL-762). Find ids with sns_list_subscriptions or sns_list_user_subscriptions.",
        input: {
            app: appArg,
            subscription_ids: z.array(z.string()).min(1).max(10).describe("1 to 10 SNS subscription ids."),
            content,
            idempotency_key: z.string().optional(),
        },
        run: (a, { api, cfg }) => {
            if (!Array.isArray(a.subscription_ids) || a.subscription_ids.length < 1 || a.subscription_ids.length > 10) {
                throw new ToolError("sns_send_test targets 1 to 10 subscription_ids; a larger audience is sns_send, which is ask-first");
            }
            return api("POST", "/v1/messages", {
                app: pick(a.app, cfg.app, "app"),
                body: { target: { subscription_ids: a.subscription_ids }, content: a.content },
                headers: a.idempotency_key ? { "Idempotency-Key": a.idempotency_key } : undefined,
            });
        },
    },
    {
        name: "sns_get_message", route: "GET /v1/messages/{id}", annotations: READ,
        description: "A sent message: its content, recipients, delivery counts by status, and its first deliveries with each one's status, outcome, attempts, environment and the provider's status and reason (e.g. APNs BadDeviceToken). Provider-level only: for received, opened and button taps use sns_get_message_funnel (apps running the SNS SDK only).",
        input: {
            app: appArg,
            id: z.string().describe("Message id (from sns_send's answer)."),
            limit: z.number().int().min(1).max(500).optional().describe("How many deliveries to list (server default when omitted)."),
        },
        run: (a, { api, cfg }) => api("GET", `/v1/messages/${seg(a.id)}`, { app: pick(a.app, cfg.app, "app"), query: { limit: a.limit } }),
    },

    // ---- Subscriptions and users (/v1, app-scoped) ----
    {
        name: "sns_get_subscription", route: "GET /v1/subscriptions/{ref}", annotations: READ,
        description: "One subscription by id: platform, environment, payload format, status (active or invalid, with the provider's reason), opt-in, owner and timestamps. The route also accepts a raw device token; this tool takes ids only, so tokens never enter a transcript.",
        input: { app: appArg, id: z.string().describe("Subscription id (a UUID).") },
        run: (a, { api, cfg }) => {
            requireUUID(a.id, "id");
            return api("GET", `/v1/subscriptions/${seg(a.id)}`, { app: pick(a.app, cfg.app, "app") });
        },
    },
    {
        name: "sns_delete_subscription", route: "DELETE /v1/subscriptions/{ref}", annotations: DESTRUCTIVE,
        description: "Remove a subscription by id (a logout or a rotated token). Not recoverable: the device registers again on next launch. Needs manage-app permission (token scope admin). Confirm with the user first.",
        input: { app: appArg, id: z.string().describe("Subscription id (a UUID).") },
        run: (a, { api, cfg }) => {
            requireUUID(a.id, "id");
            return api("DELETE", `/v1/subscriptions/${seg(a.id)}`, { app: pick(a.app, cfg.app, "app") });
        },
    },
    {
        name: "sns_list_user_subscriptions", route: "GET /v1/users/{external_id}/subscriptions", annotations: READ,
        description: "A user's subscriptions (by the app's external id): the answer to \"why didn't user X get the push\". Shows each one's status, environment and invalid reason.",
        input: { app: appArg, external_id: z.string().describe("The app's user id.") },
        run: (a, { api, cfg }) => api("GET", `/v1/users/${seg(a.external_id)}/subscriptions`, { app: pick(a.app, cfg.app, "app") }),
    },
    {
        name: "sns_delete_user", route: "DELETE /v1/users/{external_id}", annotations: DESTRUCTIVE,
        description: "Delete a user with their devices and subscriptions (account deletion). Not recoverable. Needs manage-app permission (token scope admin). Ask-first.",
        input: { app: appArg, external_id: z.string() },
        run: (a, { api, cfg }) => api("DELETE", `/v1/users/${seg(a.external_id)}`, { app: pick(a.app, cfg.app, "app") }),
    },
    {
        name: "sns_get_user", route: "GET /v1/users/{external_id}", annotations: READ,
        description: "A user's profile (by the app's external id): first and last seen, timezone and language (from their most recently seen device), reachability (can a push reach them now, and if not why), engagement over 7/30/90 days, device and active-subscription counts, and their devices. Opens and taps in engagement come only from devices running the SNS SDK: for other apps read them as not tracked, not as zero. Tags are always empty for now.",
        input: { app: appArg, external_id: z.string().describe("The app's user id.") },
        run: (a, { api, cfg }) => api("GET", `/v1/users/${seg(a.external_id)}`, { app: pick(a.app, cfg.app, "app") }),
    },
    {
        name: "sns_list_user_devices", route: "GET /v1/users/{external_id}/devices", annotations: READ,
        description: "The devices (app installs) a user is linked to: model, OS and app versions, locale, timezone, notification permission, sessions, first and last seen. A device exists even when push permission was denied, so this answers \"is it the permission or the token\".",
        input: { app: appArg, external_id: z.string().describe("The app's user id.") },
        run: (a, { api, cfg }) => api("GET", `/v1/users/${seg(a.external_id)}/devices`, { app: pick(a.app, cfg.app, "app") }),
    },
    {
        name: "sns_record_outcome", route: "POST /v1/outcomes", annotations: WRITE,
        description: "Record an outcome (a conversion the app cares about, e.g. expense_confirmed) for a user or a subscription, and get back how SNS attributed it: direct (after the user opened or tapped a message), influenced (after one was delivered) or unattributed, with the message. Needs manage-app permission (developer role or higher; token scope admin). Pass a UUID `id` so a retry is deduped (duplicate: true); without one SNS makes an id and a retry records twice. Writes real analytics data: only on the user's request.",
        input: {
            app: appArg,
            external_id: z.string().optional().describe("The app's user id. Exactly one of external_id or subscription_id."),
            subscription_id: z.string().optional().describe("A subscription id (a UUID)."),
            name: z.string().min(1).max(128).describe("The outcome name, at most 128 characters."),
            value: z.number().optional().describe("An optional amount, e.g. a purchase total."),
            id: z.string().optional().describe("A UUID (ideally v7) that dedupes retries."),
            occurred_at: z.string().optional().describe("RFC 3339. Default now; at most 7 days ago."),
            message_id: z.string().optional().describe("Judge attribution against this message only."),
        },
        run: (a, { api, cfg }) => {
            const ext = (a.external_id || "").trim();
            const sub = (a.subscription_id || "").trim();
            if (!!ext === !!sub) throw new ToolError("pass exactly one of external_id or subscription_id");
            if (sub) requireUUID(sub, "subscription_id");
            return api("POST", "/v1/outcomes", {
                app: pick(a.app, cfg.app, "app"),
                body: {
                    external_id: ext || undefined, subscription_id: sub || undefined, name: a.name,
                    value: a.value, id: a.id, occurred_at: a.occurred_at, message_id: a.message_id,
                },
            });
        },
    },
    {
        name: "sns_app_overview", route: "GET /v1/app", annotations: READ,
        description: "The app this token acts on under /v1 (SNS_APP or `app`) with its subscription counts by platform and status. Quick reachability check for one app.",
        input: { app: appArg },
        run: (a, { api, cfg }) => api("GET", "/v1/app", { app: pick(a.app, cfg.app, "app") }),
    },

    // ---- Orgs, members, invites (admin) ----
    {
        name: "sns_get_org", route: "GET /admin/v1/orgs/{org}", annotations: READ,
        description: "One org: name, slug and your role in it.",
        input: { org: orgArg },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/orgs/${seg(pick(a.org, cfg.org, "org"))}`),
    },
    {
        name: "sns_update_org", route: "PATCH /admin/v1/orgs/{org}", annotations: IDEMPOTENT_WRITE,
        description: "Rename an org (the slug never changes). Needs org-manage permission. Ask-first.",
        input: { org: orgArg, name: z.string() },
        run: (a, { api, cfg }) => api("PATCH", `/admin/v1/orgs/${seg(pick(a.org, cfg.org, "org"))}`, { body: { name: a.name } }),
    },
    {
        name: "sns_list_orgs", route: "GET /admin/v1/orgs", annotations: READ,
        description: "Orgs this token can see (every org for a platform admin).",
        input: {},
        run: (_, { api }) => api("GET", "/admin/v1/orgs"),
    },
    {
        name: "sns_create_org", route: "POST /admin/v1/orgs", annotations: WRITE,
        description: "Create an org (platform admins only). Audited.",
        input: { slug: z.string(), name: z.string() },
        run: (a, { api }) => api("POST", "/admin/v1/orgs", { body: { slug: a.slug, name: a.name } }),
    },
    {
        name: "sns_list_members", route: "GET /admin/v1/orgs/{org}/members", annotations: READ,
        description: "An org's members and their roles (owner, admin, developer, sender, viewer).",
        input: { org: orgArg },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/orgs/${seg(pick(a.org, cfg.org, "org"))}/members`),
    },
    {
        name: "sns_set_member", route: "PUT /admin/v1/orgs/{org}/members/{account}", annotations: IDEMPOTENT_WRITE,
        description: "Add an account to an org or change its role. Needs org-manage permission. Audited.",
        input: { org: orgArg, account: z.string().describe("Account id or email."), role },
        run: (a, { api, cfg }) => api("PUT", `/admin/v1/orgs/${seg(pick(a.org, cfg.org, "org"))}/members/${seg(a.account)}`, { body: { role: a.role } }),
    },
    {
        name: "sns_remove_member", route: "DELETE /admin/v1/orgs/{org}/members/{account}", annotations: DESTRUCTIVE,
        description: "Remove an account from an org. Needs org-manage permission. Confirm with the user first.",
        input: { org: orgArg, account: z.string().describe("Account id or email.") },
        run: (a, { api, cfg }) => api("DELETE", `/admin/v1/orgs/${seg(pick(a.org, cfg.org, "org"))}/members/${seg(a.account)}`),
    },
    {
        name: "sns_list_invites", route: "GET /admin/v1/orgs/{org}/invites", annotations: READ,
        description: "An org's open invites.",
        input: { org: orgArg },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/orgs/${seg(pick(a.org, cfg.org, "org"))}/invites`),
    },
    {
        name: "sns_create_invite", route: "POST /admin/v1/orgs/{org}/invites", annotations: WRITE,
        description: "Invite an email to an org with a role. Accepted when an account with that email is created or approved. Needs org-manage permission.",
        input: { org: orgArg, email: z.string(), role, expires_in_days: z.number().int().positive().optional() },
        run: (a, { api, cfg }) => api("POST", `/admin/v1/orgs/${seg(pick(a.org, cfg.org, "org"))}/invites`, {
            body: { email: a.email, role: a.role, expires_in_days: a.expires_in_days },
        }),
    },
    {
        name: "sns_revoke_invite", route: "DELETE /admin/v1/orgs/{org}/invites/{id}", annotations: DESTRUCTIVE,
        description: "Revoke an open invite.",
        input: { org: orgArg, id: z.string() },
        run: (a, { api, cfg }) => api("DELETE", `/admin/v1/orgs/${seg(pick(a.org, cfg.org, "org"))}/invites/${seg(a.id)}`),
    },

    // ---- Apps (admin) ----
    {
        name: "sns_list_apps", route: "GET /admin/v1/apps", annotations: READ,
        description: "Apps in the orgs this token can see, optionally one org's.",
        input: { org: z.string().optional().describe("Only this org (slug or id). Default: SNS_ORG if set, else every visible org.") },
        run: (a, { api, cfg }) => api("GET", "/admin/v1/apps", { query: { org: a.org || cfg.org } }),
    },
    {
        name: "sns_create_app", route: "POST /admin/v1/apps", annotations: WRITE,
        description: "Create an app in an org. Needs org-manage permission. Add the iOS topic here or later with sns_set_platform; upload APNs credentials through sns-web (key material never goes through this server).",
        input: {
            org: orgArg, slug: z.string(), name: z.string(),
            default_payload_format: z.enum(["sns", "onesignal"]).optional().describe("Default sns. onesignal is for builds still shipping the OneSignal SDK."),
            ios_topic: z.string().optional().describe("The iOS bundle id (APNs topic)."),
        },
        run: (a, { api, cfg }) => api("POST", "/admin/v1/apps", {
            body: { org: pick(a.org, cfg.org, "org"), slug: a.slug, name: a.name, default_payload_format: a.default_payload_format, ios_topic: a.ios_topic },
        }),
    },
    {
        name: "sns_get_app", route: "GET /admin/v1/apps/{app}", annotations: READ,
        description: "One app with its platforms and subscription counts.",
        input: { app: appArg },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}`),
    },
    {
        name: "sns_update_app", route: "PATCH /admin/v1/apps/{app}", annotations: IDEMPOTENT_WRITE,
        description: "Rename an app, change its default payload format (for new subscriptions) or replace its SDK browser origins (the exact https origins allowed to call the device API, http://localhost for development; at most 20; the list is replaced whole). Needs app-manage permission. Answers as sns_get_app.",
        input: {
            app: appArg,
            name: z.string().optional(),
            default_payload_format: z.enum(["sns", "onesignal"]).optional(),
            sdk_origins: z.array(z.string()).max(20).optional().describe("Replaces the whole list; [] clears it."),
        },
        run: (a, { api, cfg }) => api("PATCH", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}`, {
            body: { name: a.name, default_payload_format: a.default_payload_format, sdk_origins: a.sdk_origins },
        }),
    },
    {
        name: "sns_list_identity_keys", route: "GET /admin/v1/apps/{app}/identity-keys", annotations: READ,
        description: "An app's identity keys: the ES256 public keys (by kid) its backend signs identity tokens with, so the SNS SDK's Identify can link an install to a user. Active and revoked.",
        input: { app: appArg },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/identity-keys`),
    },
    {
        name: "sns_add_identity_key", route: "POST /admin/v1/apps/{app}/identity-keys", annotations: WRITE,
        description: "Register an identity key: the PUBLIC half (PKIX PEM, P-256) of a key the app's backend signs identity tokens with (go-sns: sns.GenerateIdentityKey). Never pass a private key. kid: 1-64 of [A-Za-z0-9._-], unique in the app forever; at most 10 active. Needs app-manage permission; through an sns-web SSO session it also needs a recent sign-in (step-up), which bearer tokens skip.",
        input: {
            app: appArg,
            kid: z.string().describe("Key id, e.g. backend-2026-12."),
            public_key_pem: z.string().describe("-----BEGIN PUBLIC KEY----- ... (public key only)."),
        },
        run: (a, { api, cfg }) => {
            if (/PRIVATE KEY/.test(a.public_key_pem)) throw new ToolError("public_key_pem holds a private key: register only the public key");
            return api("POST", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/identity-keys`, { body: { kid: a.kid, public_key_pem: a.public_key_pem } });
        },
    },
    {
        name: "sns_revoke_identity_key", route: "DELETE /admin/v1/apps/{app}/identity-keys/{kid}", annotations: DESTRUCTIVE,
        description: "Revoke an identity key: tokens signed with it stop verifying at once and its kid can never be reused. Add the replacement first so nobody's sign-in breaks. Ask-first. Same permission and step-up as sns_add_identity_key.",
        input: { app: appArg, kid: z.string() },
        run: (a, { api, cfg }) => api("DELETE", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/identity-keys/${seg(a.kid)}`),
    },
    {
        name: "sns_list_users", route: "GET /admin/v1/apps/{app}/users", annotations: READ,
        description: "An app's users (external ids), most recently seen first, with device and active-subscription counts. Paged. External ids are the app's user ids: don't copy them elsewhere.",
        input: {
            app: appArg,
            q: z.string().optional().describe("External-id prefix."),
            tag: z.string().optional().describe("Only users with this tag."),
            limit: z.number().int().min(1).max(100).optional().describe("Page size (default 50, at most 100)."),
            cursor: z.string().optional().describe("next_cursor from the previous page."),
        },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/users`, { query: { q: a.q, tag: a.tag, limit: a.limit, cursor: a.cursor } }),
    },
    {
        name: "sns_get_device", route: "GET /admin/v1/apps/{app}/devices/{id}", annotations: READ,
        description: "One device (install): model, OS and app version, permission, linked user, likely-uninstalled, and its subscriptions (with token_suffix, never a token).",
        input: { app: appArg, id: z.string().describe("Device id (from sns_list_user_devices).") },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/devices/${seg(a.id)}`),
    },
    {
        name: "sns_list_subscriptions", route: "GET /admin/v1/apps/{app}/subscriptions", annotations: READ,
        description: "An app's push subscriptions, filtered by user, platform, status (invalid ones carry the provider's reason) or test device (is_test, test_label: APL-762). token_suffix only, never a token. Paged.",
        input: {
            app: appArg,
            external_id: z.string().optional(),
            platform: z.string().optional().describe("e.g. ios."),
            status: z.enum(["active", "invalid"]).optional(),
            is_test: z.boolean().optional().describe("true: only test devices (what sns_send_test and sns_admin_send mode test may reach); false: only the rest."),
            limit: z.number().int().min(1).max(100).optional().describe("Page size (default 50, at most 100)."),
            cursor: z.string().optional().describe("next_cursor from the previous page."),
        },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/subscriptions`, {
            query: { external_id: a.external_id, platform: a.platform, status: a.status, is_test: a.is_test, limit: a.limit, cursor: a.cursor },
        }),
    },
    {
        name: "sns_mark_test_subscription", route: "PUT /admin/v1/apps/{app}/subscriptions/{id}/test", annotations: IDEMPOTENT_WRITE,
        description: "Mark a subscription as a test device (APL-762), with an optional label such as \"Aiden's iPhone\". A send:test token (sns_send_test, sns_admin_send mode test) reaches only test devices, so marking one widens what such tokens can push to: only mark the user's own devices, with their go-ahead. Needs manage-app (developer role or higher, token scope admin). Answers the subscription with is_test and test_label.",
        input: {
            app: appArg,
            id: z.string().describe("Subscription id (a UUID)."),
            label: z.string().max(64).optional().describe("Up to 64 characters, no control characters. Marking again replaces it; omitted clears it."),
        },
        run: (a, { api, cfg }) => {
            requireUUID(a.id, "id");
            return api("PUT", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/subscriptions/${seg(a.id)}/test`, {
                body: a.label !== undefined ? { label: a.label } : {},
            });
        },
    },
    {
        name: "sns_unmark_test_subscription", route: "DELETE /admin/v1/apps/{app}/subscriptions/{id}/test", annotations: DESTRUCTIVE,
        description: "Unmark a test device and clear its label (APL-762): send:test tokens can no longer push to it. The subscription itself stays. Needs manage-app. Answers the subscription.",
        input: { app: appArg, id: z.string().describe("Subscription id (a UUID).") },
        run: (a, { api, cfg }) => {
            requireUUID(a.id, "id");
            return api("DELETE", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/subscriptions/${seg(a.id)}/test`);
        },
    },
    {
        name: "sns_list_messages", route: "GET /admin/v1/apps/{app}/messages", annotations: READ,
        description: "An app's sent messages, newest first, with recipient and delivery counts. Paged. Open one with sns_get_message, its funnel with sns_get_message_funnel.",
        input: {
            app: appArg,
            limit: z.number().int().min(1).max(100).optional().describe("Page size (default 50, at most 100)."),
            cursor: z.string().optional().describe("next_cursor from the previous page."),
        },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/messages`, { query: { limit: a.limit, cursor: a.cursor } }),
    },
    {
        name: "sns_admin_send", route: "POST /admin/v1/apps/{app}/messages", annotations: OUTWARD,
        description: "The dashboard's send (APL-763), audited as message.send_test or message.send with the caller. mode test: 1 to 10 subscription_ids, every one a test device, with send:test. mode real: any target, needs send and confirm set to the app's slug; ASK-FIRST like sns_send: only after the user approves the exact target and content in this conversation. Rate-limited per caller and app (429: wait a minute). Pass an idempotency_key so a retry can't send twice. sns_send / sns_send_test (POST /v1/messages) do the same through the server API.",
        input: {
            app: appArg,
            mode: z.enum(["test", "real"]).describe("test: test devices only; real: a real audience (ask-first)."),
            external_ids: z.array(z.string()).optional().describe("The app's own user ids (mode real only). Exactly one of external_ids or subscription_ids."),
            subscription_ids: z.array(z.string()).optional().describe("SNS subscription ids; 1 to 10 test devices for mode test."),
            content,
            confirm: z.string().optional().describe("mode real: the app's slug, passed only once the user approved this exact send."),
            idempotency_key: z.string().optional().describe("Sent as Idempotency-Key: the same key returns the first send's result (duplicate: true)."),
        },
        run: (a, { api, cfg }) => {
            const target = targetOf(a);
            if (a.mode === "test") {
                if (!target.subscription_ids || target.subscription_ids.length > 10) {
                    throw new ToolError("mode test targets 1 to 10 subscription_ids, every one a test device (sns_list_subscriptions is_test: true)");
                }
            } else if (a.mode === "real") {
                if (!a.confirm) throw new ToolError("mode real reaches real devices: get the user's approval for this target and content, then call again with confirm set to the app's slug");
            } else {
                throw new ToolError("mode must be test or real");
            }
            return api("POST", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/messages`, {
                body: { target, content: a.content, mode: a.mode, ...(a.confirm ? { confirm: a.confirm } : {}) },
                headers: a.idempotency_key ? { "Idempotency-Key": a.idempotency_key } : undefined,
            });
        },
    },
    {
        name: "sns_get_message_funnel", route: "GET /admin/v1/apps/{app}/messages/{id}/funnel", annotations: READ,
        description: "A message's funnel: targeted, sent, provider-accepted, received, opened, actioned (with per-button counts) and attributed outcomes. Received, opened and taps exist only for apps running the SNS SDK: for other apps say \"not tracked\", never 0.",
        input: { app: appArg, id: z.string().describe("Message id.") },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/messages/${seg(a.id)}/funnel`),
    },
    {
        name: "sns_list_deliveries", route: "GET /admin/v1/apps/{app}/messages/{id}/deliveries", annotations: READ,
        description: "A message's deliveries, one per subscription: status, outcome, attempts and the provider's status and reason (e.g. APNs BadDeviceToken). Never a token. Paged.",
        input: {
            app: appArg,
            id: z.string().describe("Message id."),
            status: z.enum(["queued", "sending", "sent", "failed"]).optional(),
            limit: z.number().int().min(1).max(100).optional().describe("Page size (default 50, at most 100)."),
            cursor: z.string().optional().describe("next_cursor from the previous page."),
        },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/messages/${seg(a.id)}/deliveries`, {
            query: { status: a.status, limit: a.limit, cursor: a.cursor },
        }),
    },
    {
        name: "sns_list_outcomes", route: "GET /admin/v1/apps/{app}/outcomes", annotations: READ,
        description: "Recorded outcomes (conversions) with their attribution: direct, influenced or unattributed, and the message they are credited to. Filter by name, user, message or time. Paged.",
        input: {
            app: appArg,
            name: z.string().optional(),
            external_id: z.string().optional(),
            message_id: z.string().optional(),
            from: z.string().optional().describe("RFC 3339 time."),
            to: z.string().optional().describe("RFC 3339 time."),
            limit: z.number().int().min(1).max(100).optional().describe("Page size (default 50, at most 100)."),
            cursor: z.string().optional().describe("next_cursor from the previous page."),
        },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/outcomes`, {
            query: { name: a.name, external_id: a.external_id, message_id: a.message_id, from: a.from, to: a.to, limit: a.limit, cursor: a.cursor },
        }),
    },
    {
        name: "sns_set_platform", route: "PUT /admin/v1/apps/{app}/platforms/{platform}", annotations: IDEMPOTENT_WRITE,
        description: "Set a platform's config on an app. v1 supports ios with the APNs topic (the bundle id). Needs manage-app permission.",
        input: { app: appArg, platform: z.enum(["ios"]), topic: z.string().describe("APNs topic: the app's bundle id.") },
        run: (a, { api, cfg }) => api("PUT", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/platforms/${seg(a.platform)}`, { body: { topic: a.topic } }),
    },
    {
        name: "sns_list_credentials", route: "GET /admin/v1/apps/{app}/credentials", annotations: READ,
        description: "An app's APNs credentials (never the key itself): key id, team, environment, scope, active, last verified and last error. A credential_error delivery outcome points here.",
        input: { app: appArg },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/credentials`),
    },
    {
        name: "sns_verify_credential", route: "POST /admin/v1/apps/{app}/credentials/{id}/verify", annotations: OUTWARD,
        description: "Re-run the APNs check on a stored credential (calls Apple). Updates last_verified_at / last_error.",
        input: { app: appArg, id: z.string().describe("Credential id.") },
        run: (a, { api, cfg }) => api("POST", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/credentials/${seg(a.id)}/verify`),
    },
    {
        name: "sns_deactivate_credential", route: "DELETE /admin/v1/apps/{app}/credentials/{id}", annotations: DESTRUCTIVE,
        description: "Stop using a credential (the row is kept). If it is the app's only active one for an environment, pushes there fail with no_credential. Confirm with the user first.",
        input: { app: appArg, id: z.string().describe("Credential id.") },
        run: (a, { api, cfg }) => api("DELETE", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/credentials/${seg(a.id)}`),
    },
    {
        name: "sns_list_keys", route: "GET /admin/v1/apps/{app}/keys", annotations: READ,
        description: "An app's sns_ server keys by name and 8-character prefix, with last use and revocation. Minting is not available here (the secret would enter the transcript): use sns-web.",
        input: { app: appArg },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/keys`),
    },
    {
        name: "sns_revoke_key", route: "DELETE /admin/v1/apps/{app}/keys/{id}", annotations: DESTRUCTIVE,
        description: "Revoke an sns_ server key. The backend using it stops sending at once. Ask-first.",
        input: { app: appArg, id: z.string().describe("Key id.") },
        run: (a, { api, cfg }) => api("DELETE", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/keys/${seg(a.id)}`),
    },
    {
        name: "sns_get_onesignal_sync", route: "GET /admin/v1/apps/{app}/onesignal-sync", annotations: READ,
        description: "Transition only (APL-618): the app's latest OneSignal export import (counts, errors) and the next scheduled one.",
        input: { app: appArg },
        run: (a, { api, cfg }) => api("GET", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/onesignal-sync`),
    },
    {
        name: "sns_run_onesignal_sync", route: "POST /admin/v1/apps/{app}/onesignal-sync", annotations: OUTWARD,
        description: "Transition only (APL-618): import the app's OneSignal export now (calls OneSignal). Safe to repeat: imports never duplicate or undo first-hand data.",
        input: { app: appArg },
        run: (a, { api, cfg }) => api("POST", `/admin/v1/apps/${seg(pick(a.app, cfg.app, "app"))}/onesignal-sync`),
    },

    // ---- Accounts and personal tokens (admin) ----
    {
        name: "sns_list_accounts", route: "GET /admin/v1/accounts", annotations: READ,
        description: "SNS accounts (platform admins see all; others see themselves). Pending accounts signed in through SSO and wait for approval or an invite.",
        input: {
            status: z.enum(["pending", "active", "disabled"]).optional().describe("Only accounts in this status (e.g. pending ones awaiting approval)."),
            q: z.string().optional().describe("Substring of the name or email."),
        },
        run: (a, { api }) => api("GET", "/admin/v1/accounts", { query: { status: a.status, q: a.q } }),
    },
    {
        name: "sns_create_account", route: "POST /admin/v1/accounts", annotations: WRITE,
        description: "Create an account (platform admins only). Accepts every open invite for the email.",
        input: {
            email: z.string(), name: z.string().optional(),
            status: z.enum(["pending", "active", "disabled"]).optional(),
            platform_admin: z.boolean().optional(),
        },
        run: (a, { api }) => api("POST", "/admin/v1/accounts", { body: { email: a.email, name: a.name, status: a.status, platform_admin: a.platform_admin } }),
    },
    {
        name: "sns_get_account", route: "GET /admin/v1/accounts/{account}", annotations: READ,
        description: "One account by id or email.",
        input: { account: z.string().describe("Account id or email.") },
        run: (a, { api }) => api("GET", `/admin/v1/accounts/${seg(a.account)}`),
    },
    {
        name: "sns_update_account", route: "PATCH /admin/v1/accounts/{account}", annotations: IDEMPOTENT_WRITE,
        description: "Approve, disable or rename an account, or change platform admin (platform admins only). Approving accepts the email's open invites.",
        input: {
            account: z.string().describe("Account id or email."),
            name: z.string().optional(),
            status: z.enum(["pending", "active", "disabled"]).optional(),
            platform_admin: z.boolean().optional(),
        },
        run: (a, { api }) => api("PATCH", `/admin/v1/accounts/${seg(a.account)}`, { body: { name: a.name, status: a.status, platform_admin: a.platform_admin } }),
    },
    {
        name: "sns_list_sso_providers", route: "GET /admin/v1/sso/providers", annotations: READ,
        description: "The OIDC providers operators sign in to sns-web with, and the redirect URL to register at each (platform admins only). Client secrets are never shown.",
        input: {},
        run: (a, { api }) => api("GET", "/admin/v1/sso/providers"),
    },
    {
        name: "sns_create_sso_provider", route: "POST /admin/v1/sso/providers", annotations: WRITE,
        description: "Add an OIDC sign-in provider for sns-web (platform admins only). There is deliberately no client_secret input: set the secret in sns-web so it never enters the transcript. Create it disabled, set the secret, then enable it.",
        input: {
            slug: z.string().describe("1-64 of [a-z0-9-], used in /auth/sso/login?provider=."),
            display_name: z.string(),
            issuer_url: z.string().describe("The OIDC issuer (discovery at /.well-known/openid-configuration)."),
            client_id: z.string(),
            scopes: z.string().optional().describe("Space-separated; default openid email profile."),
            trust_email_verified: z.boolean().optional(),
            enabled: z.boolean().optional().describe("Default false here: enable once the secret is set."),
        },
        run: (a, { api }) => api("POST", "/admin/v1/sso/providers", {
            body: { slug: a.slug, display_name: a.display_name, issuer_url: a.issuer_url, client_id: a.client_id, scopes: a.scopes,
                trust_email_verified: a.trust_email_verified, enabled: a.enabled ?? false },
        }),
    },
    {
        name: "sns_update_sso_provider", route: "PATCH /admin/v1/sso/providers/{provider}", annotations: IDEMPOTENT_WRITE,
        description: "Change or disable an sns-web sign-in provider (platform admins only); fields left out keep their value. {enabled: false} stops sign-ins through it. No client_secret input: change the secret in sns-web.",
        input: {
            provider: z.string().describe("Provider id or slug."),
            display_name: z.string().optional(),
            issuer_url: z.string().optional(),
            client_id: z.string().optional(),
            scopes: z.string().optional(),
            trust_email_verified: z.boolean().optional(),
            enabled: z.boolean().optional(),
        },
        run: (a, { api }) => api("PATCH", `/admin/v1/sso/providers/${seg(a.provider)}`, {
            body: { display_name: a.display_name, issuer_url: a.issuer_url, client_id: a.client_id, scopes: a.scopes,
                trust_email_verified: a.trust_email_verified, enabled: a.enabled },
        }),
    },
    {
        name: "sns_list_tokens", route: "GET /admin/v1/accounts/{account}/tokens", annotations: READ,
        description: "An account's snp_ personal tokens by name, prefix and scopes, with expiry and last use. Minting is not available here (the secret would enter the transcript): use sns-web.",
        input: { account: z.string().describe("Account id or email.") },
        run: (a, { api }) => api("GET", `/admin/v1/accounts/${seg(a.account)}/tokens`),
    },
    {
        name: "sns_revoke_token", route: "DELETE /admin/v1/accounts/{account}/tokens/{id}", annotations: DESTRUCTIVE,
        description: "Revoke an snp_ personal token. Revoking the token this server uses ends its access. Ask-first.",
        input: { account: z.string().describe("Account id or email."), id: z.string().describe("Token id.") },
        run: (a, { api }) => api("DELETE", `/admin/v1/accounts/${seg(a.account)}/tokens/${seg(a.id)}`),
    },

    // ---- Audit ----
    {
        name: "sns_list_audit", route: "GET /admin/v1/audit", annotations: READ,
        description: "The audit log, newest first: who changed what (credentials, keys, members, apps, accounts). Page with `before` (the last entry's id).",
        input: {
            org: z.string().optional().describe("Only this org. Default: SNS_ORG if set."),
            app: z.string().optional().describe("Only this app."),
            before: z.number().int().optional().describe("Entries older than this id."),
            limit: z.number().int().min(1).max(500).optional(),
        },
        run: (a, { api, cfg }) => api("GET", "/admin/v1/audit", { query: { org: a.org || cfg.org, app: a.app, before: a.before, limit: a.limit } }),
    },
];

// Routes with no tool, and why. test/parity.test.js fails on a route in
// routes.json that is in neither TOOLS nor here, and on a skip for a route
// sns-api no longer serves.
export const SKIPS = {
    "HEAD /healthcheck": "same answer as GET /healthcheck (sns_health); Lattice's probe",
    "GET /admin/v1/apps/{app}/users/{external_id}": "the dashboard's copy of GET /v1/users/{external_id}: same answer as sns_get_user",
    "GET /admin/v1/apps/{app}/users/{external_id}/devices": "the dashboard's copy of GET /v1/users/{external_id}/devices: same answer as sns_list_user_devices",
    "GET /admin/v1/apps/{app}/messages/{id}": "the dashboard's copy of GET /v1/messages/{id}: same answer as sns_get_message",
    "GET /auth/sso/login": "browser sign-in: redirects to the OIDC provider and sets a cookie; agents use a bearer token",
    "GET /auth/sso/callback": "browser sign-in: the OIDC provider's redirect back, with a cookie",
    "GET /auth/sso/providers": "browser sign-in: the providers sns-web's login page offers; agents use sns_list_sso_providers",
    "POST /auth/logout": "browser sign-out of an sns_session cookie; bearer tokens have no session",
    "POST /auth/sso/backchannel-logout/{provider}": "called by the OIDC provider (a signed logout token), not by people or agents",
    "OPTIONS /sdk/v1/": "device API CORS preflight for browsers",
    "POST /sdk/v1/state": "device API: needs an install token (sni_) held by the app on the device",
    "POST /sdk/v1/subscription": "device API: registers the device's own raw push token with its install token; tokens never pass through an agent",
    "POST /sdk/v1/identify": "device API: an install links itself to a user with its install token and an identity token from the app's backend",
    "POST /sdk/v1/logout": "device API: an install unlinks itself (install token)",
    "POST /sdk/v1/events": "device API: received/opened/tap events reported by the SDK (install token)",
    "POST /sdk/v1/badge/reset": "device API: the device resets its badge (install token)",
    "POST /v1/compat/onesignal/notifications": "OneSignal compat endpoint: for backends mid-migration, answers in OneSignal's shape; agents send with sns_send / sns_send_test",
    "POST /v1/subscriptions/import": "OneSignal CSV import: a file upload, transitional; the hourly sync (sns_run_onesignal_sync) covers agents' needs",
    "PUT /v1/subscriptions": "device-facing: registers a raw device token, sent by backends and the SDK. Tokens never pass through an agent",
    "POST /v1/subscriptions/batch": "device-facing: registers raw device tokens in bulk (backfills). Tokens never pass through an agent",
    "POST /admin/v1/apps/{app}/keys": "token minting: the new sns_ key would enter the transcript. Mint in sns-web",
    "POST /admin/v1/accounts/{account}/tokens": "token minting: the new snp_ token would enter the transcript. Mint in sns-web",
    "POST /admin/v1/apps/{app}/credentials": "uploads an APNs .p8 private key: key material never passes through an agent. Upload in sns-web",
};

function targetOf(a) {
    const ext = a.external_ids?.length ? a.external_ids : null;
    const subs = a.subscription_ids?.length ? a.subscription_ids : null;
    if (!!ext === !!subs) throw new ToolError("pass exactly one of external_ids or subscription_ids");
    return ext ? { external_ids: ext } : { subscription_ids: subs };
}

function requireUUID(v, what) {
    if (!UUID.test(v || "")) throw new ToolError(`${what} must be a subscription id (a UUID); raw device tokens are not accepted here`);
}

// runTool runs one tool with argument errors answered as tool errors.
export const NO_TOKEN = "SNS_API_TOKEN is not set: mint an snp_ personal token (sns-web, or POST /admin/v1/accounts/{account}/tokens with the admin token) and set it with dev secrets";

// Tools that work without a token (sns-api serves them unauthenticated).
const NO_AUTH = new Set(["sns_health"]);

export async function runTool(tool, args, ctx) {
    if (!ctx.cfg?.token && !NO_AUTH.has(tool.name)) return { success: false, error: NO_TOKEN };
    try {
        return await tool.run(args || {}, ctx);
    } catch (err) {
        if (err instanceof ToolError) return { success: false, error: err.message };
        throw err;
    }
}

// --- Server instructions and prompts ---

export const SERVER_INSTRUCTIONS = `SNS is appleby.cloud's push notification service (sns.appleby.cloud). It is NOT AWS SNS: never use AWS docs or the aws CLI for it.

- Tenancy: org -> app -> users (the app's external ids) -> subscriptions (push channels). /v1 tools act on one app: \`app\` or SNS_APP, sent as X-SNS-App. Admin tools take \`org\`/\`app\` (default SNS_ORG/SNS_APP). An org or app outside this token's reach answers 404, a missing permission 403.
- Know your token: sns_me lists its orgs with role and permissions (token scopes: read, send:test, send, admin). sns-api enforces them; a 403 means the token can't, not that SNS is broken.
- Sending is ask-first. sns_send reaches real people: only with the user's approval of the exact target and content, and confirm: true. sns_send_test (1-10 subscription ids, the send:test scope) is for the user's own test devices; a send:test-only token reaches only subscriptions marked as test devices (sns_list_subscriptions is_test: true, sns_mark_test_subscription). sns_admin_send is the dashboard's send: mode test (test devices) or mode real (ask-first, confirm = the app's slug). Always pass an idempotency_key so a retry can't double-send.
- Destructive tools (delete user/subscription, revoke key/token/invite, deactivate credential, remove member) need the user's go-ahead.
- Delivery questions: sns_get_message (counts, per-delivery outcome and the provider's reason), sns_list_user_subscriptions (a user's channels, invalid reasons), sns_list_credentials (APNs key errors), sns_health (queue backlog). Outcomes: accepted, invalid_token, credential_error, payload_error, retry, expired, no_credential.
- Users: sns_get_user (profile, reachability, engagement) and sns_list_user_devices (installs, permission) answer "why can't this user be reached". sns_record_outcome records a conversion (writes analytics data: only on request).
- Performance: sns_get_message_funnel (targeted, sent, accepted, received, opened, actioned with per-button counts, attributed outcomes) and sns_list_outcomes (conversions and the message they're credited to) answer "how did this push do".
- Tracking coverage: received, opened and button taps come only from apps running the SNS SDK. For other apps SNS sees only what APNs answers: say "not tracked", never "0 opened". Not served yet: growth, permission and churn analytics, and webhooks.
- Secrets never pass through here: minting keys/tokens, uploading APNs keys, SSO client secrets and registering raw device tokens are not tools (use sns-web). Identity keys take the public key only. Masked values (sns_**********) are deliberate.

Prompts: check (platform health), trace (one message or one user's push path), report (an app's state), send-test (a test push to your own devices).`;

function userPrompt(body) {
    return { messages: [{ role: "user", content: { type: "text", text: body } }] };
}

export const PROMPTS = [
    {
        name: "check",
        title: "Check SNS",
        description: "Is SNS healthy: API and database, queue backlog, credentials with errors, and the OneSignal sync. Read-only.",
        args: { app: z.string().optional().describe("Limit the credential and sync checks to one app (slug or id).") },
        build: ({ app }) => userPrompt(`Check SNS${app ? ` for app \`${app}\`` : ""}. Read-only: call no write tool.

1. sns_health: database reachable? queue_due (deliveries due now) above a few hundred means the worker is behind.
2. sns_me: which account and scopes this check runs as.
3. ${app ? `sns_get_app { app: "${app}" }` : "sns_list_apps, then for each app"}: sns_list_credentials. Flag any credential that is inactive, has last_error, or hasn't verified in 30 days. An app with no active APNs credential for production can't deliver.
4. sns_get_onesignal_sync per app that has one (transition only): flag errors or a run older than twice its interval.

Report one line first: "SNS healthy" or what is wrong, then a short table per app (credentials, sync), then anything to act on. Suggest fixes; don't make them.`),
    },
    {
        name: "trace",
        title: "Trace a push",
        description: "Follow one message (by id) or one user (by external id) through SNS: targeting, deliveries and APNs's answers. Read-only.",
        args: {
            message_id: z.string().optional().describe("A message id from a send."),
            external_id: z.string().optional().describe("The app's user id."),
            app: z.string().optional().describe("App slug or id (default SNS_APP)."),
        },
        build: ({ message_id, external_id, app }) => userPrompt(`Trace ${message_id ? `message \`${message_id}\`` : `pushes to user \`${external_id || "?"}\``}${app ? ` in app \`${app}\`` : ""}. Read-only.

${message_id ? `1. sns_get_message { id: "${message_id}"${app ? `, app: "${app}"` : ""}, limit: 100 }: recipients, counts by status, and per delivery: outcome, attempts, environment, provider_status and provider_reason.
2. For failed deliveries, group by outcome. invalid_token: the device uninstalled or the token rotated (the subscription is now invalid). credential_error / no_credential: check sns_list_credentials. payload_error: the content is too big or malformed. expired: the queue was behind (sns_health).
3. If external_ids_without_subscriptions was high at send time, those users have no channel: check one with sns_list_user_subscriptions.
4. sns_get_message_funnel (same id): for apps running the SNS SDK, whether it was received, opened or tapped, and any attributed outcomes.` : `1. sns_get_user { external_id: "${external_id || ""}"${app ? `, app: "${app}"` : ""} }: reachability (and its reason), devices and engagement. sns_list_user_devices shows each install's notification permission.
2. sns_list_user_subscriptions (same arguments): every channel, its status, environment and invalid_reason. No active subscription means SNS cannot reach the user.
3. For a recent message to them, sns_get_message and find their deliveries.`}

What SNS can't tell you for apps without the SNS SDK: whether the device received, showed or opened the push, or tapped a button (the funnel shows those stages as not tracked). For those SNS sees only APNs's answer; "accepted" means Apple took it, not that the user saw it. Say so in the report instead of guessing.

Report: the path (target -> subscriptions -> deliveries -> APNs answer), where it stopped, and the likely fix.`),
    },
    {
        name: "report",
        title: "App report",
        description: "An app's state: platforms, credentials, subscription counts, keys and recent admin activity. Read-only.",
        args: { app: z.string().optional().describe("App slug or id (default SNS_APP).") },
        build: ({ app }) => userPrompt(`Report on SNS app ${app ? `\`${app}\`` : "(SNS_APP)"}. Read-only.

In parallel: sns_get_app, sns_app_overview (subscription counts), sns_list_credentials, sns_list_keys, sns_list_audit { app, limit: 20 }${app ? ` (app: "${app}")` : ""}.

Report: platforms and topic; subscriptions by status (active vs invalid; a high invalid share means stale tokens); credentials (active, last verified, errors); server keys (unused for 30+ days, never used); the last admin changes.

Recent performance: sns_list_messages { limit: 5 }, then sns_get_message_funnel for each, and sns_list_outcomes for recent conversions. Opens and taps only exist for apps running the SNS SDK: say "not tracked" for others, never 0.

Not served yet: growth, permission and churn rates, and webhooks. Say so rather than leaving them out silently.`),
    },
    {
        name: "send-test",
        title: "Send a test push",
        description: "Send a test push to your own devices (1-10 subscription ids) after confirming the content.",
        args: {
            external_id: z.string().optional().describe("Your own user id in the app, to find your test devices."),
            app: z.string().optional().describe("App slug or id (default SNS_APP)."),
            title: z.string().optional(),
            body: z.string().optional(),
        },
        build: ({ external_id, app, title, body }) => userPrompt(`Send a test push${app ? ` in app \`${app}\`` : ""}.

1. Find the target: sns_list_subscriptions { is_test: true${external_id ? `, external_id: "${external_id}"` : ""} } and take the ACTIVE ones (at most 10). If none are marked, ${external_id ? `sns_list_user_subscriptions { external_id: "${external_id}" }` : "ask me for my external id, then sns_list_user_subscriptions"}, confirm with me which are my own devices, and mark them with sns_mark_test_subscription (needs admin scope) only with my OK.
2. Show me the content${title || body ? ` (title: ${JSON.stringify(title || "")}, body: ${JSON.stringify(body || "")})` : ""} and wait for my OK.
3. sns_send_test with those subscription_ids and a fresh idempotency_key. Never use sns_send for this.
4. sns_get_message on the returned id: report each delivery's outcome. "accepted" means APNs took it. Then sns_get_message_funnel: on an app running the SNS SDK it shows received and opened; otherwise ask me whether it arrived.`),
    },
];

// --- Server ---

export function buildServer(cfg = config(), fetchFn = fetch) {
    const server = new McpServer({ name: "sns", version: pkg.version }, { instructions: SERVER_INSTRUCTIONS });
    const ctx = { cfg, api: (m, p, o) => api(m, p, o, cfg, fetchFn) };
    for (const t of TOOLS) {
        server.registerTool(t.name, {
            title: t.name,
            description: `${t.description}\n\nRoute: ${t.route}`,
            inputSchema: t.input,
            annotations: t.annotations,
        }, async (args) => ({ content: [{ type: "text", text: JSON.stringify(await runTool(t, args, ctx), null, 2) }] }));
    }
    for (const p of PROMPTS) {
        server.registerPrompt(p.name, { title: p.title, description: p.description, argsSchema: p.args }, (args) => p.build(args || {}));
    }
    return server;
}

function isMain() {
    try {
        return process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
    } catch {
        return false;
    }
}

if (isMain()) {
    const cfg = config();
    // Start without a token: sns_health still works and every other tool
    // explains how to set one, so a missing token never breaks a session.
    if (!cfg.token) console.error(NO_TOKEN);
    await buildServer(cfg).connect(new StdioServerTransport());
}
