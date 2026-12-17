# sns-mcp

MCP server for **SNS**, appleby.cloud's self-hosted push notification platform
(sns.appleby.cloud, API at sns-api.appleby.cloud). **Not AWS SNS.**

It exposes every sns-api REST route an agent should use as a tool: messages and
delivery reports, subscriptions and users, orgs, members, invites, apps (and
their settings and identity keys), credentials, server keys, accounts, personal
tokens, sns-web's SSO providers and the audit log. Browser sign-in (`/auth/*`)
and the device API (`/sdk/v1/*`) are not tools: they need a browser session or
an install token. It also
provides server instructions and four prompts (`check`, `trace`, `report`,
`send-test`).

## Run

```sh
npm install
SNS_API_TOKEN=snp_... SNS_APP=ledger node index.js
```

| Env | |
|---|---|
| `SNS_API_TOKEN` | An `snp_` personal token from sns-web. Its scopes (`read`, `send:test`, `send`, `admin`) limit every tool. Without it the server still starts: `sns_health` works and every other tool says how to set it |
| `SNS_API_URL` | Default `https://sns-api.appleby.cloud` |
| `SNS_ORG`, `SNS_APP` | Default org and app (slug or id), overridable per tool call |

An MCP client entry:

```json
{
  "mcpServers": {
    "sns": {
      "command": "node",
      "args": ["/path/to/sns-mcp/index.js"],
      "env": { "SNS_API_TOKEN": "snp_...", "SNS_ORG": "appleby", "SNS_APP": "ledger" }
    }
  }
}
```

## Safety

- **No secrets reach the transcript.** Every answer is masked centrally:
  - minted keys and tokens
  - anything shaped like `sns_`/`snp_`
  - PEM keys

  Minting keys and tokens, uploading APNs keys and registering raw device tokens
  are deliberately not tools. Use sns-web for those.
- **Sending is ask-first.** `sns_send` needs `confirm: true` and the `send`
  scope. `sns_send_test` reaches at most 10 of your own subscriptions.
- **Destructive tools are annotated** so clients can ask before running them.

Every tool and its route, the skipped routes and the parity check are listed in
[AGENTS.md](AGENTS.md).

## Develop

```sh
npm test                 # parity with sns-api's routes, masking, tool guards, a stdio smoke test
scripts/sync-routes.sh   # regenerate routes.json from a local sns-api checkout (needs Go)
```
