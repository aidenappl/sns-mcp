// Starts index.js with no SNS_API_TOKEN: it must start and list its tools,
// not exit (a missing token must never break an agent session).
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { fileURLToPath } from "node:url";
import { TOOLS } from "../index.js";

const env = { ...process.env, SNS_API_URL: "http://127.0.0.1:9" };
delete env.SNS_API_TOKEN;
const transport = new StdioClientTransport({
    command: process.execPath,
    args: [fileURLToPath(new URL("../index.js", import.meta.url))],
    env, stderr: "ignore",
});
const client = new Client({ name: "notoken", version: "0" });
await client.connect(transport);
const tools = (await client.listTools()).tools;
const res = await client.callTool({ name: "sns_me", arguments: {} });
await client.close();
if (tools.length !== TOOLS.length || !res.content[0].text.includes("SNS_API_TOKEN is not set")) {
    console.error("without a token: listed", tools.length, "tools; sns_me answered", res.content[0].text);
    process.exit(1);
}
console.log(`ok: starts without a token, ${tools.length} tools`);
