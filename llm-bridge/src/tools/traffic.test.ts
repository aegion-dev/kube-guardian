import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { executeInProcessTool } from "./execute.js";

const row = (ns: string, pod: string) => ({
  pod_namespace: ns, pod_name: pod, traffic_type: "EGRESS", decision: "ALLOW", traffic_in_out_ip: "10.0.0.9",
});
let asked = "";
let rows: unknown[] = [];
let server: http.Server;
before(async () => {
  server = http.createServer((req, res) => {
    asked = req.url ?? "";
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(rows));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  process.env.BROKER_URL = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => new Promise<void>((r) => { server.close(() => r()); }));

const run = async (args: Record<string, unknown>) =>
  JSON.parse((await executeInProcessTool("get_cluster_traffic", args)).text) as Record<string, unknown>;

test("pods of the same name in two namespaces are two", async () => {
  rows = [row("shop", "web-0"), row("blog", "web-0"), row("blog", "web-0")];
  const got = await run({});
  assert.equal(got.pod_count, 2);
  assert.deepEqual(Object.keys(got.pods as object).sort(), ["blog/web-0", "shop/web-0"]);
  assert.equal(got.incomplete, undefined);
});

test("the broker filters, and an older one that does not is filtered here", async () => {
  const got = await run({ namespace: "shop" });
  assert.match(asked, /[?&]namespace=shop(&|$)/);
  assert.equal(got.pod_count, 1);
});

test("a list that was cut says so", async () => {
  rows = Array.from({ length: 5000 }, () => row("shop", "web-0"));
  assert.match(String((await run({})).incomplete), /too low/);
});
