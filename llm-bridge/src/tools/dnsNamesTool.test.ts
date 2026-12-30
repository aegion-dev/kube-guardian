import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { AddressInfo } from "node:net";
import { executeInProcessTool } from "./execute.js";
import { resetClusterCniCache } from "./backendClient.js";

const dir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../test/fixtures/generators/networkpolicy");
const f = JSON.parse(fs.readFileSync(path.join(dir, "cilium_names.json"), "utf8")) as Record<string, unknown>;
const pod = { pod_name: "web-1", pod_namespace: "prod", pod_ip: "10.0.0.1", workload_kind: "Deployment", workload_name: "web", pod_obj: { metadata: { labels: { app: "web" } } } };
const answers: Record<string, unknown> = {
  "/pod/traffic/web-1": f.traffic,
  "/pod/ip/10.0.0.1": pod,
  "/pod/info": [pod],
  "/svc/ip/10.96.0.10": f.service,
  "/workloads/prod/Deployment/web/profile": { dimensions: { network: f.network } },
};

let server: http.Server;
before(async () => {
  resetClusterCniCache();
  server = http.createServer((req, res) => {
    const body = answers[(req.url ?? "").split("?")[0]];
    res.writeHead(body === undefined ? 404 : 200, { "Content-Type": "application/json" });
    res.end(body === undefined ? "" : JSON.stringify(body));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  process.env.BROKER_URL = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => new Promise<void>((r) => { server.close(() => r()); }));

const run = (args: Record<string, unknown>) => executeInProcessTool("generate_network_policy", { pod_name: "web-1", ...args });

test("the tool offers names, and uses the ones it is given", async () => {
  const offered = await run({ policy_type: "cilium" });
  assert.equal(offered.isError, false, offered.text);
  assert.match(offered.text, /^# The workload looked up names .*db\.example\.com/m);
  assert.doesNotMatch(offered.text, /toFQDNs:/);
  const used = await run({ policy_type: "cilium", dns_names: "db.example.com, other.example.com" });
  assert.match(used.text, /matchName: db\.example\.com/);
  assert.match(used.text, /^# WARNING: other\.example\.com is not used/m);
  assert.doesNotMatch(used.text, /203\.0\.113\.9\/32/);
});

test("a Kubernetes policy cannot have them", async () => {
  const res = await run({ dns_names: "db.example.com" });
  assert.equal(res.isError, true);
  assert.match(res.text, /needs policy_type 'cilium'/);
  assert.doesNotMatch((await run({})).text, /example\.com/);
});
