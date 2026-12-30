import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import { policyToYAML, type GeneratedPolicy } from "./networkpolicy.js";
import { knownNamesOf, normaliseName, offerNames, useNames, withNames } from "./ciliumNames.js";

const dir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../../test/fixtures/generators/networkpolicy");
const f = JSON.parse(fs.readFileSync(path.join(dir, "cilium_names.json"), "utf8")) as {
  // What the broker makes of the fixture's traffic; its own tests hold it to that.
  generated: GeneratedPolicy;
  network: Record<string, unknown> & { dnsNames: Record<string, unknown> };
  chosen: string[];
  used: string[];
  offered: string[];
};
const known = knownNamesOf(f.network);

const generate = (change?: (egress: Rule[]) => void): GeneratedPolicy => {
  const g = structuredClone(f.generated);
  change?.((g.policy.spec as { egress: Rule[] }).egress);
  return g;
};
interface Rule { toEndpoints?: { matchLabels: Record<string, string> }[] }
/** The rule for the DNS server gets other labels. */
const labelled = (labels: Record<string, string>) => generate((egress) => {
  for (const r of egress) for (const e of r.toEndpoints ?? []) e.matchLabels = labels;
});
const comments = (yaml: string): string[] => yaml.split("\n").map((l) => l.trim()).filter((l) => l.startsWith("#"));

test("writes the advisor's policy with names", () => {
  const g = generate();
  const { offers, dns } = offerNames(g, known);
  assert.equal(dns, true);
  assert.deepEqual(offers.map((o) => o.name), f.offered);
  const got = useNames(g, known, f.chosen);
  assert.deepEqual(got.used, f.used);
  const golden = fs.readFileSync(path.join(dir, "cilium_names.golden.yaml"), "utf8");
  const yaml = policyToYAML(got.policy, got.comments);
  assert.deepEqual(parse(yaml), parse(golden));
  assert.deepEqual(comments(yaml), comments(golden));
});

test("only the cluster's own DNS server decides where a name leads", () => {
  const other = [
    labelled({ "k8s:k8s-app": "kube-dns", "k8s:io.kubernetes.pod.namespace": "shop" }),
    labelled({ "k8s:app": "dns", "k8s:io.kubernetes.pod.namespace": "kube-system" }),
    generate((egress) => { egress.splice(0, egress.length, ...egress.filter((r) => !r.toEndpoints)); }),
  ];
  for (const g of other) {
    assert.equal(offerNames(g, known).dns, false);
    assert.deepEqual(useNames(g, known, f.chosen).policy, g.policy);
    const said = withNames(g, f.network, f.chosen);
    assert.deepEqual(said.policy, g.policy);
    assert.match(said.comments.header.join(), /WARNING: the addresses stay/);
  }
});

test("names are offered, not used, until someone picks them", () => {
  const g = generate();
  const offered = withNames(g, f.network, []);
  assert.deepEqual(offered.policy, g.policy);
  assert.match(offered.comments.header[0], /api\.example\.com \(led to 203\.0\.113\.8, as did other names\), .*db\.example\.com \(led to 203\.0\.113\.9\), /);
  assert.match(offered.comments.header[1], /prove nothing/);
  assert.deepEqual(withNames(g, null, []), g);
  assert.match(withNames(g, null, ["db.example.com"]).comments.header[0], /^WARNING: kguardian could not read/);
});

test("says which names were not used, and what was missed", () => {
  const g = generate();
  const missed = { ...f.network, dnsNames: { ...f.network.dnsNames, namesComplete: false } };
  const header = withNames(g, missed, ["db.example.com", "other.example.com", "x\ny: evil"]).comments.header;
  assert.deepEqual(header.filter((l) => l.startsWith("WARNING")).slice(1), [
    "WARNING: other.example.com is not used: no address here is known to go with it.",
    "WARNING: a name that no host can have is not used: no address here is known to go with it.",
    "WARNING: some lookups were missed, so other names may have led to these addresses too.",
  ]);
});

test("a name left out is said, as it is denied", () => {
  const got = useNames(generate(), known, ["cdn.example.com"]);
  assert.match(policyToYAML(got.policy, got.comments), /# WARNING: other names led to these addresses too, and a pod that looks up only those is denied: api\.example\.com\.\n/);
});

test("a name that YAML 1.1 reads as a number is quoted", () => {
  const yaml = policyToYAML({ names: ["1_000", "0b1", "1__0.5", "10.0.0.1", "a.example.com"] });
  assert.equal(yaml, 'names:\n  - "1_000"\n  - "0b1"\n  - "1__0.5"\n  - 10.0.0.1\n  - a.example.com\n');
});

test("a Broker without names offers none", () => {
  const g = generate();
  assert.deepEqual(withNames(g, { peers: [{ peer: { ip: "203.0.113.9" }, names: ["db.example.com"] }] }, []), g);
  assert.deepEqual(withNames(g, {}, []), g);
});

test("normaliseName", () => {
  assert.equal(normaliseName(" API.example.com. "), "api.example.com");
  for (const bad of ["*.example.com", "", ".", "a..b", "a b", "x\ny", "a".repeat(64), 7]) assert.equal(normaliseName(bad), "");
});
