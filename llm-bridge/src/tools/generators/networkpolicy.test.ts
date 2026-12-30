import { test } from "node:test";
import assert from "node:assert/strict";
import { peerCIDR, policyToYAML } from "./networkpolicy.js";

// frontend/src/utils/ipCidr.ts has the same address parser, and the broker its
// own (netpol host_cidr): a test on each side is what keeps them alike.

test("peerCIDR: one host, in canonical text, or null", () => {
  for (const [ip, cidr] of [
    ["10.0.0.7", "10.0.0.7/32"],
    ["FD00:0:0:0:0:0:0:1", "fd00::1/128"],
    ["2001:db8:0:1:0:0:0:1", "2001:db8:0:1::1/128"],
    ["::ffff:10.0.0.7", "10.0.0.7/32"],
    ["010.0.0.7", null], ["fe80::1%eth0", null], ["1::2::3", null], ["", null],
  ] as const) assert.equal(peerCIDR(ip), cidr, ip);
});

test("policyToYAML — quotes YAML 1.1 boolean/null words, keeps real booleans", () => {
  const y = policyToYAML({ spec: { words: ["on", "Yes", "n", "OFF", "~", "null", "8080-tcp"], flag: true } });
  for (const w of ["on", "Yes", "n", "OFF", "~", "null"]) assert.ok(y.includes(`- "${w}"`), y);
  assert.ok(y.includes("- 8080-tcp"), y);
  assert.ok(y.includes("flag: true"), y);
});
