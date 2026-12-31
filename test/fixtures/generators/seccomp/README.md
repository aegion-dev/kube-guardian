# G2 generator golden fixtures — seccomp

Language-neutral fixtures for the seccomp profile generator
(gate G2). Each `*.json` is:

```
{ "name": "...", "input": { "syscalls": [...sorted...], "arch": "x86_64|aarch64" },
  "expected": { <the canonical SeccompProfile object> } }
```

Every implementation must produce `expected` (compared as a parsed object,
so cross-language key ordering/whitespace never matters):

- frontend TS — `buildSeccompProfile` (`frontend/src/utils/seccompProfileGenerator.ts`,
  `*.fixture.test.ts`)
- llm-bridge TS — `llm-bridge/src/tools/generators/seccomp.ts`

`syscalls` inputs are pre-sorted so ordering is unambiguous.

The first version of these came from the `kubectl kguardian` plugin, which was
removed in chart 1.30.0. Two rules it set still hold: `arch` decides
`architectures` (an aarch64 pod never gets an x86 profile), and a profile
without syscalls still has its allow rule.

Network-policy fixtures live under `../networkpolicy/`.
