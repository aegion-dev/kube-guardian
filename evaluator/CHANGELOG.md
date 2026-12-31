# Changelog

## [0.6.0](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.5.2...evaluator/v0.6.0) (2026-12-31)


### Features

* ask EKS, GKE and AKS how they run the control plane ([#2251](https://github.com/kguardian-dev/kguardian/issues/2251)) ([6f14750](https://github.com/kguardian-dev/kguardian/commit/6f14750b79fe9def93548b10f56915894d37c4e1))
* check workloads against the applied network policies ([#2206](https://github.com/kguardian-dev/kguardian/issues/2206)) ([ae0534d](https://github.com/kguardian-dev/kguardian/commit/ae0534d456ad6598479c4ab2ee855fd911489543))
* count agent writes that are about another node ([#2240](https://github.com/kguardian-dev/kguardian/issues/2240)) ([954f310](https://github.com/kguardian-dev/kguardian/commit/954f3105973523f062c10e8baa31ec39fd99cb54)), refs [#1500](https://github.com/kguardian-dev/kguardian/issues/1500)
* detect whether Cilium and Calico enforce network policies ([#2207](https://github.com/kguardian-dev/kguardian/issues/2207)) ([ddf7ab0](https://github.com/kguardian-dev/kguardian/commit/ddf7ab07747960d0c1be13c60845979700896028))
* enforce audit policies, and download policies and bundles, from the UI ([#2332](https://github.com/kguardian-dev/kguardian/issues/2332)) ([813be27](https://github.com/kguardian-dev/kguardian/commit/813be27da16acbc22de5d615e543ff9e7ab5b17d))
* **evaluator:** report ServiceAccount RBAC to the broker ([#2190](https://github.com/kguardian-dev/kguardian/issues/2190)) ([b624408](https://github.com/kguardian-dev/kguardian/commit/b6244084dbc6a744c80cf08a0dea1ee64c478574))
* find secrets in the ConfigMaps running pods use ([#2218](https://github.com/kguardian-dev/kguardian/issues/2218)) ([1e337cd](https://github.com/kguardian-dev/kguardian/commit/1e337cd878065948719c41b07662ac36448fada8))
* keep an access log of report views, exports and refusals ([#2208](https://github.com/kguardian-dev/kguardian/issues/2208)) ([4381a03](https://github.com/kguardian-dev/kguardian/commit/4381a03acfaec9c7fab89fff321e26cd3b011131))
* refuse or report connections that no network policy allows ([#2245](https://github.com/kguardian-dev/kguardian/issues/2245)) ([3b2eb76](https://github.com/kguardian-dev/kguardian/commit/3b2eb7618768f10e31356254c602e6dd1ae44752))
* show how workloads can be reached from outside the cluster ([#2252](https://github.com/kguardian-dev/kguardian/issues/2252)) ([f03cc4b](https://github.com/kguardian-dev/kguardian/commit/f03cc4bce275abc6fa006151d8ab99b512e02036))
* show what the connection guard refused or reported ([#2247](https://github.com/kguardian-dev/kguardian/issues/2247)) ([6ee09fa](https://github.com/kguardian-dev/kguardian/commit/6ee09faffc15640741145cfcfa4d3bea8f3e5e83))
* warn about images with exploited vulnerabilities or secrets ([#2223](https://github.com/kguardian-dev/kguardian/issues/2223)) ([fb340df](https://github.com/kguardian-dev/kguardian/commit/fb340df6982c929f3e1a2ba217c3e2cc029c5518))


### Bug Fixes

* **deps:** update aws-sdk-go-v2 monorepo ([#2272](https://github.com/kguardian-dev/kguardian/issues/2272)) ([e504c65](https://github.com/kguardian-dev/kguardian/commit/e504c659fc06a7e455654b2ec2d981b56320e395))
* **deps:** update aws-sdk-go-v2 monorepo ([#2316](https://github.com/kguardian-dev/kguardian/issues/2316)) ([85234d6](https://github.com/kguardian-dev/kguardian/commit/85234d6329ec8989c7a22361bdbb98335559bc92))
* **deps:** update kubernetes monorepo to v0.37.2 ([#2036](https://github.com/kguardian-dev/kguardian/issues/2036)) ([a7aa15b](https://github.com/kguardian-dev/kguardian/commit/a7aa15b3af24e1f951f1b1912786b38acf5f3fce))
* **deps:** update module sigs.k8s.io/controller-runtime to v0.25.2 ([#1919](https://github.com/kguardian-dev/kguardian/issues/1919)) ([7078980](https://github.com/kguardian-dev/kguardian/commit/7078980492862fca11d11317f75c2c98b008878a))
* **deps:** update module sigs.k8s.io/controller-runtime to v0.25.3 ([#2129](https://github.com/kguardian-dev/kguardian/issues/2129)) ([08da93d](https://github.com/kguardian-dev/kguardian/commit/08da93dc2539d7c6676607d318284bf3ab55aa08))
* **deps:** update the Kubernetes libraries to 0.38 and sigstore-go to 1.4.2 ([#2281](https://github.com/kguardian-dev/kguardian/issues/2281)) ([7f1f3e5](https://github.com/kguardian-dev/kguardian/commit/7f1f3e51e548a3535ff0956744174de9d8590c3b))
* **evaluator:** bound the denied flows held per policy ([#2234](https://github.com/kguardian-dev/kguardian/issues/2234)) ([776d8cc](https://github.com/kguardian-dev/kguardian/commit/776d8cc9b4630c305181bc2d01ed6f9123cf34a7)), refs [#1498](https://github.com/kguardian-dev/kguardian/issues/1498)
* **evaluator:** check a named peer's address and honour observedDirection ([#2076](https://github.com/kguardian-dev/kguardian/issues/2076)) ([9d80beb](https://github.com/kguardian-dev/kguardian/commit/9d80beb8fd6e77e6f0b7b12604174b40cd9417e0)), refs [#2072](https://github.com/kguardian-dev/kguardian/issues/2072)
* headless Services are no warning ([#2305](https://github.com/kguardian-dev/kguardian/issues/2305)) ([ad8bd91](https://github.com/kguardian-dev/kguardian/commit/ad8bd9134a999cc5d6ceb801728559ae115a3783))
* resolve code-scanning alerts (Go x/net + x/text, llm-bridge prompt injection) ([#2162](https://github.com/kguardian-dev/kguardian/issues/2162)) ([941e878](https://github.com/kguardian-dev/kguardian/commit/941e8780159fe6b3787cc6a9a03282df8b0ad848))
* retry the first RBAC report soon and say when a pod has no ServiceAccount ([#2196](https://github.com/kguardian-dev/kguardian/issues/2196)) ([5fadafb](https://github.com/kguardian-dev/kguardian/commit/5fadafbc723f5d7617a8f7db11b5570f52df0972))
* the policy audit, a failed connection's cause and generated policies look at who is really there ([#2326](https://github.com/kguardian-dev/kguardian/issues/2326)) ([14fdab7](https://github.com/kguardian-dev/kguardian/commit/14fdab7c652700f37a3f126abc74daeaf3428876))

## [0.5.2](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.5.1...evaluator/v0.5.2) (2026-09-30)


### Bug Fixes

* **deps:** update ghcr.io/kguardian-dev/kguardian/cataloger docker tag to v0.1.1 ([#1870](https://github.com/kguardian-dev/kguardian/issues/1870)) ([7603613](https://github.com/kguardian-dev/kguardian/commit/7603613c65109817762fb57126c2952fe42eaf2f))

## [0.5.1](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.5.0...evaluator/v0.5.1) (2026-09-27)


### Bug Fixes

* **chart:** install the ImageTrustPolicy CRDs as release resources ([5be0044](https://github.com/kguardian-dev/kguardian/commit/5be0044aefd7272ab95f8d99ff61c5645eb820ac))
* **evaluator:** point the missing ImageTrustPolicy CRD log at the chart value ([f799072](https://github.com/kguardian-dev/kguardian/commit/f799072efdcd8b571025c0253daf77515d6d3243))

## [0.5.0](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.4.2...evaluator/v0.5.0) (2026-09-27)


### Features

* **evaluator:** ApplicationSecurityProfile CRD with evaluator-written status ([8f7c3bd](https://github.com/kguardian-dev/kguardian/commit/8f7c3bd28a376c73ddfd35c43531fc80df72da5c))
* **evaluator:** ImageTrustPolicy and ClusterImageTrustPolicy in report mode ([e6c208a](https://github.com/kguardian-dev/kguardian/commit/e6c208a245cfa61924fa513aa2b42698d1ec3f11))


### Bug Fixes

* **broker:** charge the running feed at its worst-case row ([6c41fb8](https://github.com/kguardian-dev/kguardian/commit/6c41fb8804d8af885490385dc0018287800d2b78))
* **deps:** update kubernetes monorepo to v0.37.1 ([#1640](https://github.com/kguardian-dev/kguardian/issues/1640)) ([2ec380b](https://github.com/kguardian-dev/kguardian/commit/2ec380b9d5517e74275cc87c207c779812b28c4b))
* **evaluator:** a never-read broker is explicit in status; real API server test ([793ee68](https://github.com/kguardian-dev/kguardian/commit/793ee68bb77b7dd83c61d2af783d54ab74f783c1))
* **evaluator:** a verified result that names no signer is Unknown ([7be678e](https://github.com/kguardian-dev/kguardian/commit/7be678e66a29e53c5a42adb98a82f69e159709bc))
* **evaluator:** bound how long a stale ApplicationSecurityProfile posture is shown ([7bfc2c2](https://github.com/kguardian-dev/kguardian/commit/7bfc2c2ae6252604644d3356037676c0bfd54106))
* **evaluator:** check the response body close error and lint the evaluator in CI ([#1687](https://github.com/kguardian-dev/kguardian/issues/1687)) ([eef83af](https://github.com/kguardian-dev/kguardian/commit/eef83afdda5b3c819db65a6e5346c2865f885b6f))
* **evaluator:** keep broker error text out of ApplicationSecurityProfile status ([8ea6f6f](https://github.com/kguardian-dev/kguardian/commit/8ea6f6feeb56f8e6d57fddeeb82dc62f6c8ac886))
* **evaluator:** keep the broker address out of ImageTrustPolicy status ([#1712](https://github.com/kguardian-dev/kguardian/issues/1712)) ([8bbd107](https://github.com/kguardian-dev/kguardian/commit/8bbd107e696776f2a23d50416f0f9ad85c914a93))
* **evaluator:** map an unrecognised profile status to unknown ([047df9e](https://github.com/kguardian-dev/kguardian/commit/047df9e94f4a1712c7b8a53bbf8d89360e94ef9d))
* **evaluator:** no counts without a current evaluation ([84191fa](https://github.com/kguardian-dev/kguardian/commit/84191fae27640147299eefa29b8d1ef22f6e51f2))
* **evaluator:** server-side apply status, bounded staleness, authenticated /image-trust ([f31a3f6](https://github.com/kguardian-dev/kguardian/commit/f31a3f64adbed4f995c249b66c94a886102779d0))

## [0.4.2](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.4.1...evaluator/v0.4.2) (2026-09-11)


### Bug Fixes

* **deps:** update ghcr.io/kguardian-dev/kguardian/controller docker tag to v1.14.0 - abandoned ([#1548](https://github.com/kguardian-dev/kguardian/issues/1548)) ([cb1e700](https://github.com/kguardian-dev/kguardian/commit/cb1e70055500d7b155935565aaf0d1b6c85f44ac))

## [0.4.1](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.4.0...evaluator/v0.4.1) (2026-09-08)


### Bug Fixes

* say why a connection was blocked instead of assuming a policy did it ([#1481](https://github.com/kguardian-dev/kguardian/issues/1481)) ([dbdb10c](https://github.com/kguardian-dev/kguardian/commit/dbdb10c212bbdb3219dc21dd0ab6f5fe1c84ccbf))

## [0.4.0](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.3.5...evaluator/v0.4.0) (2026-09-01)


### Features

* capture IPv6 traffic and emit /128 peer rules ([#1370](https://github.com/kguardian-dev/kguardian/issues/1370)) ([c1bbf51](https://github.com/kguardian-dev/kguardian/commit/c1bbf51c0d9d8d2f8216081fbb7d6aa113541a5f))

## [0.3.5](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.3.4...evaluator/v0.3.5) (2026-08-31)


### Bug Fixes

* **deps:** update kubernetes monorepo to v0.36.4 ([#1312](https://github.com/kguardian-dev/kguardian/issues/1312)) ([090b547](https://github.com/kguardian-dev/kguardian/commit/090b5473212e7f112ce7f3129335b25455f7e2e9))
* **deps:** update kubernetes monorepo to v0.37.0 ([#1330](https://github.com/kguardian-dev/kguardian/issues/1330)) ([a369619](https://github.com/kguardian-dev/kguardian/commit/a36961950bfe19bf883ce4892d9fc857d68c72fc))
* **deps:** update module github.com/sirupsen/logrus to v1.10.0 ([#1289](https://github.com/kguardian-dev/kguardian/issues/1289)) ([940b755](https://github.com/kguardian-dev/kguardian/commit/940b75501e90a1b7ba22f67a4f67998d920a4faf))
* **deps:** update module github.com/sirupsen/logrus to v1.10.1 ([#1300](https://github.com/kguardian-dev/kguardian/issues/1300)) ([edd550a](https://github.com/kguardian-dev/kguardian/commit/edd550aba54d73d94f5fab7fe38cdb6a1c412750))
* **deps:** update module github.com/sirupsen/logrus to v1.10.2 ([#1325](https://github.com/kguardian-dev/kguardian/issues/1325)) ([b9b5d12](https://github.com/kguardian-dev/kguardian/commit/b9b5d124c7c9cabe6bb5872663ba97f0e0f369ec))

## [0.3.4](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.3.3...evaluator/v0.3.4) (2026-08-12)


### Bug Fixes

* **deps:** bump golang.org/x/net to v0.55.0 (security) ([#1263](https://github.com/kguardian-dev/kguardian/issues/1263)) ([027717c](https://github.com/kguardian-dev/kguardian/commit/027717c08afc7d18a8fc16c4033bec5d81513546))

## [0.3.3](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.3.2...evaluator/v0.3.3) (2026-07-23)


### Bug Fixes

* **deps:** update kubernetes monorepo to v0.36.3 ([#1145](https://github.com/kguardian-dev/kguardian/issues/1145)) ([0d8b8cc](https://github.com/kguardian-dev/kguardian/commit/0d8b8cc06326656a11edeb7f5bfdaa67d84d09f5))

## [0.3.2](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.3.1...evaluator/v0.3.2) (2026-06-29)


### Bug Fixes

* **deps:** update kubernetes monorepo to v0.36.2 ([#956](https://github.com/kguardian-dev/kguardian/issues/956)) ([0ee2bf2](https://github.com/kguardian-dev/kguardian/commit/0ee2bf22fa1049bfd5de48be509ae3d9a7a76eeb))

## [0.3.1](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.3.0...evaluator/v0.3.1) (2026-06-08)


### Bug Fixes

* **deps:** update kubernetes monorepo to v0.36.1 ([#893](https://github.com/kguardian-dev/kguardian/issues/893)) ([9f837c1](https://github.com/kguardian-dev/kguardian/commit/9f837c10c4464a903e75483dbc78490202cd69c5))

## [0.3.0](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.2.2...evaluator/v0.3.0) (2026-06-01)


### Features

* massive-uplift production hardening release ([#888](https://github.com/kguardian-dev/kguardian/issues/888)) ([176a160](https://github.com/kguardian-dev/kguardian/commit/176a160ae4f63baf46a6b5372a2b91040c28961f))

## [0.2.2](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.2.1...evaluator/v0.2.2) (2026-05-09)


### Bug Fixes

* **controller:** one-shot warn instead of stderr-flood on ring-buffer receiver close ([846d04d](https://github.com/kguardian-dev/kguardian/commit/846d04db1cb509659d18bba0f614d4bd9bf9e5e9))
* **evaluator,controller:** two log-spam sources reported in the wild ([#880](https://github.com/kguardian-dev/kguardian/issues/880)) ([541b1dc](https://github.com/kguardian-dev/kguardian/commit/541b1dc301f585e0eaf8acc252f4863308414ac4))

## [0.2.1](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.2.0...evaluator/v0.2.1) (2026-05-09)


### Bug Fixes

* **evaluator:** plug informer-goroutine leak on cache-sync failure ([#872](https://github.com/kguardian-dev/kguardian/issues/872)) ([65ae885](https://github.com/kguardian-dev/kguardian/commit/65ae8851a9ac7f6c6ee1c67474bdde20671583cb))

## [0.2.0](https://github.com/kguardian-dev/kguardian/compare/evaluator/v0.1.0...evaluator/v0.2.0) (2026-05-07)


### Features

* AuditNetworkPolicy — preview NetworkPolicy impact, end-to-end ([#851](https://github.com/kguardian-dev/kguardian/issues/851)) ([05acd27](https://github.com/kguardian-dev/kguardian/commit/05acd270883a0555384d9701be47c0b5503793e0))
