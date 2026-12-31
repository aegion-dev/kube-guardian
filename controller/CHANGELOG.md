# Changelog

## [1.18.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.17.2...controller/v1.18.0) (2026-12-31)


### Features

* check how kubelets and the control plane are configured ([#2212](https://github.com/kguardian-dev/kguardian/issues/2212)) ([646cb35](https://github.com/kguardian-dev/kguardian/commit/646cb358e05c8395c201d0b3ba2022abc263a104))
* choose how much of a pod's traffic is recorded ([#2310](https://github.com/kguardian-dev/kguardian/issues/2310)) ([46f839f](https://github.com/kguardian-dev/kguardian/commit/46f839f58237a4c474e7ca050a796aa026c8c45d))
* compare the files of running containers with ClamAV's malware signatures ([#2242](https://github.com/kguardian-dev/kguardian/issues/2242)) ([ef3f633](https://github.com/kguardian-dev/kguardian/commit/ef3f633513c85307901c66ea6c76eaf5a79731c4))
* connections that were already open are on the map, and what DaemonSet pods do ([#2314](https://github.com/kguardian-dev/kguardian/issues/2314)) ([7346971](https://github.com/kguardian-dev/kguardian/commit/73469715cceb0cc863f0ede95062f7f4353c6fae))
* **controller:** report or refuse programs the image did not ship ([#2224](https://github.com/kguardian-dev/kguardian/issues/2224)) ([4b599bc](https://github.com/kguardian-dev/kguardian/commit/4b599bc6422af5b8f9dfcc37c3a0b254e7631a5f))
* **controller:** treat the runs of a one-off Job as one workload ([#2235](https://github.com/kguardian-dev/kguardian/issues/2235)) ([856554f](https://github.com/kguardian-dev/kguardian/commit/856554f50836fae9013b7c294db85b84ce3ad48a)), refs [#2073](https://github.com/kguardian-dev/kguardian/issues/2073)
* count agent writes that are about another node ([#2240](https://github.com/kguardian-dev/kguardian/issues/2240)) ([954f310](https://github.com/kguardian-dev/kguardian/commit/954f3105973523f062c10e8baa31ec39fd99cb54)), refs [#1500](https://github.com/kguardian-dev/kguardian/issues/1500)
* detect whether Cilium and Calico enforce network policies ([#2207](https://github.com/kguardian-dev/kguardian/issues/2207)) ([ddf7ab0](https://github.com/kguardian-dev/kguardian/commit/ddf7ab07747960d0c1be13c60845979700896028))
* evaluate probe and lifecycle hosts so a Pod Security level can be confirmed ([#2191](https://github.com/kguardian-dev/kguardian/issues/2191)) ([050a20c](https://github.com/kguardian-dev/kguardian/commit/050a20c02996bd5dd7de79e6417e2d679876f26c))
* evaluate the extended Pod Security Standards checks ([#2180](https://github.com/kguardian-dev/kguardian/issues/2180)) ([ff56e26](https://github.com/kguardian-dev/kguardian/commit/ff56e2620d3a96842a9c722efdfe5f47714f0618)), refs [#1533](https://github.com/kguardian-dev/kguardian/issues/1533)
* find known vulnerabilities in the nodes' own packages ([#2214](https://github.com/kguardian-dev/kguardian/issues/2214)) ([68f0671](https://github.com/kguardian-dev/kguardian/commit/68f0671889c30309ca8fb61cf1fde03d1ec557b7))
* find secrets in the ConfigMaps running pods use ([#2218](https://github.com/kguardian-dev/kguardian/issues/2218)) ([1e337cd](https://github.com/kguardian-dev/kguardian/commit/1e337cd878065948719c41b07662ac36448fada8))
* find secrets in the files of running images ([#2219](https://github.com/kguardian-dev/kguardian/issues/2219)) ([e4ced98](https://github.com/kguardian-dev/kguardian/commit/e4ced98c3f46f03815bbc0382ac8efc06518a884))
* find secrets written in plain text into workload settings ([#2216](https://github.com/kguardian-dev/kguardian/issues/2216)) ([684cfde](https://github.com/kguardian-dev/kguardian/commit/684cfde499e0179fe5e1799f5460fb768558c96a))
* refuse or report connections that no network policy allows ([#2245](https://github.com/kguardian-dev/kguardian/issues/2245)) ([3b2eb76](https://github.com/kguardian-dev/kguardian/commit/3b2eb7618768f10e31356254c602e6dd1ae44752))
* report changes to programs, logins and other files that matter ([#2241](https://github.com/kguardian-dev/kguardian/issues/2241)) ([cb8c5b8](https://github.com/kguardian-dev/kguardian/commit/cb8c5b8330f201226af2e87a662ba26d5ed5ce25))
* scan images in CI with kguardian-scan, and remove the kubectl plugin ([#2333](https://github.com/kguardian-dev/kguardian/issues/2333)) ([1248f15](https://github.com/kguardian-dev/kguardian/commit/1248f159d83075163449393c38a9188c694b8d0c))
* show the names behind addresses outside the cluster ([#2254](https://github.com/kguardian-dev/kguardian/issues/2254)) ([ef2a44d](https://github.com/kguardian-dev/kguardian/commit/ef2a44db26c5689e24475e1cbbc8d2de86c16512))
* show what the connection guard refused or reported ([#2247](https://github.com/kguardian-dev/kguardian/issues/2247)) ([6ee09fa](https://github.com/kguardian-dev/kguardian/commit/6ee09faffc15640741145cfcfa4d3bea8f3e5e83))
* show what the exec guard refused, and warn about it ([#2225](https://github.com/kguardian-dev/kguardian/issues/2225)) ([4952da2](https://github.com/kguardian-dev/kguardian/commit/4952da2b261e36d64abc6d139179c93b58d27c05))
* suggest CPU and memory requests from what containers used ([#2248](https://github.com/kguardian-dev/kguardian/issues/2248)) ([856319c](https://github.com/kguardian-dev/kguardian/commit/856319c1f7e94f596bbfd8ed17599a8a1553a346))
* tell whether a ServiceAccount token is mounted ([#2229](https://github.com/kguardian-dev/kguardian/issues/2229)) ([b971b02](https://github.com/kguardian-dev/kguardian/commit/b971b026239795c44fbea3ecf4ee253c88881a48))
* UDP that arrives at a pod is recorded, and a server's replies are not ([#2313](https://github.com/kguardian-dev/kguardian/issues/2313)) ([36a97fd](https://github.com/kguardian-dev/kguardian/commit/36a97fd7a0bc9a01e89dd0ffd6002b06c09b2afe))


### Bug Fixes

* a deleted Service is no longer listed ([#2330](https://github.com/kguardian-dev/kguardian/issues/2330)) ([14456fb](https://github.com/kguardian-dev/kguardian/commit/14456fbf0f9c5fe8fb6e69e043d9f355bd3b618b))
* a flow says when it was last seen, not only when it was first ([#2321](https://github.com/kguardian-dev/kguardian/issues/2321)) ([5963f4c](https://github.com/kguardian-dev/kguardian/commit/5963f4cf1c6de9f870943912daf9364b77b36d18))
* an older Controller's host-network traffic is not stored ([#2319](https://github.com/kguardian-dev/kguardian/issues/2319)) ([3f04539](https://github.com/kguardian-dev/kguardian/commit/3f04539c4090ba538548ee2a59c890459be41a28))
* **broker:** keep a new pod's flows on a reused address ([#2258](https://github.com/kguardian-dev/kguardian/issues/2258)) ([c003a24](https://github.com/kguardian-dev/kguardian/commit/c003a242d39cc1f6c329c89c8bed99e1d3b484de))
* **broker:** keep pods of one name in different namespaces apart ([#2300](https://github.com/kguardian-dev/kguardian/issues/2300)) ([41632c4](https://github.com/kguardian-dev/kguardian/commit/41632c4674c9716f76697ced74ae7fe06d62cf0d))
* **controller:** catalog the images of static pods ([#2227](https://github.com/kguardian-dev/kguardian/issues/2227)) ([7284095](https://github.com/kguardian-dev/kguardian/commit/7284095e7e6c0f1139b705b4c0ded4faea7a17ca))
* **controller:** close two ways past the exec guard ([#2232](https://github.com/kguardian-dev/kguardian/issues/2232)) ([df07904](https://github.com/kguardian-dev/kguardian/commit/df07904c23a6883fb062eee32f6e00c80a3f6b68))
* **controller:** do not lose flows while the Broker is away ([#2233](https://github.com/kguardian-dev/kguardian/issues/2233)) ([327cf3b](https://github.com/kguardian-dev/kguardian/commit/327cf3b826e1afff47a7e854f15e08a427b9a3a3)), refs [#1523](https://github.com/kguardian-dev/kguardian/issues/1523) [#1504](https://github.com/kguardian-dev/kguardian/issues/1504)
* current safe sysctls, and patching pods and sidecars count ([#2323](https://github.com/kguardian-dev/kguardian/issues/2323)) ([133fe50](https://github.com/kguardian-dev/kguardian/commit/133fe50f8f362ab221207c0ac359bc2363be6a57))
* **deps:** update kube to 5.3 and k8s-openapi to 0.29 ([#2280](https://github.com/kguardian-dev/kguardian/issues/2280)) ([de3eb6d](https://github.com/kguardian-dev/kguardian/commit/de3eb6d0db406661ca420bda0a1c1291386342cf))
* **deps:** update libbpf-rs and libbpf-cargo to 0.28 and libbpf-sys to 2.0 ([#2155](https://github.com/kguardian-dev/kguardian/issues/2155)) ([28dbf0e](https://github.com/kguardian-dev/kguardian/commit/28dbf0eaccedff76ff57a074a531379cc858768a))
* each pod on the node's network has its own connections ([#2317](https://github.com/kguardian-dev/kguardian/issues/2317)) ([34dbff8](https://github.com/kguardian-dev/kguardian/commit/34dbff8e2abe88a01b871fb968ba4ad1a05cbc88))
* headless Services are no warning ([#2305](https://github.com/kguardian-dev/kguardian/issues/2305)) ([ad8bd91](https://github.com/kguardian-dev/kguardian/commit/ad8bd9134a999cc5d6ceb801728559ae115a3783))
* recognise overlayfs on kernels built with link-time optimisation ([#2246](https://github.com/kguardian-dev/kguardian/issues/2246)) ([acd31a7](https://github.com/kguardian-dev/kguardian/commit/acd31a7c550283749a95002a85f760b240de690f))
* record what a pod connects to before it is ready ([#2331](https://github.com/kguardian-dev/kguardian/issues/2331)) ([6566015](https://github.com/kguardian-dev/kguardian/commit/65660157fc3a3575b76932071d239889d153320b))
* refuse follow-ups while Broker auth is off, and never pass on a caller's token ([#2291](https://github.com/kguardian-dev/kguardian/issues/2291)) ([d5dc860](https://github.com/kguardian-dev/kguardian/commit/d5dc860356f8d5c79ed22c2d39f7013f6620dd6a))

## [1.17.2](https://github.com/kguardian-dev/kguardian/compare/controller/v1.17.1...controller/v1.17.2) (2026-09-30)


### Bug Fixes

* **broker:** update Rust dependencies with known advisories and replace dotenv ([#1893](https://github.com/kguardian-dev/kguardian/issues/1893)) ([1eaf7bb](https://github.com/kguardian-dev/kguardian/commit/1eaf7bb7a559e617702a1a51be6917723b456f26))
* **controller:** trim runtime images of packages that only carry CVEs ([#1892](https://github.com/kguardian-dev/kguardian/issues/1892)) ([c637532](https://github.com/kguardian-dev/kguardian/commit/c6375324637b2dfa5ac3734153c0779774292c2d))

## [1.17.1](https://github.com/kguardian-dev/kguardian/compare/controller/v1.17.0...controller/v1.17.1) (2026-09-30)


### Bug Fixes

* **controller:** forward the cataloger's ctime_dropped_sample in the stats ([2215d77](https://github.com/kguardian-dev/kguardian/commit/2215d771cfaa0e06fa14a26841b7087b2f80c248))
* **controller:** forward the cataloger's sample of runtime-changed paths ([#1878](https://github.com/kguardian-dev/kguardian/issues/1878)) ([2215d77](https://github.com/kguardian-dev/kguardian/commit/2215d771cfaa0e06fa14a26841b7087b2f80c248))

## [1.17.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.16.2...controller/v1.17.0) (2026-09-30)


### Features

* **controller:** catalog node SBOMs through the cataloger worker ([#1850](https://github.com/kguardian-dev/kguardian/issues/1850)) ([07b1e62](https://github.com/kguardian-dev/kguardian/commit/07b1e6207cce9facd3ab11741b03be2ff3df78d9))

## [1.16.2](https://github.com/kguardian-dev/kguardian/compare/controller/v1.16.1...controller/v1.16.2) (2026-09-28)


### Bug Fixes

* **controller:** budget the pod loops and fail a stalled resync loudly ([9ee50d6](https://github.com/kguardian-dev/kguardian/commit/9ee50d6e784134c831da8933740f62bc5674f01a))
* **controller:** budget the pod loops and surface nodes that stop reporting pods ([43cbb55](https://github.com/kguardian-dev/kguardian/commit/43cbb55eda9c9a111464819924bf7d90c4284285))

## [1.16.1](https://github.com/kguardian-dev/kguardian/compare/controller/v1.16.0...controller/v1.16.1) (2026-09-27)


### Bug Fixes

* **controller:** prune departed nodes from SeccompProfile status ([#1743](https://github.com/kguardian-dev/kguardian/issues/1743)) ([df0d475](https://github.com/kguardian-dev/kguardian/commit/df0d4752c40052eaf798740a7ce667e4a258ad69))
* name the aarch64 seccomp architecture SCMP_ARCH_AARCH64 so arm64 pods can start ([#1742](https://github.com/kguardian-dev/kguardian/issues/1742)) ([acb1cbd](https://github.com/kguardian-dev/kguardian/commit/acb1cbda8068ede73f37a30acf13787fa2485e01))
* stop seccomp distribution scaling database load with nodes times CRs ([#1744](https://github.com/kguardian-dev/kguardian/issues/1744)) ([ea9b6e8](https://github.com/kguardian-dev/kguardian/commit/ea9b6e899fe2bf1dc9500d254629d642a15c16f7))

## [1.16.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.15.1...controller/v1.16.0) (2026-09-27)


### Features

* **controller:** count capability checks per container ([8cb5b09](https://github.com/kguardian-dev/kguardian/commit/8cb5b09a43f301d7f95047f64d400d2053366358))
* **controller:** per-container exec and library inventory ([5f74268](https://github.com/kguardian-dev/kguardian/commit/5f74268b855619b51768411100e45ea5169a459a))
* **controller:** report container image identity and security context ([d187fcf](https://github.com/kguardian-dev/kguardian/commit/d187fcf282a987f05e3d28a5abc6c43c9b429159))
* **controller:** report each container's state with its image identity ([7b722f3](https://github.com/kguardian-dev/kguardian/commit/7b722f3487aab298c3ccde6f189a20fb127159d1))
* **controller:** runtime inventory coverage heartbeats ([e9ac4e8](https://github.com/kguardian-dev/kguardian/commit/e9ac4e874f1da2c15471b6c3404c59fd6c61fa96))


### Bug Fixes

* **controller:** a backfill cut short by the maps cap marks the container incomplete ([9bf43ef](https://github.com/kguardian-dev/kguardian/commit/9bf43ef89f43fbf96a48967892cbe67564a9bea7))
* **controller:** a failed link-count read is not a sealed executable; stricter vmtest-command lint ([64375c3](https://github.com/kguardian-dev/kguardian/commit/64375c3d445726ff03e8c5969bdbcb9799aa8a42))
* **controller:** capability probe decides runtime setup by provenance, records non-audited checks, skips nested user namespaces ([3693026](https://github.com/kguardian-dev/kguardian/commit/369302671664217da5da420d4fe907fb74ca252f))
* **controller:** capability probe setup and user namespace rules match real runtimes; its VM test can no longer skip ([78d4ae8](https://github.com/kguardian-dev/kguardian/commit/78d4ae8adeff50ec5b3e648fa163552561285289))
* **controller:** capture pending containers before trusting a recycled netns ([2fc30e0](https://github.com/kguardian-dev/kguardian/commit/2fc30e03c41fc77fb0e6b55066698d0131287b24))
* **controller:** count lost runtime events, re-report files changed in place, backfill off the event task ([289e716](https://github.com/kguardian-dev/kguardian/commit/289e716ba3e34256f458d73c527d6334b8edf95f))
* **controller:** credit syscalls only to tasks in the pod's own cgroup ([a1ce650](https://github.com/kguardian-dev/kguardian/commit/a1ce65059a061de45ffd62f95deceba2ad928bf3))
* **controller:** gate, runtime and sandbox exclusions, reliable retirement for startup capture ([0084897](https://github.com/kguardian-dev/kguardian/commit/0084897b56bc8ec34cc3c27c86f460e3de094007))
* **controller:** keep cgroup parse and event scratch private to the task ([7481ecc](https://github.com/kguardian-dev/kguardian/commit/7481ecce31de40dad5094f01c0fde7661a0f4938))
* **controller:** keep syscall capture if the startup-capture program fails to load ([babfa12](https://github.com/kguardian-dev/kguardian/commit/babfa12206907bb0558ca7973740fbadeeb447ae))
* **controller:** keep the cgroup parser state off the BPF stack so the ownership gate works on 6.1 ([#1685](https://github.com/kguardian-dev/kguardian/issues/1685)) ([a50c78a](https://github.com/kguardian-dev/kguardian/commit/a50c78a25d3c300c49e6e31ac962932f4949224b))
* **controller:** load the ownership gate on 6.15+ kernels and degrade instead of crashlooping ([16becb3](https://github.com/kguardian-dev/kguardian/commit/16becb32cbb427c6f7576b4c7a5b7cc2435b9ca3))
* **controller:** lost container lookups are counted and re-reported; syscall gate keeps per-CPU parse state ([7fe1401](https://github.com/kguardian-dev/kguardian/commit/7fe14017991ba9916246c7a131c7e3ebd86051a7))
* **controller:** per-incarnation syscall sets and netns unregistration of finished pods ([a948b37](https://github.com/kguardian-dev/kguardian/commit/a948b379a06b5983624dfdbb3853eb75f5a7ed26))
* **controller:** re-post pods that are not Ready ([15df46a](https://github.com/kguardian-dev/kguardian/commit/15df46a00a2f66533206b6a20f20fa579fd1dd37))
* **controller:** register containers at creation to capture startup syscalls ([1bc7443](https://github.com/kguardian-dev/kguardian/commit/1bc7443e8868ae45159c5b6e1fcc3b2e6445de42))
* **controller:** runtime setup excludes neither hostPID orphans nor a runtime merely named runc ([fa337e0](https://github.com/kguardian-dev/kguardian/commit/fa337e052725fcc2a77504e070d6002224b6fef7))
* **controller:** send the broker token on every request ([251fcf2](https://github.com/kguardian-dev/kguardian/commit/251fcf2d228a3c3ac9867de6b251be4e104e4fe6))
* **controller:** skip the syscall pre-filter list for runtime setup by provenance, not by name ([d3cd1b5](https://github.com/kguardian-dev/kguardian/commit/d3cd1b5d7b22d9967fb8703e01ed4b0cb0c76890))
* **runtime-inventory:** a controller restart ends the gap-free coverage run ([2524713](https://github.com/kguardian-dev/kguardian/commit/2524713387a180cf84dbd9999180ba9a18eca952))

## [1.15.1](https://github.com/kguardian-dev/kguardian/compare/controller/v1.15.0...controller/v1.15.1) (2026-09-23)


### Bug Fixes

* **controller:** read one broker profile per CR instead of the cluster list every pass ([#1632](https://github.com/kguardian-dev/kguardian/issues/1632)) ([89a74de](https://github.com/kguardian-dev/kguardian/commit/89a74def897702056c6d2d24fe0a45b0af6ba171))

## [1.15.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.14.0...controller/v1.15.0) (2026-09-14)


### Features

* capture kernel seccomp verdicts and surface them as denials ([#1574](https://github.com/kguardian-dev/kguardian/issues/1574)) ([0db143c](https://github.com/kguardian-dev/kguardian/commit/0db143cb2643756ad0b78f5c7133f7753e91f61d))

## [1.14.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.13.0...controller/v1.14.0) (2026-09-11)


### Features

* live compute gauges and noisy-neighbour detection ([#1531](https://github.com/kguardian-dev/kguardian/issues/1531)) ([62959c2](https://github.com/kguardian-dev/kguardian/commit/62959c2be3d1fb71611c0ab77308a5d56af6ac91))


### Bug Fixes

* **broker:** stop the seccomp profile list allocating per syscall name ([1cae69b](https://github.com/kguardian-dev/kguardian/commit/1cae69bba1d5170c6d06f7249861c874955a6a94))
* **controller:** map k3s:// providerID to baremetal in telemetry facts ([#1528](https://github.com/kguardian-dev/kguardian/issues/1528)) ([ebac67a](https://github.com/kguardian-dev/kguardian/commit/ebac67a040c0a14224c1a921fd44935b61ba6d4d))
* stop the seccomp profile list allocating per-name, and admit it to the read budget ([f03903f](https://github.com/kguardian-dev/kguardian/commit/f03903f3a106fe3faafecbbac37f2b7fae7f68fe))

## [1.13.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.12.1...controller/v1.13.0) (2026-09-08)


### ⚠ BREAKING CHANGES

* database.persistence.preUpgradeBackup now defaults to false. Installs relying on the pre-upgrade pg_dumpall will no longer get one. Set `database.persistence.preUpgradeBackup=true` to restore the previous behaviour, noting that the dump goes to container stdout and therefore into whatever aggregates pod logs.

### Features

* detect AWS VPC CNI and align the policy builder with what the cluster enforces ([#1478](https://github.com/kguardian-dev/kguardian/issues/1478)) ([231fe4a](https://github.com/kguardian-dev/kguardian/commit/231fe4a1b7196bdaa93b3429bc454d6c9c774f1d))


### Bug Fixes

* say why a connection was blocked instead of assuming a policy did it ([#1481](https://github.com/kguardian-dev/kguardian/issues/1481)) ([dbdb10c](https://github.com/kguardian-dev/kguardian/commit/dbdb10c212bbdb3219dc21dd0ab6f5fe1c84ccbf))
* stop losing observed flows, reject unusable seccomp profiles, and correct unsafe chart defaults ([#1503](https://github.com/kguardian-dev/kguardian/issues/1503)) ([4a504ef](https://github.com/kguardian-dev/kguardian/commit/4a504ef3f17b6344d504c6dcb4ffe46028477ffc))
* stop silently dropping observed flows and bound broker reads ([#1473](https://github.com/kguardian-dev/kguardian/issues/1473)) ([00d8f00](https://github.com/kguardian-dev/kguardian/commit/00d8f004a28bc6c449ea9befaa356e023047581f))
* supervise controller subsystems independently and bound every await ([#1477](https://github.com/kguardian-dev/kguardian/issues/1477)) ([f295679](https://github.com/kguardian-dev/kguardian/commit/f2956796181e103aa62bb58ab8b4f4c3895e14f8))

## [1.12.1](https://github.com/kguardian-dev/kguardian/compare/controller/v1.12.0...controller/v1.12.1) (2026-09-03)


### Bug Fixes

* resolve peer identity at ingest and guard by-IP attribution on pod start time ([#1447](https://github.com/kguardian-dev/kguardian/issues/1447)) ([fb6dfed](https://github.com/kguardian-dev/kguardian/commit/fb6dfed55a4be4990ba3f5358764ad3e50a0687b))
* resolve peer identity at ingest and guard by-IP attribution on pod start time ([#1447](https://github.com/kguardian-dev/kguardian/issues/1447)) ([fb6dfed](https://github.com/kguardian-dev/kguardian/commit/fb6dfed55a4be4990ba3f5358764ad3e50a0687b))


### Documentation

* peer-attribution concepts page, API reference, UPGRADING. ([fb6dfed](https://github.com/kguardian-dev/kguardian/commit/fb6dfed55a4be4990ba3f5358764ad3e50a0687b))

## [1.12.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.11.0...controller/v1.12.0) (2026-09-03)


### Features

* per-workload seccomp profile distribution ([#1418](https://github.com/kguardian-dev/kguardian/issues/1418)) ([c93c9b4](https://github.com/kguardian-dev/kguardian/commit/c93c9b44cf54a3bffefd6a378ffc1b1c12afaf9a))
* tiered syscall capture and CR-driven seccomp profile distribution ([2f0b513](https://github.com/kguardian-dev/kguardian/commit/2f0b5133e2921d36c182863dbdae2d7e1ef0c5d7))
* tiered syscall capture and CR-driven seccomp profile distribution ([#1427](https://github.com/kguardian-dev/kguardian/issues/1427)) ([2f0b513](https://github.com/kguardian-dev/kguardian/commit/2f0b5133e2921d36c182863dbdae2d7e1ef0c5d7))


### Bug Fixes

* Cilium policies carry the namespace label for cross-namespace peers ([515de3d](https://github.com/kguardian-dev/kguardian/commit/515de3db9c9607ea2381fad0ab394cb732b169b0))
* record traffic to node IPs and render host-network peers correctly ([515de3d](https://github.com/kguardian-dev/kguardian/commit/515de3db9c9607ea2381fad0ab394cb732b169b0))
* record traffic to node IPs and render host-network peers correctly ([#1431](https://github.com/kguardian-dev/kguardian/issues/1431)) ([515de3d](https://github.com/kguardian-dev/kguardian/commit/515de3db9c9607ea2381fad0ab394cb732b169b0))

## [1.11.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.10.1...controller/v1.11.0) (2026-09-02)


### Features

* **controller:** derive and report node environment facts ([3355990](https://github.com/kguardian-dev/kguardian/commit/3355990958d62e917cd2d18a4a8c934295aaca4e))
* **telemetry:** report environment signals in the check-in ([fcab3f4](https://github.com/kguardian-dev/kguardian/commit/fcab3f4bcd415e0485a2c982f2ac11e91e5e0aab))

## [1.10.1](https://github.com/kguardian-dev/kguardian/compare/controller/v1.10.0...controller/v1.10.1) (2026-09-01)


### Bug Fixes

* classify TCP direction from socket state, not a port heuristic ([593e925](https://github.com/kguardian-dev/kguardian/commit/593e9253655fa8f6ebf848018dbd3e6e57fc84b8))
* **controller:** classify TCP direction from socket state, not a port heuristic ([cd489ad](https://github.com/kguardian-dev/kguardian/commit/cd489ad55be5da6d6b0adfdbbd54b346d55b8700))

## [1.10.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.9.4...controller/v1.10.0) (2026-09-01)


### Features

* capture IPv6 traffic and emit /128 peer rules ([#1370](https://github.com/kguardian-dev/kguardian/issues/1370)) ([c1bbf51](https://github.com/kguardian-dev/kguardian/commit/c1bbf51c0d9d8d2f8216081fbb7d6aa113541a5f))

## [1.9.4](https://github.com/kguardian-dev/kguardian/compare/controller/v1.9.3...controller/v1.9.4) (2026-08-31)


### Bug Fixes

* **controller:** drain the pod-watcher queues instead of taking one per poll ([8395122](https://github.com/kguardian-dev/kguardian/commit/8395122b6c7541a5b130c4ac1b3a794e9c7fa9ff))
* **controller:** stop a DashMap guard being held across await ([ca61273](https://github.com/kguardian-dev/kguardian/commit/ca612734ce9aaa3b09cab81eba8b4d248af16ccb))

## [1.9.3](https://github.com/kguardian-dev/kguardian/compare/controller/v1.9.2...controller/v1.9.3) (2026-08-12)


### Bug Fixes

* **deps:** patch vulnerable Rust transitives in broker + controller (security) ([#1264](https://github.com/kguardian-dev/kguardian/issues/1264)) ([b5f3117](https://github.com/kguardian-dev/kguardian/commit/b5f3117a717ee46dfff18d291a3352b9bb8b8e98))

## [1.9.2](https://github.com/kguardian-dev/kguardian/compare/controller/v1.9.1...controller/v1.9.2) (2026-08-06)


### Bug Fixes

* **deps:** update rust crate libbpf-rs to 0.27.0 ([#1227](https://github.com/kguardian-dev/kguardian/issues/1227)) ([099b0ff](https://github.com/kguardian-dev/kguardian/commit/099b0ffcbd44ce5ad4cd85c10eaf63be60f8dc3b))

## [1.9.1](https://github.com/kguardian-dev/kguardian/compare/controller/v1.9.0...controller/v1.9.1) (2026-06-29)


### Bug Fixes

* **deps:** update rust crate kube to v4 and k8s-openapi to 0.28 ([#981](https://github.com/kguardian-dev/kguardian/issues/981)) ([134586b](https://github.com/kguardian-dev/kguardian/commit/134586b5988d6d1a3f11c36bd944b921f489bd47))

## [1.9.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.8.2...controller/v1.9.0) (2026-06-01)


### Features

* massive-uplift production hardening release ([#888](https://github.com/kguardian-dev/kguardian/issues/888)) ([176a160](https://github.com/kguardian-dev/kguardian/commit/176a160ae4f63baf46a6b5372a2b91040c28961f))

## [1.8.2](https://github.com/kguardian-dev/kguardian/compare/controller/v1.8.1...controller/v1.8.2) (2026-05-09)


### Bug Fixes

* **controller:** one-shot warn instead of stderr-flood on ring-buffer receiver close ([846d04d](https://github.com/kguardian-dev/kguardian/commit/846d04db1cb509659d18bba0f614d4bd9bf9e5e9))
* **deps:** update rust crate containerd-client to 0.9.0 ([#809](https://github.com/kguardian-dev/kguardian/issues/809)) ([75b79e3](https://github.com/kguardian-dev/kguardian/commit/75b79e3843ef7bd73fd1dab40ec45ef28b6118b5))
* **evaluator,controller:** two log-spam sources reported in the wild ([#880](https://github.com/kguardian-dev/kguardian/issues/880)) ([541b1dc](https://github.com/kguardian-dev/kguardian/commit/541b1dc301f585e0eaf8acc252f4863308414ac4))

## [1.8.1](https://github.com/kguardian-dev/kguardian/compare/controller/v1.8.0...controller/v1.8.1) (2026-03-01)


### Bug Fixes

* **ci:** fix release-please extra-files paths and sync VERSION files ([#692](https://github.com/kguardian-dev/kguardian/issues/692)) ([452bcad](https://github.com/kguardian-dev/kguardian/commit/452bcad0f8a13388f758569036e239bf3776036b))
* make containerd socket path configurable for k3s compatibility ([#708](https://github.com/kguardian-dev/kguardian/issues/708)) ([0017105](https://github.com/kguardian-dev/kguardian/commit/001710534c0e936f10fba8e7962137f8d481f5eb))

## [1.8.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.7.0...controller/v1.8.0) (2026-02-22)


### Features

* Update fix containerd-client for arm arch ([#678](https://github.com/kguardian-dev/kguardian/issues/678)) ([ee4b2ab](https://github.com/kguardian-dev/kguardian/commit/ee4b2ab6ae89fbaffb0050e41a7faba6fb754c23))
* Upgrade crates ([#664](https://github.com/kguardian-dev/kguardian/issues/664)) ([0f8e1e0](https://github.com/kguardian-dev/kguardian/commit/0f8e1e0744d644bb5b588ceaaa740d07fbb514e8))
* Upgrade libbpf & containerd-client crates ([#676](https://github.com/kguardian-dev/kguardian/issues/676)) ([82c2dde](https://github.com/kguardian-dev/kguardian/commit/82c2dde276316d1146e4b7db736fc5c4cf44af0e))


### Bug Fixes

* **frontend,llm-bridge,mcp-server:** remediate security, performance, and stability issues ([#670](https://github.com/kguardian-dev/kguardian/issues/670)) ([f319cc0](https://github.com/kguardian-dev/kguardian/commit/f319cc008a7134dc1b8382fbc8532696c5c8febe))

## [1.7.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.6.0...controller/v1.7.0) (2025-12-20)


### Features

* update rust crates ([#578](https://github.com/kguardian-dev/kguardian/issues/578)) ([8e07e0a](https://github.com/kguardian-dev/kguardian/commit/8e07e0a8b9caa68526f01fe90c0f27b1a23e6b38))

## [1.6.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.5.0...controller/v1.6.0) (2025-11-30)


### Features

* Store the pod owners selector label ([#509](https://github.com/kguardian-dev/kguardian/issues/509)) ([ac6641b](https://github.com/kguardian-dev/kguardian/commit/ac6641bcfd1321781e7e6dde098ce592fd9dd0b6))

## [1.5.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.4.0...controller/v1.5.0) (2025-11-11)


### Features

* Add a new field in pod_details to get store pod identity ([#467](https://github.com/kguardian-dev/kguardian/issues/467)) ([0d78fa2](https://github.com/kguardian-dev/kguardian/commit/0d78fa242da1ffd88c4c5f820546151cb11ac5e5))

## [1.4.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.3.0...controller/v1.4.0) (2025-11-06)


### Features

* minor performance improvements ([#434](https://github.com/kguardian-dev/kguardian/issues/434)) ([70a0704](https://github.com/kguardian-dev/kguardian/commit/70a0704b43c71567d8630dea7dce9ae1d516dfbd))
* Track pod liveliness in the cluster ([9b5b692](https://github.com/kguardian-dev/kguardian/commit/9b5b6920f495c3b40e073026e0bdfb75f496f101))

## [1.3.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.2.0...controller/v1.3.0) (2025-11-05)


### Features

* performance improvements ([#418](https://github.com/kguardian-dev/kguardian/issues/418)) ([3fcbbb8](https://github.com/kguardian-dev/kguardian/commit/3fcbbb8a227885fd61e0a26812d5a429aec24803))

## [1.2.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.1.1...controller/v1.2.0) (2025-11-01)


### Features

* Remove redundant code in packet drops ([#412](https://github.com/kguardian-dev/kguardian/issues/412)) ([bbc6382](https://github.com/kguardian-dev/kguardian/commit/bbc6382fa8c93b03187a4c8ce1580734731fdaeb))

## [1.1.1](https://github.com/kguardian-dev/kguardian/compare/controller/v1.1.0...controller/v1.1.1) (2025-11-01)


### Bug Fixes

* release-please changelogs ([bb81def](https://github.com/kguardian-dev/kguardian/commit/bb81defdfdde39a0f6f00761dfb2fbd4bf6cc79f))

## [1.1.0](https://github.com/kguardian-dev/kguardian/compare/controller/v1.0.0...controller/v1.1.0) (2025-11-01)


### Features

* Allow user to ignore the traffic from Daemonset pods ([f13d42e](https://github.com/kguardian-dev/kguardian/commit/f13d42ea769bf919aeba3b49474347f376e11c03))
* Allow users to ignore Namespace from being monitored ([ae96c2b](https://github.com/kguardian-dev/kguardian/commit/ae96c2b9943b01760779ed2a11536bdea29ded6d))
* cleanup and better error messages ([473c22b](https://github.com/kguardian-dev/kguardian/commit/473c22bfb891aaed1556f27a4aafb0817c9705ae))
* Code modularization ([f05926a](https://github.com/kguardian-dev/kguardian/commit/f05926a70a5c92b5a1aeece1efa99c250f867cac))
* Dont capture traffic if the dest is localhost ([0aec04c](https://github.com/kguardian-dev/kguardian/commit/0aec04c81c466fb140094d7147908829976e7b29))
* Dont capture traffic if the dest is localhost ([655fc8e](https://github.com/kguardian-dev/kguardian/commit/655fc8ee9fa56d26b4205584ff1b85513d3be2ef))
* Dont log traffic if src and dst are same ([29cd2b6](https://github.com/kguardian-dev/kguardian/commit/29cd2b652f467a889e50de505ed999fcbbf789e5))
* fix cargo clippy warning ([7810c4e](https://github.com/kguardian-dev/kguardian/commit/7810c4ee57ad19437ab84aebfb78b97e8544e86b))
* generate arch specific vmlinux bindings ([aa4a93e](https://github.com/kguardian-dev/kguardian/commit/aa4a93efb70c528c4d9d367f8f2efb71bdaa4058))
* generate arch specific vmlinux bindings ([e110cc2](https://github.com/kguardian-dev/kguardian/commit/e110cc273e5dc31e24475c0b41e988bcb316e401))
* Ignore daemonset ip in the ebpf ([266323e](https://github.com/kguardian-dev/kguardian/commit/266323eb3c37bc1f7fafd08b7c89f102428660a4))
* Netpol tracing using tracepoint ([b41ca0c](https://github.com/kguardian-dev/kguardian/commit/b41ca0c29d3e39f0b741a0edd628dcf0267a4abb))
* New program type-&gt; Tracepoint ([f1347a1](https://github.com/kguardian-dev/kguardian/commit/f1347a1a739b46a926fadda2983fef719174ebcf))
* optimize and reorganize ebpf code ([5a43010](https://github.com/kguardian-dev/kguardian/commit/5a430109626fc5ac04ef2d3652954a3e946c386c))
* reusable function ([d3be704](https://github.com/kguardian-dev/kguardian/commit/d3be704e2fd34cb92baae05f9605e948f7a46c32))
* Store syscall details in db ([934cab2](https://github.com/kguardian-dev/kguardian/commit/934cab22c591a4f443da5a33a720f8cce60cc15a))
* update packages ([8ac1788](https://github.com/kguardian-dev/kguardian/commit/8ac17889634e3fdfd73253de47a80c87a3d7c012))
* update udp probe ([d3512b6](https://github.com/kguardian-dev/kguardian/commit/d3512b62458556b4a99fa47d77a6780a4042a948))
* uplift crates and add caching to syscalls ([4b57c26](https://github.com/kguardian-dev/kguardian/commit/4b57c261df4b6ffa26841ad55693f0fa166c0e9c))
* use kprobe instead of tracepoints ([edfa05a](https://github.com/kguardian-dev/kguardian/commit/edfa05aff71e013dbe165aefeffa9198e11ab7cb))


### Bug Fixes

* Check if pod needs to ignore before the namespace is ignored ([2767fc2](https://github.com/kguardian-dev/kguardian/commit/2767fc24c565294e442839c9ea4bf54a68f3a789))
* clean dockerfile ([5941379](https://github.com/kguardian-dev/kguardian/commit/59413793f9cd48a5eb54540e6fc06bc2acbf7a4a))
* cleanup ([613f16a](https://github.com/kguardian-dev/kguardian/commit/613f16a89c24b4d3ff5e4d299da0ef61cd6260ae))
* deprecated types and remove unused files ([ada3945](https://github.com/kguardian-dev/kguardian/commit/ada394577c8d0539ad21f58f6289c5b36499b641))
* **deps:** update rust crate actix-web to v4.6.0 ([6f45faf](https://github.com/kguardian-dev/kguardian/commit/6f45fafff5089b866318a2f0d578bebf8d74fd66))
* **deps:** update rust crate actix-web to v4.6.0 ([3de2e08](https://github.com/kguardian-dev/kguardian/commit/3de2e08b2975b3cd10e07bcd69d7f2606866f6c7))
* **deps:** update rust crate actix-web to v4.7.0 ([bf2b9ac](https://github.com/kguardian-dev/kguardian/commit/bf2b9ac8f2c8cf332641abae3583ca1ff954603b))
* **deps:** update rust crate actix-web to v4.7.0 ([2e2768d](https://github.com/kguardian-dev/kguardian/commit/2e2768d54a7b3dc0e20eb49e25591ec0cde6edd0))
* **deps:** update rust crate anyhow to v1.0.98 ([b28d00b](https://github.com/kguardian-dev/kguardian/commit/b28d00bb30d3a128f26ab7587c5981a73cffc745))
* **deps:** update rust crate anyhow to v1.0.99 ([f22a03a](https://github.com/kguardian-dev/kguardian/commit/f22a03a124c43ce43b06b4e7e77e8a9b9363979c))
* **deps:** update rust crate chrono to v0.4.39 ([6cadd09](https://github.com/kguardian-dev/kguardian/commit/6cadd0922b08e1eab86a7804e684d4179fc3f6a2))
* **deps:** update rust crate chrono to v0.4.39 ([00c1d4a](https://github.com/kguardian-dev/kguardian/commit/00c1d4a37805a351f3ca03e7d5f0f856b648a8ab))
* **deps:** update rust crate k8s-openapi to 0.24.0 ([210c5ed](https://github.com/kguardian-dev/kguardian/commit/210c5edc1100caf8aa95276b79908b0894ce9cca))
* **deps:** update rust crate k8s-openapi to 0.24.0 ([ea001c1](https://github.com/kguardian-dev/kguardian/commit/ea001c18b36212f62c0a48d369104100e5e4a9c4))
* **deps:** update rust crate kube to 0.99.0 ([bdfedb2](https://github.com/kguardian-dev/kguardian/commit/bdfedb2c17a570a629b5d33b0d4062c2d0f7c7ca))
* **deps:** update rust crate kube to v2 ([#335](https://github.com/kguardian-dev/kguardian/issues/335)) ([9f3c70c](https://github.com/kguardian-dev/kguardian/commit/9f3c70ca09f366317eb0d88ba022e62fb2dbbd06))
* **deps:** update rust crate libseccomp to 0.4 ([6962023](https://github.com/kguardian-dev/kguardian/commit/6962023d93273bf6b6a0b4b118b8fd3805580eb1))
* **deps:** update rust crate network-types to 0.0.6 ([8ded84e](https://github.com/kguardian-dev/kguardian/commit/8ded84ed28078817c497ceb538b0209cfb64234e))
* **deps:** update rust crate network-types to 0.0.6 ([1c042ee](https://github.com/kguardian-dev/kguardian/commit/1c042ee3a0ba22749eb21f0e9fb9940206819936))
* **deps:** update rust crate openssl to v0.10.72 [security] ([ee6000b](https://github.com/kguardian-dev/kguardian/commit/ee6000bdd3a14fdc42294f4e4d6ede587050bd21))
* **deps:** update rust crate procfs to 0.18.0 ([#329](https://github.com/kguardian-dev/kguardian/issues/329)) ([c4f683e](https://github.com/kguardian-dev/kguardian/commit/c4f683e979e1dfee0678b7b135fd4c27d89e1ddb))
* **deps:** update rust crate regex to v1.10.5 ([66c0c14](https://github.com/kguardian-dev/kguardian/commit/66c0c14ddca649222829f1c3e05e39d0ee68c6fa))
* **deps:** update rust crate regex to v1.10.5 ([8bb64cf](https://github.com/kguardian-dev/kguardian/commit/8bb64cf4e37994f6c48b159db5bdeb9de8b0e9f0))
* **deps:** update rust crate reqwest to v0.12.15 ([6b3b399](https://github.com/kguardian-dev/kguardian/commit/6b3b39915b57ae47d5c85115ce7645605e6052fb))
* **deps:** update rust crate serde_json to v1.0.139 ([293950f](https://github.com/kguardian-dev/kguardian/commit/293950fbaf4a98d5b939a966d745fbc5582c1ca5))
* **deps:** update rust crate serde_json to v1.0.140 ([2c66b1d](https://github.com/kguardian-dev/kguardian/commit/2c66b1d4ff94d41585cd2c93cc688c7999c5cd22))
* **deps:** update rust crate thiserror to v1.0.61 ([3a8a540](https://github.com/kguardian-dev/kguardian/commit/3a8a54098a3ce3de15705f854734d4f4b7e86685))
* **deps:** update rust crate thiserror to v1.0.61 ([1a9480d](https://github.com/kguardian-dev/kguardian/commit/1a9480d55eb33792ea22f2fb83ba636e8d04bc6b))
* **deps:** update rust crate thiserror to v2 ([d9636c0](https://github.com/kguardian-dev/kguardian/commit/d9636c09b59d94df7a62e0c7560b3c0fd2e78d8a))
* **deps:** update rust crate thiserror to v2 ([43c36bb](https://github.com/kguardian-dev/kguardian/commit/43c36bb1efdb448d4b94ad8d2e9b159e53b93bda))
* **deps:** update rust crate thiserror to v2.0.12 ([ab1f6a5](https://github.com/kguardian-dev/kguardian/commit/ab1f6a5599e58d8fe745d7c966fe9c2f99d6c52f))
* **deps:** update rust crate time to v0.3.37 ([1bd7ceb](https://github.com/kguardian-dev/kguardian/commit/1bd7cebd3323dc0308f18f664b50981505ba8237))
* **deps:** update rust crate time to v0.3.37 ([9cd083a](https://github.com/kguardian-dev/kguardian/commit/9cd083afe38326e92ce35f23f698e2b6ff7a5ac8))
* **deps:** update rust crate time to v0.3.37 ([14c615d](https://github.com/kguardian-dev/kguardian/commit/14c615ddf815b262adf5c697e8dbdf67e937de59))
* **deps:** update rust crate time to v0.3.37 ([6a451f9](https://github.com/kguardian-dev/kguardian/commit/6a451f9291d7a3cf2c01e7d9ef51ded26794745f))
* **deps:** update rust crate time to v0.3.41 ([145a1ed](https://github.com/kguardian-dev/kguardian/commit/145a1ed1cf582215f6bac8884093ddae94128c28))
* **deps:** update rust crate tokio to v1.43.1 [security] ([9094489](https://github.com/kguardian-dev/kguardian/commit/90944891348bba71ce8b5a076617d79313687301))
* **deps:** update rust crate uuid to v1.18.1 ([#317](https://github.com/kguardian-dev/kguardian/issues/317)) ([1385d0a](https://github.com/kguardian-dev/kguardian/commit/1385d0a9a139c3def236181ae5b94fcc7c6cddcc))
* **deps:** update serde monorepo to v1.0.218 ([8be989b](https://github.com/kguardian-dev/kguardian/commit/8be989b2e33f2253362d8785b183d8f0dbff94e1))
* **deps:** update serde monorepo to v1.0.219 ([04694dc](https://github.com/kguardian-dev/kguardian/commit/04694dcbce8c9d6c539db5a9f24167a5ae7254bf))
* **deps:** update tokio-tracing monorepo ([a3a2db5](https://github.com/kguardian-dev/kguardian/commit/a3a2db5916163c0bfd1185c443b80b47b25a6ba1))
* **deps:** update tokio-tracing monorepo ([2e0ade3](https://github.com/kguardian-dev/kguardian/commit/2e0ade381fee773ef414ae058d382847b263d04c))
* Dockefile cleanups ([1dce05d](https://github.com/kguardian-dev/kguardian/commit/1dce05d032914290b2580c9b341a7c6497b75e86))
* Dockefile cleanups ([823da4c](https://github.com/kguardian-dev/kguardian/commit/823da4ce93a6999e3a7e8a720d5fdbd4f6d28641))
* Get the network namespace in syscall ebpf ([7ee9da1](https://github.com/kguardian-dev/kguardian/commit/7ee9da1532d5b44abbcca7166a3cf76c5a1559f1))
* ignore the self traffic in use space ([1c07d12](https://github.com/kguardian-dev/kguardian/commit/1c07d12538e6b4bac194f2ff55d18de7d91e8425))
* Insert to container list only if it contains container id ([60fdfa5](https://github.com/kguardian-dev/kguardian/commit/60fdfa555dd902d8e7e494093a1c83f35fb6776a))
* Insert to container list only if it contains container id ([b39ee49](https://github.com/kguardian-dev/kguardian/commit/b39ee497d8404d309c43c56cf463cf594c67e85d))
* libbpf files ([1248cf1](https://github.com/kguardian-dev/kguardian/commit/1248cf1572fb71bb4ee4947bae6898c8774d4fa0))
* linting ([6728f10](https://github.com/kguardian-dev/kguardian/commit/6728f1046bfc6361178dde0d796b1f8abc2aa0cc))
* prevent panic when service has no cluster ip ([ed006f8](https://github.com/kguardian-dev/kguardian/commit/ed006f8c3fd2073092a4e77735d93c6babc63d8e))
* remove unused types and code cleanup ([2e4c27a](https://github.com/kguardian-dev/kguardian/commit/2e4c27a7f8329e8129efdb886aa892faaade6283))
* remove unused types and code cleanup ([bfbadbd](https://github.com/kguardian-dev/kguardian/commit/bfbadbd5edc4aa20f84449ed3835e6b4762046cb))
* send the syscall data as a batch and also introduce caching in network ([d13e517](https://github.com/kguardian-dev/kguardian/commit/d13e517d196f30dc42f7825881926cee9f3b29b5))
* testing ([4410a32](https://github.com/kguardian-dev/kguardian/commit/4410a32a0d4b4460242f8eb2be1648835bb175d4))
* udp ([8c46c40](https://github.com/kguardian-dev/kguardian/commit/8c46c40ac17da92f55e9836943931fd983ed0e80))
* vmlinux ([bab0144](https://github.com/kguardian-dev/kguardian/commit/bab014449b8fedcf31fd058457f069456a818e9c))
* When broker is offline, don't panic controller ([15a30de](https://github.com/kguardian-dev/kguardian/commit/15a30de1256f7101311eae9c584f27a73aa7decc))
