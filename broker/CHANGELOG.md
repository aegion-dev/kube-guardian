# Changelog

## [1.21.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.20.1...broker/v1.21.0) (2026-12-31)


### Features

* a page that shows whether kguardian works ([#2267](https://github.com/kguardian-dev/kguardian/issues/2267)) ([be23950](https://github.com/kguardian-dev/kguardian/commit/be23950c771abf9c205868d9b8fc1bf748e3b568))
* accept a failing check on a node ([#2231](https://github.com/kguardian-dev/kguardian/issues/2231)) ([b72c681](https://github.com/kguardian-dev/kguardian/commit/b72c681b063b001e46ebfbac8b2adc75f17e0760))
* accept compliance failures with an owner and an expiry date ([#2204](https://github.com/kguardian-dev/kguardian/issues/2204)) ([b0387b0](https://github.com/kguardian-dev/kguardian/commit/b0387b073a1c354d3ddb34892692c923d60922c7))
* alerts and scheduled reports by mail ([#2268](https://github.com/kguardian-dev/kguardian/issues/2268)) ([060b471](https://github.com/kguardian-dev/kguardian/commit/060b471182bc40c51849ff01b98876ac78d836f2))
* alerts by team, to Teams and PagerDuty ([#2265](https://github.com/kguardian-dev/kguardian/issues/2265)) ([cc41c5f](https://github.com/kguardian-dev/kguardian/commit/cc41c5f42c9cc78810c6bebfe60fd8b936618f60))
* API keys for reading from outside the cluster ([#2262](https://github.com/kguardian-dev/kguardian/issues/2262)) ([80a99eb](https://github.com/kguardian-dev/kguardian/commit/80a99eb241145c828f95f7ee8dc150ef3d4cefd1))
* ask EKS, GKE and AKS how they run the control plane ([#2251](https://github.com/kguardian-dev/kguardian/issues/2251)) ([6f14750](https://github.com/kguardian-dev/kguardian/commit/6f14750b79fe9def93548b10f56915894d37c4e1))
* ask for an exception to a compliance check, and have someone else approve it ([#2311](https://github.com/kguardian-dev/kguardian/issues/2311)) ([8d676d4](https://github.com/kguardian-dev/kguardian/commit/8d676d43b89fed8cf4e6c49abef9dc046eda8bf1))
* attack paths through a second workload ([#2257](https://github.com/kguardian-dev/kguardian/issues/2257)) ([e32f24e](https://github.com/kguardian-dev/kguardian/commit/e32f24e37189d1f60f0ea69ea2158cc0efc76187))
* attack paths, from a way in to what it gains ([#2253](https://github.com/kguardian-dev/kguardian/issues/2253)) ([6629b81](https://github.com/kguardian-dev/kguardian/commit/6629b81b840cde9b30cc1b835568ecb5332129e3))
* back up the database, and restore it ([#2273](https://github.com/kguardian-dev/kguardian/issues/2273)) ([5daa69e](https://github.com/kguardian-dev/kguardian/commit/5daa69e82cfaa4fc49b0676e1026a505cef593e2))
* **broker:** add the RBAC over-permission analyser (rbac dimension, 1/n) ([#2188](https://github.com/kguardian-dev/kguardian/issues/2188)) ([dc4c06e](https://github.com/kguardian-dev/kguardian/commit/dc4c06e28357716732afb9be733832d17e4ba417)), refs [#1533](https://github.com/kguardian-dev/kguardian/issues/1533)
* **broker:** ingest RBAC and report it as an informational profile dimension ([#2189](https://github.com/kguardian-dev/kguardian/issues/2189)) ([dd8b1c2](https://github.com/kguardian-dev/kguardian/commit/dd8b1c254c43faa006982ff7697ff47bc8b37ba5))
* **broker:** map Pod Security Standards controls to MITRE ATT&CK and NSA/CISA frameworks ([#2187](https://github.com/kguardian-dev/kguardian/issues/2187)) ([53d6990](https://github.com/kguardian-dev/kguardian/commit/53d6990b4c81d42ef7d895f46ae3e69c5c8ad401)), refs [#1533](https://github.com/kguardian-dev/kguardian/issues/1533)
* **broker:** read the database password from DB_PASSWORD_FILE ([#2167](https://github.com/kguardian-dev/kguardian/issues/2167)) ([13df325](https://github.com/kguardian-dev/kguardian/commit/13df325256cda887af770f494b83ff8c5926ba5d))
* **broker:** refuse what an agent writes about another node, if told to ([#2303](https://github.com/kguardian-dev/kguardian/issues/2303)) ([4a22284](https://github.com/kguardian-dev/kguardian/commit/4a2228445918162f45353fbac5b36f3dffda307e)), refs [#1500](https://github.com/kguardian-dev/kguardian/issues/1500)
* **chart:** harden defaults (non-root UID 65532, explicit namespaces, init container resources) ([#2163](https://github.com/kguardian-dev/kguardian/issues/2163)) ([62912a7](https://github.com/kguardian-dev/kguardian/commit/62912a7c0f0d0cf97d848b17860de527ecb72530))
* check how kubelets and the control plane are configured ([#2212](https://github.com/kguardian-dev/kguardian/issues/2212)) ([646cb35](https://github.com/kguardian-dev/kguardian/commit/646cb358e05c8395c201d0b3ba2022abc263a104))
* check that running images have signed build provenance ([#2237](https://github.com/kguardian-dev/kguardian/issues/2237)) ([4e611a3](https://github.com/kguardian-dev/kguardian/commit/4e611a381abe43b5f64aed5c0e3466d671b76e2a))
* check workloads against the applied network policies ([#2206](https://github.com/kguardian-dev/kguardian/issues/2206)) ([ae0534d](https://github.com/kguardian-dev/kguardian/commit/ae0534d456ad6598479c4ab2ee855fd911489543))
* choose how much of a pod's traffic is recorded ([#2310](https://github.com/kguardian-dev/kguardian/issues/2310)) ([46f839f](https://github.com/kguardian-dev/kguardian/commit/46f839f58237a4c474e7ca050a796aa026c8c45d))
* compare the files of running containers with ClamAV's malware signatures ([#2242](https://github.com/kguardian-dev/kguardian/issues/2242)) ([ef3f633](https://github.com/kguardian-dev/kguardian/commit/ef3f633513c85307901c66ea6c76eaf5a79731c4))
* **controller:** treat the runs of a one-off Job as one workload ([#2235](https://github.com/kguardian-dev/kguardian/issues/2235)) ([856554f](https://github.com/kguardian-dev/kguardian/commit/856554f50836fae9013b7c294db85b84ce3ad48a)), refs [#2073](https://github.com/kguardian-dev/kguardian/issues/2073)
* count agent writes that are about another node ([#2240](https://github.com/kguardian-dev/kguardian/issues/2240)) ([954f310](https://github.com/kguardian-dev/kguardian/commit/954f3105973523f062c10e8baa31ec39fd99cb54)), refs [#1500](https://github.com/kguardian-dev/kguardian/issues/1500)
* create a Jira ticket for a finding ([#2270](https://github.com/kguardian-dev/kguardian/issues/2270)) ([43e666e](https://github.com/kguardian-dev/kguardian/commit/43e666e53d75ec249a91eee3fa4fc542015969a1))
* detect malware, attack tools and unexpected admin tools at runtime ([#2199](https://github.com/kguardian-dev/kguardian/issues/2199)) ([1b27e7b](https://github.com/kguardian-dev/kguardian/commit/1b27e7b664c3656724ca301f53756a8a5bfb4c86))
* detect whether Cilium and Calico enforce network policies ([#2207](https://github.com/kguardian-dev/kguardian/issues/2207)) ([ddf7ab0](https://github.com/kguardian-dev/kguardian/commit/ddf7ab07747960d0c1be13c60845979700896028))
* DNS names in policies from the plugin and the assistant ([#2256](https://github.com/kguardian-dev/kguardian/issues/2256)) ([56e03ef](https://github.com/kguardian-dev/kguardian/commit/56e03eff6395ef008b1d603390321c98ead30eb6))
* edit roles in the UI ([#2274](https://github.com/kguardian-dev/kguardian/issues/2274)) ([fed24fb](https://github.com/kguardian-dev/kguardian/commit/fed24fbdcaf06c12a89a810c0bf11e8580e65031))
* enforce audit policies, and download policies and bundles, from the UI ([#2332](https://github.com/kguardian-dev/kguardian/issues/2332)) ([813be27](https://github.com/kguardian-dev/kguardian/commit/813be27da16acbc22de5d615e543ff9e7ab5b17d))
* evaluate probe and lifecycle hosts so a Pod Security level can be confirmed ([#2191](https://github.com/kguardian-dev/kguardian/issues/2191)) ([050a20c](https://github.com/kguardian-dev/kguardian/commit/050a20c02996bd5dd7de79e6417e2d679876f26c))
* evaluate the extended Pod Security Standards checks ([#2180](https://github.com/kguardian-dev/kguardian/issues/2180)) ([ff56e26](https://github.com/kguardian-dev/kguardian/commit/ff56e2620d3a96842a9c722efdfe5f47714f0618)), refs [#1533](https://github.com/kguardian-dev/kguardian/issues/1533)
* **evaluator:** report ServiceAccount RBAC to the broker ([#2190](https://github.com/kguardian-dev/kguardian/issues/2190)) ([b624408](https://github.com/kguardian-dev/kguardian/commit/b6244084dbc6a744c80cf08a0dea1ee64c478574))
* find known vulnerabilities in the nodes' own packages ([#2214](https://github.com/kguardian-dev/kguardian/issues/2214)) ([68f0671](https://github.com/kguardian-dev/kguardian/commit/68f0671889c30309ca8fb61cf1fde03d1ec557b7))
* find secrets in the ConfigMaps running pods use ([#2218](https://github.com/kguardian-dev/kguardian/issues/2218)) ([1e337cd](https://github.com/kguardian-dev/kguardian/commit/1e337cd878065948719c41b07662ac36448fada8))
* find secrets in the files of running images ([#2219](https://github.com/kguardian-dev/kguardian/issues/2219)) ([e4ced98](https://github.com/kguardian-dev/kguardian/commit/e4ced98c3f46f03815bbc0382ac8efc06518a884))
* find secrets written in plain text into workload settings ([#2216](https://github.com/kguardian-dev/kguardian/issues/2216)) ([684cfde](https://github.com/kguardian-dev/kguardian/commit/684cfde499e0179fe5e1799f5460fb768558c96a))
* keep a daily history of the compliance report ([#2205](https://github.com/kguardian-dev/kguardian/issues/2205)) ([fe47f4a](https://github.com/kguardian-dev/kguardian/commit/fe47f4a8b2db00477a524979f93054b9d6b33dbb))
* keep an access log of report views, exports and refusals ([#2208](https://github.com/kguardian-dev/kguardian/issues/2208)) ([4381a03](https://github.com/kguardian-dev/kguardian/commit/4381a03acfaec9c7fab89fff321e26cd3b011131))
* name a newer kernel that is installed but not running ([#2236](https://github.com/kguardian-dev/kguardian/issues/2236)) ([db28eb1](https://github.com/kguardian-dev/kguardian/commit/db28eb164ce610dbb6764c3e2b0f89bcbc026699))
* one API key for several clusters ([#2271](https://github.com/kguardian-dev/kguardian/issues/2271)) ([fcbc290](https://github.com/kguardian-dev/kguardian/commit/fcbc290fd2598cb1d3102c497f3a5d990b1b9372))
* one network policy generator, in the Broker ([#2304](https://github.com/kguardian-dev/kguardian/issues/2304)) ([8c2307d](https://github.com/kguardian-dev/kguardian/commit/8c2307dce5acc51eee74474e3cd03e33c2912161))
* owners, due dates and comments on findings ([#2266](https://github.com/kguardian-dev/kguardian/issues/2266)) ([868e35c](https://github.com/kguardian-dev/kguardian/commit/868e35c6e9af98469686c6d563ea48ccb0db17f4))
* people and groups from the identity provider (SCIM) ([#2275](https://github.com/kguardian-dev/kguardian/issues/2275)) ([11f88b8](https://github.com/kguardian-dev/kguardian/commit/11f88b897c1f4f50b4095901ecec2ceb843c42c4))
* rate workload images by their vulnerabilities in the profile ([#2194](https://github.com/kguardian-dev/kguardian/issues/2194)) ([dd6052d](https://github.com/kguardian-dev/kguardian/commit/dd6052dbfe565ce3e252c46cf830bf13d241384a))
* record CI image scans and list them in the UI ([#2201](https://github.com/kguardian-dev/kguardian/issues/2201)) ([457a5ee](https://github.com/kguardian-dev/kguardian/commit/457a5eed9446b6c152fb81f190b9edbd705b93f3))
* refuse or report connections that no network policy allows ([#2245](https://github.com/kguardian-dev/kguardian/issues/2245)) ([3b2eb76](https://github.com/kguardian-dev/kguardian/commit/3b2eb7618768f10e31356254c602e6dd1ae44752))
* report changes to programs, logins and other files that matter ([#2241](https://github.com/kguardian-dev/kguardian/issues/2241)) ([cb8c5b8](https://github.com/kguardian-dev/kguardian/commit/cb8c5b8330f201226af2e87a662ba26d5ed5ce25))
* report ISO 27001 and four NIST frameworks ([#2210](https://github.com/kguardian-dev/kguardian/issues/2210)) ([7d39b27](https://github.com/kguardian-dev/kguardian/commit/7d39b27a4f5b431d0194e5389d1b8ecc7952e761))
* report on the control plane and kubelets in compliance ([#2213](https://github.com/kguardian-dev/kguardian/issues/2213)) ([53c4ac7](https://github.com/kguardian-dev/kguardian/commit/53c4ac7846679e22f3a2cccb84995db16bd6bf1d))
* report workload checks by compliance framework ([#2202](https://github.com/kguardian-dev/kguardian/issues/2202)) ([951c5e7](https://github.com/kguardian-dev/kguardian/commit/951c5e74da2cce86c9698efbda9cce1f8d70ebf7))
* roles for single namespaces ([#2244](https://github.com/kguardian-dev/kguardian/issues/2244)) ([d58a417](https://github.com/kguardian-dev/kguardian/commit/d58a417490672898513835fd54558a5529512373))
* say when a finding is gone ([#2276](https://github.com/kguardian-dev/kguardian/issues/2276)) ([33951d0](https://github.com/kguardian-dev/kguardian/commit/33951d0b77fb5ee8cf67a37ed916fe5f476002dd))
* scan images in CI with kguardian-scan, and remove the kubectl plugin ([#2333](https://github.com/kguardian-dev/kguardian/issues/2333)) ([1248f15](https://github.com/kguardian-dev/kguardian/commit/1248f159d83075163449393c38a9188c694b8d0c))
* send a test alert ([#2278](https://github.com/kguardian-dev/kguardian/issues/2278)) ([b7b0231](https://github.com/kguardian-dev/kguardian/commit/b7b0231de8e8247a0cd81657778a975d2850c0f8))
* send alerts by what they are about ([#2277](https://github.com/kguardian-dev/kguardian/issues/2277)) ([fab0edd](https://github.com/kguardian-dev/kguardian/commit/fab0edd57492c9195e862aabf5450f59f583fb5a))
* send new P0/P1 findings and drift to Slack or a webhook ([#2198](https://github.com/kguardian-dev/kguardian/issues/2198)) ([5ec17f4](https://github.com/kguardian-dev/kguardian/commit/5ec17f4c61c5f974b33d14cc9651dd30c76eaedf))
* send the access log on to a SIEM ([#2264](https://github.com/kguardian-dev/kguardian/issues/2264)) ([33f0bb0](https://github.com/kguardian-dev/kguardian/commit/33f0bb0fdfde12513bc928bc097b764830be8f57))
* show how workloads can be reached from outside the cluster ([#2252](https://github.com/kguardian-dev/kguardian/issues/2252)) ([f03cc4b](https://github.com/kguardian-dev/kguardian/commit/f03cc4bce275abc6fa006151d8ab99b512e02036))
* show the access log in the UI to a role that includes it ([#2249](https://github.com/kguardian-dev/kguardian/issues/2249)) ([416cd09](https://github.com/kguardian-dev/kguardian/commit/416cd093ac4367782310289b4f1da1723222a0c9))
* show the names behind addresses outside the cluster ([#2254](https://github.com/kguardian-dev/kguardian/issues/2254)) ([ef2a44d](https://github.com/kguardian-dev/kguardian/commit/ef2a44db26c5689e24475e1cbbc8d2de86c16512))
* show the nodes' vulnerabilities in the UI and the compliance report ([#2215](https://github.com/kguardian-dev/kguardian/issues/2215)) ([8e42bcf](https://github.com/kguardian-dev/kguardian/commit/8e42bcf6236f95cb1a180342cfd24f400445781e))
* show what the connection guard refused or reported ([#2247](https://github.com/kguardian-dev/kguardian/issues/2247)) ([6ee09fa](https://github.com/kguardian-dev/kguardian/commit/6ee09faffc15640741145cfcfa4d3bea8f3e5e83))
* show what the exec guard refused, and warn about it ([#2225](https://github.com/kguardian-dev/kguardian/issues/2225)) ([4952da2](https://github.com/kguardian-dev/kguardian/commit/4952da2b261e36d64abc6d139179c93b58d27c05))
* suggest CPU and memory requests from what containers used ([#2248](https://github.com/kguardian-dev/kguardian/issues/2248)) ([856319c](https://github.com/kguardian-dev/kguardian/commit/856319c1f7e94f596bbfd8ed17599a8a1553a346))
* tell whether a ServiceAccount token is mounted ([#2229](https://github.com/kguardian-dev/kguardian/issues/2229)) ([b971b02](https://github.com/kguardian-dev/kguardian/commit/b971b026239795c44fbea3ecf4ee253c88881a48))
* UDP that arrives at a pod is recorded, and a server's replies are not ([#2313](https://github.com/kguardian-dev/kguardian/issues/2313)) ([36a97fd](https://github.com/kguardian-dev/kguardian/commit/36a97fd7a0bc9a01e89dd0ffd6002b06c09b2afe))
* warn about images with exploited vulnerabilities or secrets ([#2223](https://github.com/kguardian-dev/kguardian/issues/2223)) ([fb340df](https://github.com/kguardian-dev/kguardian/commit/fb340df6982c929f3e1a2ba217c3e2cc029c5518))


### Bug Fixes

* a cut, unchecked or scripted file list does not call a package unused ([#2318](https://github.com/kguardian-dev/kguardian/issues/2318)) ([16172a9](https://github.com/kguardian-dev/kguardian/commit/16172a9ba4842a977b9491f6e90c62a06bd6318d))
* a deleted Service is no longer listed ([#2330](https://github.com/kguardian-dev/kguardian/issues/2330)) ([14456fb](https://github.com/kguardian-dev/kguardian/commit/14456fbf0f9c5fe8fb6e69e043d9f355bd3b618b))
* a flow says when it was last seen, not only when it was first ([#2321](https://github.com/kguardian-dev/kguardian/issues/2321)) ([5963f4c](https://github.com/kguardian-dev/kguardian/commit/5963f4cf1c6de9f870943912daf9364b77b36d18))
* a flow that goes on is audited again, and a traffic summary covers its namespace ([#2324](https://github.com/kguardian-dev/kguardian/issues/2324)) ([626a14e](https://github.com/kguardian-dev/kguardian/commit/626a14efdfc0c3f3714995d0e0c17f455c0ed5bc))
* a peer on a node's network is named only when its port says who it is ([#2329](https://github.com/kguardian-dev/kguardian/issues/2329)) ([d4872b4](https://github.com/kguardian-dev/kguardian/commit/d4872b45d7722e222cd1e4bfbe22c51aef11f584))
* a seccomp profile of a pod has what its workload does ([#2327](https://github.com/kguardian-dev/kguardian/issues/2327)) ([b2ef2fb](https://github.com/kguardian-dev/kguardian/commit/b2ef2fbaf1ff9dcfb0c349403399fd5a22f6f5d9))
* a workload that is open from outside counts as exposed ([#2325](https://github.com/kguardian-dev/kguardian/issues/2325)) ([4cf7607](https://github.com/kguardian-dev/kguardian/commit/4cf7607c392f1f27b4c9a8a90f15078f8cb488c5))
* an older Controller's host-network traffic is not stored ([#2319](https://github.com/kguardian-dev/kguardian/issues/2319)) ([3f04539](https://github.com/kguardian-dev/kguardian/commit/3f04539c4090ba538548ee2a59c890459be41a28))
* **broker:** a new catalog epoch also retries failed images ([#2228](https://github.com/kguardian-dev/kguardian/issues/2228)) ([c2c5907](https://github.com/kguardian-dev/kguardian/commit/c2c59077427bd2079254d1e9e318039eb65402ab))
* **broker:** build the real binary in the image and get the test job passing again ([#2074](https://github.com/kguardian-dev/kguardian/issues/2074)) ([f991f61](https://github.com/kguardian-dev/kguardian/commit/f991f61e1bd510c781bb119e2812289d9cec4017))
* **broker:** evaluate the runtime checks when only programs are recorded ([#2209](https://github.com/kguardian-dev/kguardian/issues/2209)) ([388ecea](https://github.com/kguardian-dev/kguardian/commit/388eceaaf12b958071d889f33042d3115e621472))
* **broker:** forward the peer pod identity to the audit evaluator ([#2084](https://github.com/kguardian-dev/kguardian/issues/2084)) ([f104e15](https://github.com/kguardian-dev/kguardian/commit/f104e154486e18c30885c9f08f1a042b690406e5)), refs [#2072](https://github.com/kguardian-dev/kguardian/issues/2072)
* **broker:** keep a new pod's flows on a reused address ([#2258](https://github.com/kguardian-dev/kguardian/issues/2258)) ([c003a24](https://github.com/kguardian-dev/kguardian/commit/c003a242d39cc1f6c329c89c8bed99e1d3b484de))
* **broker:** keep older contention history by the hour ([#2302](https://github.com/kguardian-dev/kguardian/issues/2302)) ([c0b3289](https://github.com/kguardian-dev/kguardian/commit/c0b3289d88283d5bd875860697c458ac04f4f44f))
* **broker:** keep pods of one name in different namespaces apart ([#2300](https://github.com/kguardian-dev/kguardian/issues/2300)) ([41632c4](https://github.com/kguardian-dev/kguardian/commit/41632c4674c9716f76697ced74ae7fe06d62cf0d))
* **broker:** neutralise control chars at ingest and cover the extended PSS checks in drift ([#2183](https://github.com/kguardian-dev/kguardian/issues/2183)) ([eb5f1ce](https://github.com/kguardian-dev/kguardian/commit/eb5f1ce6c829ebf4c54f2ae77aecc05fcf3a47ed)), refs [#1533](https://github.com/kguardian-dev/kguardian/issues/1533)
* **broker:** per-container drift granularity, semantic baseline selection, control-safe ingest strings ([#2186](https://github.com/kguardian-dev/kguardian/issues/2186)) ([748bee3](https://github.com/kguardian-dev/kguardian/commit/748bee3d6bb71da61fd532b0ecd8756637ffbf18)), refs [#1533](https://github.com/kguardian-dev/kguardian/issues/1533)
* **broker:** prune finished one-off Jobs and pods after a day ([#2197](https://github.com/kguardian-dev/kguardian/issues/2197)) ([cb3954c](https://github.com/kguardian-dev/kguardian/commit/cb3954cc1674b056341e2a2d875e82b415862e1c))
* **broker:** read RBAC rules the way Kubernetes does ([#2230](https://github.com/kguardian-dev/kguardian/issues/2230)) ([cc23c64](https://github.com/kguardian-dev/kguardian/commit/cc23c64059729e7547906a063fd161674aef739f))
* **broker:** remove the system calls of pods that are gone ([#2238](https://github.com/kguardian-dev/kguardian/issues/2238)) ([41709d2](https://github.com/kguardian-dev/kguardian/commit/41709d2d69800d12892cf645bb697e1d5f0e1be5)), refs [#1484](https://github.com/kguardian-dev/kguardian/issues/1484)
* **broker:** size the snapshot read budget honestly and stop drift false-positives across a schema change ([#2185](https://github.com/kguardian-dev/kguardian/issues/2185)) ([c8fa438](https://github.com/kguardian-dev/kguardian/commit/c8fa438bf1458d6db6d4b40dac95ba86ff59ca2a)), refs [#1533](https://github.com/kguardian-dev/kguardian/issues/1533)
* current safe sysctls, and patching pods and sidecars count ([#2323](https://github.com/kguardian-dev/kguardian/issues/2323)) ([133fe50](https://github.com/kguardian-dev/kguardian/commit/133fe50f8f362ab221207c0ac359bc2363be6a57))
* **deps:** resolve all open Dependabot alerts ([#2161](https://github.com/kguardian-dev/kguardian/issues/2161)) ([3afd735](https://github.com/kguardian-dev/kguardian/commit/3afd735b4a8daeae8efb007200b77db86fa307dd))
* each pod on the node's network has its own connections ([#2317](https://github.com/kguardian-dev/kguardian/issues/2317)) ([34dbff8](https://github.com/kguardian-dev/kguardian/commit/34dbff8e2abe88a01b871fb968ba4ad1a05cbc88))
* export the policy of a pod with thousands of peers in time ([#2334](https://github.com/kguardian-dev/kguardian/issues/2334)) ([962256e](https://github.com/kguardian-dev/kguardian/commit/962256e7878e99fe925b2a55be8dfe02bd831743))
* gen networkpolicy uses -n, and one rule for the replicas of a peer ([#2307](https://github.com/kguardian-dev/kguardian/issues/2307)) ([6a501b1](https://github.com/kguardian-dev/kguardian/commit/6a501b13bddc4d8c65369bddb8826d4ab9bdde9e))
* name the newest program or file first in runtime findings ([#2250](https://github.com/kguardian-dev/kguardian/issues/2250)) ([3b9368f](https://github.com/kguardian-dev/kguardian/commit/3b9368f5e7946279eb075f9f1f12ecd6d53e080d))
* refuse follow-ups while Broker auth is off, and never pass on a caller's token ([#2291](https://github.com/kguardian-dev/kguardian/issues/2291)) ([d5dc860](https://github.com/kguardian-dev/kguardian/commit/d5dc860356f8d5c79ed22c2d39f7013f6620dd6a))
* retry the first RBAC report soon and say when a pod has no ServiceAccount ([#2196](https://github.com/kguardian-dev/kguardian/issues/2196)) ([5fadafb](https://github.com/kguardian-dev/kguardian/commit/5fadafbc723f5d7617a8f7db11b5570f52df0972))
* the compliance report does not pass what it has not seen ([#2322](https://github.com/kguardian-dev/kguardian/issues/2322)) ([46052c4](https://github.com/kguardian-dev/kguardian/commit/46052c4ecae49c227b8f1bc87f7864952fb62f76))
* the policy audit, a failed connection's cause and generated policies look at who is really there ([#2326](https://github.com/kguardian-dev/kguardian/issues/2326)) ([14fdab7](https://github.com/kguardian-dev/kguardian/commit/14fdab7c652700f37a3f126abc74daeaf3428876))
* what could not be compared with known vulnerabilities is said, and Node.js, Redis and Java are compared ([#2320](https://github.com/kguardian-dev/kguardian/issues/2320)) ([b47d4cd](https://github.com/kguardian-dev/kguardian/commit/b47d4cd4b090305a5fdcc007d7cd4e20d023b350))


### Performance Improvements

* **broker:** look up package use once per container in the CVE summary rebuild ([#2195](https://github.com/kguardian-dev/kguardian/issues/2195)) ([85e5c4e](https://github.com/kguardian-dev/kguardian/commit/85e5c4ed7861d08146bddd45bddf634591a9dd75))


### Documentation

* correct the reference pages for the release ([#2292](https://github.com/kguardian-dev/kguardian/issues/2292)) ([10108a1](https://github.com/kguardian-dev/kguardian/commit/10108a128686df2c806e7753e30b806e275b682d))
* describe the API in OpenAPI, checked against the code ([#2263](https://github.com/kguardian-dev/kguardian/issues/2263)) ([2188ffb](https://github.com/kguardian-dev/kguardian/commit/2188ffbbb3d428ffacf9b39e67f7f44e57a8bcad))

## [1.20.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.20.0...broker/v1.20.1) (2026-09-30)


### Bug Fixes

* **broker:** update Rust dependencies with known advisories and replace dotenv ([#1893](https://github.com/kguardian-dev/kguardian/issues/1893)) ([1eaf7bb](https://github.com/kguardian-dev/kguardian/commit/1eaf7bb7a559e617702a1a51be6917723b456f26))
* **controller:** trim runtime images of packages that only carry CVEs ([#1892](https://github.com/kguardian-dev/kguardian/issues/1892)) ([c637532](https://github.com/kguardian-dev/kguardian/commit/c6375324637b2dfa5ac3734153c0779774292c2d))

## [1.20.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.7...broker/v1.20.0) (2026-09-30)


### Features

* **broker:** claim, store and report node catalog SBOMs ([#1848](https://github.com/kguardian-dev/kguardian/issues/1848)) ([db8ce10](https://github.com/kguardian-dev/kguardian/commit/db8ce105612b8bc6c6268e0674873888801b8671))
* **broker:** judge node SBOM in-use verdicts behind a platform and completeness guard ([#1863](https://github.com/kguardian-dev/kguardian/issues/1863)) ([87fe158](https://github.com/kguardian-dev/kguardian/commit/87fe15845b52e39279cde801cdb371584732d723))

## [1.19.7](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.6...broker/v1.19.7) (2026-09-29)


### Bug Fixes

* **broker:** allow a Service's targetPort in generated egress rules ([82b8135](https://github.com/kguardian-dev/kguardian/commit/82b8135d3e9f92670e4ed80a0fd018cd79bc73df))
* **broker:** allow a Service's targetPort, not its port, on generated egress rules ([61bbc02](https://github.com/kguardian-dev/kguardian/commit/61bbc02668747ed306acd4c19da0ee533c4bcb11))
* **broker:** build the migrations' skipped indexes first and bound the ANALYZE lock wait ([0c0ccb5](https://github.com/kguardian-dev/kguardian/commit/0c0ccb5a0585d955fc21714539b494d0c28c2641))
* **broker:** keep compute findings fast without statistics and build large indexes concurrently ([8126255](https://github.com/kguardian-dev/kguardian/commit/812625517ec97dda2ff8e86079ff06ea0c5ce2e4))
* **broker:** keep compute findings fast without statistics and stop the CVE summary churn ([b89e4be](https://github.com/kguardian-dev/kguardian/commit/b89e4bec3a18bcdfc2030267143f6aaee7040c02))
* **broker:** keep pod_compute_latest rows inline by bounding the stored blame list ([0b399b2](https://github.com/kguardian-dev/kguardian/commit/0b399b26509371ed989d7c946a12c4b29bb8e0b4))
* **broker:** never let the maintenance VACUUM touch a table with a background index build ([0f1fb5b](https://github.com/kguardian-dev/kguardian/commit/0f1fb5b37b1bfc07d2859116197e5a6c6b5ceb34))
* **broker:** pace the maintenance vacuum with the leader cadence ([4c041c7](https://github.com/kguardian-dev/kguardian/commit/4c041c792000ee043422d363fec3ade8327c9c78))
* **broker:** rebuild the CVE summary and facts by writing only what changed ([597fd73](https://github.com/kguardian-dev/kguardian/commit/597fd732405a1da7f1f60f0ff8cb5de474e9d45e))
* **broker:** resolve named targetPorts for host-network backends and quote YAML 1.1 words ([3effda6](https://github.com/kguardian-dev/kguardian/commit/3effda63982a0f5e3b18977de5795d72713596ef))
* **broker:** say what the bounded blame shares are a share of ([6a2221b](https://github.com/kguardian-dev/kguardian/commit/6a2221b4229b1ba1bf7af2e64b552844d4e93a74))
* **broker:** stop pod_compute_latest's TOAST churn and vacuum small tables when autovacuum lags ([703d64e](https://github.com/kguardian-dev/kguardian/commit/703d64e71db37caf86eb9fabd3e9558bba8e233f))
* **broker:** test that the CVE summary rebuild names every table column ([2a34192](https://github.com/kguardian-dev/kguardian/commit/2a3419207b135fc660227dce55fed58208bf7bcc))
* **broker:** vacuum the small high-churn tables when autovacuum falls behind ([2d6146a](https://github.com/kguardian-dev/kguardian/commit/2d6146aa478015a636dfed122b057b1af2c17b01))

## [1.19.6](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.5...broker/v1.19.6) (2026-09-29)


### Bug Fixes

* **broker:** date the leader_task_runs migration after the CVE summary migrations ([82ad13c](https://github.com/kguardian-dev/kguardian/commit/82ad13cf5f8fd08cc01d73d7077de0db66eea0d8))
* **broker:** drop the old CVE summary index in its own migration ([c0b90c5](https://github.com/kguardian-dev/kguardian/commit/c0b90c5597a394f363e2555124eeb49c24f3677e))
* **broker:** elect one replica to run the cluster-wide background jobs ([62c632b](https://github.com/kguardian-dev/kguardian/commit/62c632ba77e9ec800c955a66d2cfac6947676242))
* **broker:** filter image findings by CVE and rank the CVE list by tier from an index ([6b53778](https://github.com/kguardian-dev/kguardian/commit/6b537788db624bb84a318069ec32b48a4dec33f1))
* **broker:** filter image findings by vuln_id and rank the CVE list by tier ([7edf033](https://github.com/kguardian-dev/kguardian/commit/7edf033f97682868017f45967200d38f1fd4cdab))
* **broker:** never assume leadership the Lease API cannot confirm ([15327ba](https://github.com/kguardian-dev/kguardian/commit/15327ba42959a9863aae12f53d935d5ba24de1db))
* **broker:** never send Lease requests through an HTTP proxy ([10da0be](https://github.com/kguardian-dev/kguardian/commit/10da0be1d27b1ecc7d986c589029be630a89ade8))
* **broker:** open DB connections on demand and survive a full database at startup ([17d0fbc](https://github.com/kguardian-dev/kguardian/commit/17d0fbc58154a0a8b007b2a2c0b3f5b6a87b176b))
* **broker:** read a tier-filtered CVE list off the index ranges ([0e6cf36](https://github.com/kguardian-dev/kguardian/commit/0e6cf36a05dc73bf1e82208f7e282e9a88f542e5))
* **broker:** rebuild CVE facts outside the supply-chain lock so ingest never waits on it ([00e8cf7](https://github.com/kguardian-dev/kguardian/commit/00e8cf77485ace3144df90fe69a301c9b3a78537))
* **broker:** release the leader lease before draining HTTP on shutdown ([98fb446](https://github.com/kguardian-dev/kguardian/commit/98fb44671557d6df08aa0e148fa846a847012820))
* **broker:** run a new leader's overdue background passes promptly ([31ae023](https://github.com/kguardian-dev/kguardian/commit/31ae0230bd47d76ab6c7fdd69993afc4191369fe))
* **broker:** run cluster-singleton background jobs on one elected replica ([85552ed](https://github.com/kguardian-dev/kguardian/commit/85552ed262200961f3db19538e5c8d0616530cb6))
* **broker:** serialise profile snapshots and supply-chain rebuilds across a leader hand-off ([66ac93a](https://github.com/kguardian-dev/kguardian/commit/66ac93a3ffae859b1f276202ed5361c09612e2ad))
* **broker:** serve the tier-ordered CVE list from an index ([0182084](https://github.com/kguardian-dev/kguardian/commit/01820842412980072b93ffd0459f594eaf6fc752))

## [1.19.5](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.4...broker/v1.19.5) (2026-09-29)


### Bug Fixes

* **broker:** fold downsample histograms in one grouped pass ([d8cd3cb](https://github.com/kguardian-dev/kguardian/commit/d8cd3cb6c4f2dc135e3dea7d457ec70714192d4b))
* **broker:** keep pod_compute_latest small and stop the compute timeouts ([eafef65](https://github.com/kguardian-dev/kguardian/commit/eafef652ee2ead73316ae8faa7e986fbfb41f899))
* **broker:** keep pod_compute_latest small by making its upserts hot ([2c93d1a](https://github.com/kguardian-dev/kguardian/commit/2c93d1a65eb7ac4eccacfd2ea8d3c393e420f285))

## [1.19.4](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.3...broker/v1.19.4) (2026-09-28)


### Bug Fixes

* **broker:** 503 on statement timeouts; cheaper policy and list reads ([#1781](https://github.com/kguardian-dev/kguardian/issues/1781)) ([dd65287](https://github.com/kguardian-dev/kguardian/commit/dd65287f547ee76e227ea8491221aba7de1321b7))
* **broker:** add GET /node/status and name the nodes the stale sweep marks dead ([53119a2](https://github.com/kguardian-dev/kguardian/commit/53119a2d48d3f3f7f95641873b1f2c0d1b99436a))
* **broker:** emit the Cilium deny-all with one empty rule per direction ([bb24a48](https://github.com/kguardian-dev/kguardian/commit/bb24a4862ae57599a795a701298dff6171294975))
* **broker:** node-only ingress is not exposed; gone workloads leave the list; partial profiles instead of 500s; SBOMs follow their reports ([#1780](https://github.com/kguardian-dev/kguardian/issues/1780)) ([7f8a10f](https://github.com/kguardian-dev/kguardian/commit/7f8a10fc7c8fe05b008b890afbb597c90fe0c752))
* **controller:** budget the pod loops and surface nodes that stop reporting pods ([43cbb55](https://github.com/kguardian-dev/kguardian/commit/43cbb55eda9c9a111464819924bf7d90c4284285))
* emit Cilium deny-all policies with the rule sections the CRD requires ([4a56e7f](https://github.com/kguardian-dev/kguardian/commit/4a56e7fe8be6889fc593a26865428e109f6a9831))

## [1.19.3](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.2...broker/v1.19.3) (2026-09-28)


### Bug Fixes

* **broker:** serve the namespace picker from one DISTINCT and let callers skip dead pods ([a27fcc9](https://github.com/kguardian-dev/kguardian/commit/a27fcc9fad3fc9bb6e812cc2eade1e07cceb20f0))
* serve the namespace picker without the whole pod listing and prune dead pods on their own window ([f5f5077](https://github.com/kguardian-dev/kguardian/commit/f5f507725b6ef7d9d5236ba93de7dc1736cdb780))

## [1.19.2](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.1...broker/v1.19.2) (2026-09-27)


### Bug Fixes

* name the aarch64 seccomp architecture SCMP_ARCH_AARCH64 so arm64 pods can start ([#1742](https://github.com/kguardian-dev/kguardian/issues/1742)) ([acb1cbd](https://github.com/kguardian-dev/kguardian/commit/acb1cbda8068ede73f37a30acf13787fa2485e01))
* stop seccomp distribution scaling database load with nodes times CRs ([#1744](https://github.com/kguardian-dev/kguardian/issues/1744)) ([ea9b6e8](https://github.com/kguardian-dev/kguardian/commit/ea9b6e899fe2bf1dc9500d254629d642a15c16f7))

## [1.19.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.0...broker/v1.19.1) (2026-09-27)


### Bug Fixes

* **broker:** cap glibc malloc arenas at two ([1aa8b79](https://github.com/kguardian-dev/kguardian/commit/1aa8b79d802879eae8e88e868a6e087834db4afc))
* **broker:** export shed hint, key-prefixed hosts in attestation detail, [#1723](https://github.com/kguardian-dev/kguardian/issues/1723) notes ([#1724](https://github.com/kguardian-dev/kguardian/issues/1724)) ([0fbf260](https://github.com/kguardian-dev/kguardian/commit/0fbf260170b569844cdf71baec50a3cddcd7ead9))
* **broker:** keep JWT redaction linear on runs of = ([b6ffe9e](https://github.com/kguardian-dev/kguardian/commit/b6ffe9e28bcffc9114a94a19c16448e3ad90aa01))
* **broker:** read and charge the CycloneDX export by what it emits ([daf6fc2](https://github.com/kguardian-dev/kguardian/commit/daf6fc21487baf09cce28742a0c3fc50bbd3db92))
* **broker:** redact JWTs by structure, not only the eyJ prefix ([f7b6fa8](https://github.com/kguardian-dev/kguardian/commit/f7b6fa86575170051ded4c79e7d2f3ff7c45c4cb))
* **broker:** redact only a bounded prefix of attestation detail ([88a6eb7](https://github.com/kguardian-dev/kguardian/commit/88a6eb7ffac2de6e31d5a151c4db5eca6286657b))

## [1.19.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.18.2...broker/v1.19.0) (2026-09-27)


### Features

* **broker:** capability evidence and an evidence-based capabilities recommendation ([781964b](https://github.com/kguardian-dev/kguardian/commit/781964be56729083ee775e5a75e33554327095a1))
* **broker:** count a digest as running while its pod is live, with a configurable window ([3e0998c](https://github.com/kguardian-dev/kguardian/commit/3e0998cb3cf32fd8748c706fdd556ffc8ad528cf))
* **broker:** generate image admission policies from verified signers ([31e9c0e](https://github.com/kguardian-dev/kguardian/commit/31e9c0ea72d117e8a417c9ef9f80217c3c2c86fc))
* **broker:** image signatures in the workload profile (contract v1.8) ([e1ddfab](https://github.com/kguardian-dev/kguardian/commit/e1ddfab484e708b19bd8a039d4f8b1ec424eff01))
* **broker:** ImageTrustPolicy results in the workload profile (contract v1.9) ([77d6024](https://github.com/kguardian-dev/kguardian/commit/77d602441faeb7aa8769b63e2516a7a9ec337359))
* **broker:** in-use tiers for vulnerability findings ([93d71e8](https://github.com/kguardian-dev/kguardian/commit/93d71e8056479751660838b3fbc8cfffd765d0df))
* **broker:** ingest and serve supply-chain vulnerabilities and SBOMs ([0b97948](https://github.com/kguardian-dev/kguardian/commit/0b979489a3eb953b7f941a7a368821a0ac2c2fd2))
* **broker:** key workload containers per digest so mixed-image workloads are visible ([207656e](https://github.com/kguardian-dev/kguardian/commit/207656ea2d65424b8aaf24dbf4eb295da822f598))
* **broker:** OpenVEX draft in the workload export bundle ([1cc299a](https://github.com/kguardian-dev/kguardian/commit/1cc299a376c51bfe067b97afaebf41ab53046d97))
* **broker:** per-image CycloneDX SBOMs in the workload export bundle ([7ae54f9](https://github.com/kguardian-dev/kguardian/commit/7ae54f98d945324154d1b097e37340e37b69d1ec))
* **broker:** pod security standards analyser for workload profiles ([637c743](https://github.com/kguardian-dev/kguardian/commit/637c7438df211b0f8065c5fabf054b897bdd64cd))
* **broker:** profile posture is never ok while a dimension is unknown ([7b6263d](https://github.com/kguardian-dev/kguardian/commit/7b6263d4d89a2151022732312dab32dc526c9489))
* **broker:** profile posture without scores, stale-aware PSS, stable versions ([53511bb](https://github.com/kguardian-dev/kguardian/commit/53511bbc7a2a595112e2f9af347a9a4e6b135c60))
* **broker:** prune pod_traffic with batched retention ([#1653](https://github.com/kguardian-dev/kguardian/issues/1653)) ([8e7f372](https://github.com/kguardian-dev/kguardian/commit/8e7f372c51a4cc7c2fbed4a6cb797eec5ae9aa7c))
* **broker:** running images with their verified signers for image trust evaluation ([8032f0d](https://github.com/kguardian-dev/kguardian/commit/8032f0db33e3e37cdf0d216dc5466d38324c3ff8))
* **broker:** runtime coverage ingest and kg_runtime_coverage ([627783a](https://github.com/kguardian-dev/kguardian/commit/627783ad98a90579d0010f5fb085708322599d82))
* **broker:** runtime executable inventory ingest, reads and retention ([7a2e640](https://github.com/kguardian-dev/kguardian/commit/7a2e6406240e3dafc298f5ccd140a1fe1e6b8760))
* **broker:** scoped bearer tokens, authorised per route after routing ([5d6fa99](https://github.com/kguardian-dev/kguardian/commit/5d6fa998aefcc9bdce17e49c1ee9396db61f7acb))
* **broker:** serve ImageTrustPolicy results at GET /image-trust ([627a004](https://github.com/kguardian-dev/kguardian/commit/627a004844fbb216bbc354ecbeaa3e9ff51db6f5))
* **broker:** store and serve image signature results ([c4eaea6](https://github.com/kguardian-dev/kguardian/commit/c4eaea60cfa0e4ce92a0c7558ac36cae5a3e2a1b))
* **broker:** store image inventory keyed by digest ([ae3e5c8](https://github.com/kguardian-dev/kguardian/commit/ae3e5c824bf20c0e706d9878e905c36db2ef5b9e))
* **broker:** unshippedExecutable drift from the runtime inventory ([ed8590e](https://github.com/kguardian-dev/kguardian/commit/ed8590e3888eb6970a1b3acc00007bd5564d62b7))
* **broker:** workload export bundle, network policy generator, profile drift ([#1675](https://github.com/kguardian-dev/kguardian/issues/1675)) ([c4ed5d5](https://github.com/kguardian-dev/kguardian/commit/c4ed5d50b653f637c8a39b568b4b68796076a339))
* **broker:** workload security profile read model, versions and diff ([4b9965e](https://github.com/kguardian-dev/kguardian/commit/4b9965e682ad492cd7a2676aac083c4ac7041ee4))
* **controller:** runtime inventory coverage heartbeats ([e9ac4e8](https://github.com/kguardian-dev/kguardian/commit/e9ac4e874f1da2c15471b6c3404c59fd6c61fa96))


### Bug Fixes

* **broker:** a CVE tier not computed yet is null, not P2 ([730126c](https://github.com/kguardian-dev/kguardian/commit/730126cdf8a48ea3ec482077b3d1458f2b16daf2))
* **broker:** a key fingerprint names a signer only on a key signer ([1d1e1c7](https://github.com/kguardian-dev/kguardian/commit/1d1e1c7aeffc52524d0e7e8bcbae2ad14a5392f9))
* **broker:** a missing coverage function is coverage_unavailable, not no_runtime_data ([b29a565](https://github.com/kguardian-dev/kguardian/commit/b29a565b1d26941b3bdf24e381aaf03ea9b0061e))
* **broker:** a verified signature must name its signer ([fd4d0bd](https://github.com/kguardian-dev/kguardian/commit/fd4d0bdf46d78cdd5ac7614e58e2633b7e5861c2))
* **broker:** an empty export SBOM says 0 components reported by its source ([fd2eb62](https://github.com/kguardian-dev/kguardian/commit/fd2eb62d3dbf2ed87d88f23cc025cd7af4743d3d))
* **broker:** bound supply-chain ingest memory and harden its semantics ([2e0edf2](https://github.com/kguardian-dev/kguardian/commit/2e0edf21baa51543877f5260698515169539debc))
* **broker:** bound the export SBOM load by rows read, not the header count ([9d626df](https://github.com/kguardian-dev/kguardian/commit/9d626df70922ab82d5c7ef089f9998db040a3dad))
* **broker:** byte-bounded summaries, bidi controls refused, reason whitelist ([774758c](https://github.com/kguardian-dev/kguardian/commit/774758c8fbc9b4ca15c56672dc1d2a18f55ad0d7))
* **broker:** capability evidence needs whole-life capture on cap_capable; probed capabilities are kept; retention covers the window ([d25c8a4](https://github.com/kguardian-dev/kguardian/commit/d25c8a441ea4f35b5524ac3ea338895150b7081c))
* **broker:** capability evidence never fails the profile without the coverage functions ([c796224](https://github.com/kguardian-dev/kguardian/commit/c79622495c4ebd8193a9a2505235294cf30c13a8))
* **broker:** capability retention keys on probed; the SYS_ADMIN omission carries its requirement ([fec13f8](https://github.com/kguardian-dev/kguardian/commit/fec13f8feba6a97ecf28dddd325c5859a0fe338b))
* **broker:** carry export-bundle SBOMs as comments in the YAML stream ([2cbff4a](https://github.com/kguardian-dev/kguardian/commit/2cbff4a293cdab234b69cc8b081bdf88db682430))
* **broker:** charge the running feed at its worst-case row ([6c41fb8](https://github.com/kguardian-dev/kguardian/commit/6c41fb8804d8af885490385dc0018287800d2b78))
* **broker:** coverage fails on lost or pending events, untracked libraries and incomplete paths ([0f34d06](https://github.com/kguardian-dev/kguardian/commit/0f34d06384a8864dd4b7f6241e47e34ee633252b))
* **broker:** document and test that the CVE facts rebuild replaces rows ([951ca61](https://github.com/kguardian-dev/kguardian/commit/951ca61a89d75b340092499371516d2c1eb69168))
* **broker:** drift never fails the profile without the coverage function ([da07c5f](https://github.com/kguardian-dev/kguardian/commit/da07c5fddd2259da536baf4ebaec816538f05df8))
* **broker:** drift reads only the current pairs' unshipped files; every unevaluated check says why ([670cd96](https://github.com/kguardian-dev/kguardian/commit/670cd966be0301096debad477f4d8bba03be0a06))
* **broker:** evaluator and registry error text never reaches API clients ([0d5f251](https://github.com/kguardian-dev/kguardian/commit/0d5f2513c4a515d752bad2598d41aca2dd839925))
* **broker:** exposure needs observed ingress; keep every fixed version ([9f7a25d](https://github.com/kguardian-dev/kguardian/commit/9f7a25d238b7e22907278bc9060b5c2b209585fb))
* **broker:** follow the supplychain trust and index_digest contract ([668d750](https://github.com/kguardian-dev/kguardian/commit/668d750a283b10d7250c9f7bff66e20d4d58658b))
* **broker:** honest read charges, whole-or-refused identities, verdict consistency ([07c65e5](https://github.com/kguardian-dev/kguardian/commit/07c65e5f8735c1e1e87698f32fe333d1245a5f79))
* **broker:** incomplete heartbeats are never covered; cap coverage batches while parsing ([b2b0f81](https://github.com/kguardian-dev/kguardian/commit/b2b0f818863b042e1df88d829a0033f42a5e6dde))
* **broker:** index workload_containers by workload for the profile gate ([54ed9c1](https://github.com/kguardian-dev/kguardian/commit/54ed9c15ebaa3c679177c4aea5c0afa4fbb11557))
* **broker:** keep containers with a malformed image reference ([14b3923](https://github.com/kguardian-dev/kguardian/commit/14b3923c69b3aae73d0e9706a3cd4b8fe24d24c1))
* **broker:** keep CVE-level KEV and EPSS in one row per CVE ([881b19b](https://github.com/kguardian-dev/kguardian/commit/881b19b663b96af1adf5b068350687a638beb227))
* **broker:** leave a probed-only SYS_ADMIN out of the capabilities recommendation when no_new_privs is in place ([3d6e961](https://github.com/kguardian-dev/kguardian/commit/3d6e961c04548763d57e37f59e097443b0d17f13))
* **broker:** list every trusted identity for review; every Kyverno spelling; escaped comments ([269a236](https://github.com/kguardian-dev/kguardian/commit/269a23662fb0a53af57f7ade54eb9b16891be067))
* **broker:** never treat a container as covered from partial use evidence ([a1d17e8](https://github.com/kguardian-dev/kguardian/commit/a1d17e8c87ad3ed8732c7a99b458f1bbe67d873f))
* **broker:** no line break can escape a comment in the export YAML ([951698d](https://github.com/kguardian-dev/kguardian/commit/951698dba8930288d4a96c5c03d759aeea6f325b))
* **broker:** one shared comment escaper, blanking every control character ([f1c451e](https://github.com/kguardian-dev/kguardian/commit/f1c451e84a8cfed07557970bdd3d2d2e6d3e0b0b))
* **broker:** only count digests whose container is actually running ([7ce08f8](https://github.com/kguardian-dev/kguardian/commit/7ce08f8e030872fc4debda95fe35d5e390605194))
* **broker:** put image inventory reads behind per-route authorisation ([1741726](https://github.com/kguardian-dev/kguardian/commit/1741726e396ffc177a9405569304ea560923817e))
* **broker:** rebuild CVE facts in their own short, table-locked transaction ([cc17844](https://github.com/kguardian-dev/kguardian/commit/cc17844245240444da8a1295000725762be68ad6))
* **broker:** redact hostnames, credentials and tokens in attestation detail ([5198290](https://github.com/kguardian-dev/kguardian/commit/51982909c770062ee1019017b204e441e3f90ab4))
* **broker:** redact JWTs in attestation detail ([#1715](https://github.com/kguardian-dev/kguardian/issues/1715)) ([4cfcad5](https://github.com/kguardian-dev/kguardian/commit/4cfcad5ac6299b02f6f4503dade3ba366128be65))
* **broker:** refuse control characters in attestation posts; verdict contract ([08007b4](https://github.com/kguardian-dev/kguardian/commit/08007b44676ae0bfff1fa99a144eed1db8024a8b))
* **broker:** refuse line breaks and control characters in image references ([bfe7740](https://github.com/kguardian-dev/kguardian/commit/bfe7740d6572656fd3fb6babf27812f3bf06fb08))
* **broker:** release a pod's old digests when it reports a container with no digest ([26cf6b1](https://github.com/kguardian-dev/kguardian/commit/26cf6b1896ebf98893febf28c2c60ddeb5017c18))
* **broker:** resolve KEV and EPSS per CVE across sources before tiering ([0c25f28](https://github.com/kguardian-dev/kguardian/commit/0c25f28871f8feda787d5fcf1c29cd0e3a710237))
* **broker:** test that an unfinished in-use pass never counts as complete ([a99e3b5](https://github.com/kguardian-dev/kguardian/commit/a99e3b5be72ed604f39f69ad197e881b16cd1b36))
* **broker:** the profile GET answers an unknown workload at its small gate ([3526c47](https://github.com/kguardian-dev/kguardian/commit/3526c4754fb23c7910bd030d4b832da006fb8280))
* **broker:** the verdict follows the signature error classes ([da62a02](https://github.com/kguardian-dev/kguardian/commit/da62a022ae25da68d2f5def3233a1d8a3420354f))
* **broker:** tolerate reason codes from a newer supplychain ([1dbf3a1](https://github.com/kguardian-dev/kguardian/commit/1dbf3a19fa41497e3762ed4129f6f4492ea5cec1))
* **broker:** VEX cap keeps version groups whole; SBOM charge from real sizes ([00c2bb5](https://github.com/kguardian-dev/kguardian/commit/00c2bb5f5b6d89a99bd679524dd98bd19ef2177c))
* **broker:** workload runtime reads use the primary key prefix; live tests restore the coverage function ([9c587f9](https://github.com/kguardian-dev/kguardian/commit/9c587f901cb1bf8d65cad39dace2bff09af5ee4c))
* **runtime-inventory:** a controller restart ends the gap-free coverage run ([2524713](https://github.com/kguardian-dev/kguardian/commit/2524713387a180cf84dbd9999180ba9a18eca952))


### Documentation

* the admission policy generation takes the whole read budget ([2f11dbb](https://github.com/kguardian-dev/kguardian/commit/2f11dbb58b3dd5cd05e44cc53165e3892965db87))

## [1.18.2](https://github.com/kguardian-dev/kguardian/compare/broker/v1.18.1...broker/v1.18.2) (2026-09-23)


### Bug Fixes

* **broker:** cache the GET /seccomp/profiles body so pollers share one rebuild ([dc40064](https://github.com/kguardian-dev/kguardian/commit/dc400642f62e90f62fc70ac332ba351f5c0fba94))
* **broker:** cache the GET /seccomp/profiles body so pollers share one rebuild ([a8d0abe](https://github.com/kguardian-dev/kguardian/commit/a8d0abeaecfd1f2929cf1dbfd120138a853438ea))
* **broker:** prune node_compute_latest rows for nodes that left the cluster ([#1631](https://github.com/kguardian-dev/kguardian/issues/1631)) ([2d48b44](https://github.com/kguardian-dev/kguardian/commit/2d48b445fb2e16b15d3e816544d839cb6140f4dd))

## [1.18.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.18.0...broker/v1.18.1) (2026-09-16)


### Bug Fixes

* **broker:** drop pod annotations from /pod/info, which were most of its weight ([#1602](https://github.com/kguardian-dev/kguardian/issues/1602)) ([e4462c9](https://github.com/kguardian-dev/kguardian/commit/e4462c97ac028921bc779bb43daf93d005fbfb28))

## [1.18.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.17.0...broker/v1.18.0) (2026-09-14)


### Features

* capture kernel seccomp verdicts and surface them as denials ([#1574](https://github.com/kguardian-dev/kguardian/issues/1574)) ([0db143c](https://github.com/kguardian-dev/kguardian/commit/0db143cb2643756ad0b78f5c7133f7753e91f61d))

## [1.17.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.16.1...broker/v1.17.0) (2026-09-11)


### Features

* live compute gauges and noisy-neighbour detection ([#1531](https://github.com/kguardian-dev/kguardian/issues/1531)) ([62959c2](https://github.com/kguardian-dev/kguardian/commit/62959c2be3d1fb71611c0ab77308a5d56af6ac91))

## [1.16.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.16.0...broker/v1.16.1) (2026-09-09)


### Bug Fixes

* **broker:** stop the seccomp profile list allocating per syscall name ([1cae69b](https://github.com/kguardian-dev/kguardian/commit/1cae69bba1d5170c6d06f7249861c874955a6a94))
* **broker:** stop the seccomp profile list reading syscall blobs at all ([ce516b0](https://github.com/kguardian-dev/kguardian/commit/ce516b004244a09d2bdc5d6a87d12ec0a51f8d9d))
* **broker:** stop the seccomp profile list reading syscall blobs at all ([5af98b6](https://github.com/kguardian-dev/kguardian/commit/5af98b64c2d0e7a50010b9121bd314430e17bf64))
* stop the seccomp profile list allocating per-name, and admit it to the read budget ([f03903f](https://github.com/kguardian-dev/kguardian/commit/f03903f3a106fe3faafecbbac37f2b7fae7f68fe))

## [1.16.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.15.1...broker/v1.16.0) (2026-09-08)


### Features

* detect AWS VPC CNI and align the policy builder with what the cluster enforces ([#1478](https://github.com/kguardian-dev/kguardian/issues/1478)) ([231fe4a](https://github.com/kguardian-dev/kguardian/commit/231fe4a1b7196bdaa93b3429bc454d6c9c774f1d))


### Bug Fixes

* say why a connection was blocked instead of assuming a policy did it ([#1481](https://github.com/kguardian-dev/kguardian/issues/1481)) ([dbdb10c](https://github.com/kguardian-dev/kguardian/commit/dbdb10c212bbdb3219dc21dd0ab6f5fe1c84ccbf))
* stop silently dropping observed flows and bound broker reads ([#1473](https://github.com/kguardian-dev/kguardian/issues/1473)) ([00d8f00](https://github.com/kguardian-dev/kguardian/commit/00d8f004a28bc6c449ea9befaa356e023047581f))

## [1.15.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.15.0...broker/v1.15.1) (2026-09-03)


### Bug Fixes

* resolve peer identity at ingest and guard by-IP attribution on pod start time ([#1447](https://github.com/kguardian-dev/kguardian/issues/1447)) ([fb6dfed](https://github.com/kguardian-dev/kguardian/commit/fb6dfed55a4be4990ba3f5358764ad3e50a0687b))
* resolve peer identity at ingest and guard by-IP attribution on pod start time ([#1447](https://github.com/kguardian-dev/kguardian/issues/1447)) ([fb6dfed](https://github.com/kguardian-dev/kguardian/commit/fb6dfed55a4be4990ba3f5358764ad3e50a0687b))


### Documentation

* peer-attribution concepts page, API reference, UPGRADING. ([fb6dfed](https://github.com/kguardian-dev/kguardian/commit/fb6dfed55a4be4990ba3f5358764ad3e50a0687b))

## [1.15.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.14.0...broker/v1.15.0) (2026-09-03)


### Features

* align policy generation with the cluster CNI ([#1421](https://github.com/kguardian-dev/kguardian/issues/1421)) ([c0d9aa6](https://github.com/kguardian-dev/kguardian/commit/c0d9aa67a33c079387ae930d78a88fb130c64339))
* per-workload seccomp profile distribution ([#1418](https://github.com/kguardian-dev/kguardian/issues/1418)) ([c93c9b4](https://github.com/kguardian-dev/kguardian/commit/c93c9b44cf54a3bffefd6a378ffc1b1c12afaf9a))
* tiered syscall capture and CR-driven seccomp profile distribution ([2f0b513](https://github.com/kguardian-dev/kguardian/commit/2f0b5133e2921d36c182863dbdae2d7e1ef0c5d7))
* tiered syscall capture and CR-driven seccomp profile distribution ([#1427](https://github.com/kguardian-dev/kguardian/issues/1427)) ([2f0b513](https://github.com/kguardian-dev/kguardian/commit/2f0b5133e2921d36c182863dbdae2d7e1ef0c5d7))


### Bug Fixes

* Cilium policies carry the namespace label for cross-namespace peers ([515de3d](https://github.com/kguardian-dev/kguardian/commit/515de3db9c9607ea2381fad0ab394cb732b169b0))
* record traffic to node IPs and render host-network peers correctly ([515de3d](https://github.com/kguardian-dev/kguardian/commit/515de3db9c9607ea2381fad0ab394cb732b169b0))
* record traffic to node IPs and render host-network peers correctly ([#1431](https://github.com/kguardian-dev/kguardian/issues/1431)) ([515de3d](https://github.com/kguardian-dev/kguardian/commit/515de3db9c9607ea2381fad0ab394cb732b169b0))

## [1.14.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.13.1...broker/v1.14.0) (2026-09-02)


### Features

* **broker:** aggregate environment signals into the check-in ([f0bb077](https://github.com/kguardian-dev/kguardian/commit/f0bb0777a15fe9b5db45e3809ef330b149ac1671))
* **telemetry:** report environment signals in the check-in ([fcab3f4](https://github.com/kguardian-dev/kguardian/commit/fcab3f4bcd415e0485a2c982f2ac11e91e5e0aab))


### Bug Fixes

* serve the frontend and broker on both IP families ([#1406](https://github.com/kguardian-dev/kguardian/issues/1406)) ([da56804](https://github.com/kguardian-dev/kguardian/commit/da568046cbd90e3f2f0ed37abb1495ce9d677e1a))

## [1.13.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.13.0...broker/v1.13.1) (2026-09-01)


### Bug Fixes

* **broker:** bound /pod/traffic/{name} like the cluster-wide endpoint ([10b34f7](https://github.com/kguardian-dev/kguardian/commit/10b34f7cdf5af36198125b22cafa9480b66d6a82))
* classify TCP direction from socket state, not a port heuristic ([593e925](https://github.com/kguardian-dev/kguardian/commit/593e9253655fa8f6ebf848018dbd3e6e57fc84b8))

## [1.13.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.12.4...broker/v1.13.0) (2026-09-01)


### Features

* capture IPv6 traffic and emit /128 peer rules ([#1370](https://github.com/kguardian-dev/kguardian/issues/1370)) ([c1bbf51](https://github.com/kguardian-dev/kguardian/commit/c1bbf51c0d9d8d2f8216081fbb7d6aa113541a5f))

## [1.12.4](https://github.com/kguardian-dev/kguardian/compare/broker/v1.12.3...broker/v1.12.4) (2026-08-12)


### Bug Fixes

* **deps:** patch vulnerable Rust transitives in broker + controller (security) ([#1264](https://github.com/kguardian-dev/kguardian/issues/1264)) ([b5f3117](https://github.com/kguardian-dev/kguardian/commit/b5f3117a717ee46dfff18d291a3352b9bb8b8e98))

## [1.12.3](https://github.com/kguardian-dev/kguardian/compare/broker/v1.12.2...broker/v1.12.3) (2026-07-28)


### Code Refactoring

* **broker:** remove dead single-row POST /pod/traffic endpoint ([#1166](https://github.com/kguardian-dev/kguardian/issues/1166)) ([6cc8b57](https://github.com/kguardian-dev/kguardian/commit/6cc8b57ccd02010b651ed578f8c9b46defb8073e))

## [1.12.2](https://github.com/kguardian-dev/kguardian/compare/broker/v1.12.1...broker/v1.12.2) (2026-07-21)


### Bug Fixes

* **broker:** ignore semver build metadata in version check comparisons ([#1126](https://github.com/kguardian-dev/kguardian/issues/1126)) ([5cde86a](https://github.com/kguardian-dev/kguardian/commit/5cde86aaba64a73742ae372a22f26f7c4aeb2a2f))

## [1.12.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.12.0...broker/v1.12.1) (2026-07-21)


### Bug Fixes

* **broker:** pin builder to rust:1-bookworm to match runtime glibc ([#1120](https://github.com/kguardian-dev/kguardian/issues/1120)) ([32c41c7](https://github.com/kguardian-dev/kguardian/commit/32c41c7e5f6ea6b2fcb0ab99e6832cfe08c61080))


### Documentation

* repo-wide accuracy pass — remove obsolete, untrue, and misleading content ([#1115](https://github.com/kguardian-dev/kguardian/issues/1115)) ([72e672d](https://github.com/kguardian-dev/kguardian/commit/72e672d26d62b7c416b5fb4b526b8a7e18c7ab81))

## [1.12.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.11.1...broker/v1.12.0) (2026-07-19)


### Features

* **broker:** anonymous daily version check-in and /version endpoint ([#1098](https://github.com/kguardian-dev/kguardian/issues/1098)) ([bc6accf](https://github.com/kguardian-dev/kguardian/commit/bc6accf90bbf95aece872195d6939eb3642a2b03))

## [1.11.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.11.0...broker/v1.11.1) (2026-07-19)


### Bug Fixes

* **broker:** add statement_timeout backstop on DB connections ([#1036](https://github.com/kguardian-dev/kguardian/issues/1036)) ([4d139c2](https://github.com/kguardian-dev/kguardian/commit/4d139c25512bee3f4b0e543fde0993cd1e29f2e6))
* **broker:** bound /pod/traffic to stop oversized-response failures ([#1034](https://github.com/kguardian-dev/kguardian/issues/1034)) ([bf10c4a](https://github.com/kguardian-dev/kguardian/commit/bf10c4a626da9d6351ce504efbe41f8d79a85c9c))

## [1.11.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.10.1...broker/v1.11.0) (2026-06-29)


### Features

* MCP/LLM integration uplift + data-path hardening ([572b31f](https://github.com/kguardian-dev/kguardian/commit/572b31fdcb470af9f6c844186fb9b8fa8cc8b83f))

## [1.10.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.10.0...broker/v1.10.1) (2026-06-09)


### Bug Fixes

* **deps:** update rust crate reqwest to 0.13 ([#855](https://github.com/kguardian-dev/kguardian/issues/855)) ([c47bec2](https://github.com/kguardian-dev/kguardian/commit/c47bec2760b81defd9062520b5ee23b56e0e52fe))

## [1.10.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.9.1...broker/v1.10.0) (2026-06-01)


### Features

* massive-uplift production hardening release ([#888](https://github.com/kguardian-dev/kguardian/issues/888)) ([176a160](https://github.com/kguardian-dev/kguardian/commit/176a160ae4f63baf46a6b5372a2b91040c28961f))


### Bug Fixes

* **controller:** one-shot warn instead of stderr-flood on ring-buffer receiver close ([846d04d](https://github.com/kguardian-dev/kguardian/commit/846d04db1cb509659d18bba0f614d4bd9bf9e5e9))

## [1.9.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.9.0...broker/v1.9.1) (2026-05-09)


### Bug Fixes

* **broker:** /health checks schema state so kubelet self-heals on DB wipe ([#876](https://github.com/kguardian-dev/kguardian/issues/876)) ([919ae87](https://github.com/kguardian-dev/kguardian/commit/919ae8727818ff8042eb7bd46574b40bd124f65f))

## [1.9.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.8.0...broker/v1.9.0) (2026-05-07)


### Features

* **broker:** audit_verdicts retention loop ([#858](https://github.com/kguardian-dev/kguardian/issues/858)) ([d1a309b](https://github.com/kguardian-dev/kguardian/commit/d1a309b258e2ecd6ff4741fdc133bd2b2e29203e))
* **frontend,broker:** audit verdicts panel — Allow + WouldDeny preview ([#859](https://github.com/kguardian-dev/kguardian/issues/859)) ([f44cc17](https://github.com/kguardian-dev/kguardian/commit/f44cc17af83a1de9ebd2160776dc5569aebb8d31))

## [1.8.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.7.1...broker/v1.8.0) (2026-05-07)


### Features

* AuditNetworkPolicy — preview NetworkPolicy impact, end-to-end ([#851](https://github.com/kguardian-dev/kguardian/issues/851)) ([05acd27](https://github.com/kguardian-dev/kguardian/commit/05acd270883a0555384d9701be47c0b5503793e0))

## [1.7.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.7.0...broker/v1.7.1) (2026-03-01)


### Bug Fixes

* **ci:** fix release-please extra-files paths and sync VERSION files ([#692](https://github.com/kguardian-dev/kguardian/issues/692)) ([452bcad](https://github.com/kguardian-dev/kguardian/commit/452bcad0f8a13388f758569036e239bf3776036b))

## [1.7.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.6.1...broker/v1.7.0) (2026-02-22)


### Features

* Upgrade crates ([#664](https://github.com/kguardian-dev/kguardian/issues/664)) ([0f8e1e0](https://github.com/kguardian-dev/kguardian/commit/0f8e1e0744d644bb5b588ceaaa740d07fbb514e8))


### Bug Fixes

* **frontend,llm-bridge,mcp-server:** remediate security, performance, and stability issues ([#670](https://github.com/kguardian-dev/kguardian/issues/670)) ([f319cc0](https://github.com/kguardian-dev/kguardian/commit/f319cc008a7134dc1b8382fbc8532696c5c8febe))

## [1.6.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.6.0...broker/v1.6.1) (2026-02-18)


### Bug Fixes

* **broker:** add DB readiness gate and migration retries ([#661](https://github.com/kguardian-dev/kguardian/issues/661)) ([3543a63](https://github.com/kguardian-dev/kguardian/commit/3543a63950a316c13782a055f52094c0d67339a5))

## [1.6.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.5.0...broker/v1.6.0) (2025-12-20)


### Features

* update rust crates ([#578](https://github.com/kguardian-dev/kguardian/issues/578)) ([8e07e0a](https://github.com/kguardian-dev/kguardian/commit/8e07e0a8b9caa68526f01fe90c0f27b1a23e6b38))

## [1.5.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.4.0...broker/v1.5.0) (2025-11-30)


### Features

* Store the pod owners selector label ([#509](https://github.com/kguardian-dev/kguardian/issues/509)) ([ac6641b](https://github.com/kguardian-dev/kguardian/commit/ac6641bcfd1321781e7e6dde098ce592fd9dd0b6))

## [1.4.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.3.0...broker/v1.4.0) (2025-11-11)


### Features

* Add a new field in pod_details to get store pod identity ([#467](https://github.com/kguardian-dev/kguardian/issues/467)) ([0d78fa2](https://github.com/kguardian-dev/kguardian/commit/0d78fa242da1ffd88c4c5f820546151cb11ac5e5))

## [1.3.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.2.0...broker/v1.3.0) (2025-11-06)


### Features

* Add new endpoint to broker api to get pod details by name ([#437](https://github.com/kguardian-dev/kguardian/issues/437)) ([393b0c1](https://github.com/kguardian-dev/kguardian/commit/393b0c1e11bf999168c84cfa325dd11e7de0b9ee))
* Track pod liveliness in the cluster ([9b5b692](https://github.com/kguardian-dev/kguardian/commit/9b5b6920f495c3b40e073026e0bdfb75f496f101))

## [1.2.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.1.1...broker/v1.2.0) (2025-11-05)


### Features

* performance improvements ([#418](https://github.com/kguardian-dev/kguardian/issues/418)) ([3fcbbb8](https://github.com/kguardian-dev/kguardian/commit/3fcbbb8a227885fd61e0a26812d5a429aec24803))

## [1.1.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.1.0...broker/v1.1.1) (2025-11-01)


### Bug Fixes

* release-please changelogs ([bb81def](https://github.com/kguardian-dev/kguardian/commit/bb81defdfdde39a0f6f00761dfb2fbd4bf6cc79f))

## [1.1.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.0.0...broker/v1.1.0) (2025-11-01)


### Features

* Expose get api to invoke podsyscall details ([d27612f](https://github.com/kguardian-dev/kguardian/commit/d27612feff19fe07fe5411bbed09e11c1dd18e91))
* Store syscall details in db ([934cab2](https://github.com/kguardian-dev/kguardian/commit/934cab22c591a4f443da5a33a720f8cce60cc15a))
* update packages ([8ac1788](https://github.com/kguardian-dev/kguardian/commit/8ac17889634e3fdfd73253de47a80c87a3d7c012))


### Bug Fixes

* cleanup ([613f16a](https://github.com/kguardian-dev/kguardian/commit/613f16a89c24b4d3ff5e4d299da0ef61cd6260ae))
* **deps:** update rust crate actix-web to v4.10.2 ([bb71e1a](https://github.com/kguardian-dev/kguardian/commit/bb71e1af5174ccecdb5919eaf3c05e43ee3806c4))
* **deps:** update rust crate actix-web to v4.6.0 ([6f45faf](https://github.com/kguardian-dev/kguardian/commit/6f45fafff5089b866318a2f0d578bebf8d74fd66))
* **deps:** update rust crate actix-web to v4.6.0 ([3de2e08](https://github.com/kguardian-dev/kguardian/commit/3de2e08b2975b3cd10e07bcd69d7f2606866f6c7))
* **deps:** update rust crate actix-web to v4.7.0 ([bf2b9ac](https://github.com/kguardian-dev/kguardian/commit/bf2b9ac8f2c8cf332641abae3583ca1ff954603b))
* **deps:** update rust crate actix-web to v4.7.0 ([2e2768d](https://github.com/kguardian-dev/kguardian/commit/2e2768d54a7b3dc0e20eb49e25591ec0cde6edd0))
* **deps:** update rust crate chrono to v0.4.39 ([6cadd09](https://github.com/kguardian-dev/kguardian/commit/6cadd0922b08e1eab86a7804e684d4179fc3f6a2))
* **deps:** update rust crate chrono to v0.4.39 ([00c1d4a](https://github.com/kguardian-dev/kguardian/commit/00c1d4a37805a351f3ca03e7d5f0f856b648a8ab))
* **deps:** update rust crate diesel to v2.2.10 ([eb3aad8](https://github.com/kguardian-dev/kguardian/commit/eb3aad8cc2766c7400166a5b3b4b816c68851e3b))
* **deps:** update rust crate diesel to v2.2.7 ([98b8b7b](https://github.com/kguardian-dev/kguardian/commit/98b8b7b716861658eef2113d7bf7b4a2beaebdd8))
* **deps:** update rust crate diesel_migrations to v2.3.0 ([#337](https://github.com/kguardian-dev/kguardian/issues/337)) ([776a8ae](https://github.com/kguardian-dev/kguardian/commit/776a8ae112fbf81ceede8c0f974fd30a94932418))
* **deps:** update rust crate serde_json to v1.0.139 ([293950f](https://github.com/kguardian-dev/kguardian/commit/293950fbaf4a98d5b939a966d745fbc5582c1ca5))
* **deps:** update rust crate serde_json to v1.0.140 ([2c66b1d](https://github.com/kguardian-dev/kguardian/commit/2c66b1d4ff94d41585cd2c93cc688c7999c5cd22))
* **deps:** update rust crate thiserror to v1.0.61 ([3a8a540](https://github.com/kguardian-dev/kguardian/commit/3a8a54098a3ce3de15705f854734d4f4b7e86685))
* **deps:** update rust crate thiserror to v1.0.61 ([1a9480d](https://github.com/kguardian-dev/kguardian/commit/1a9480d55eb33792ea22f2fb83ba636e8d04bc6b))
* **deps:** update rust crate thiserror to v2 ([d9636c0](https://github.com/kguardian-dev/kguardian/commit/d9636c09b59d94df7a62e0c7560b3c0fd2e78d8a))
* **deps:** update rust crate thiserror to v2 ([43c36bb](https://github.com/kguardian-dev/kguardian/commit/43c36bb1efdb448d4b94ad8d2e9b159e53b93bda))
* **deps:** update rust crate thiserror to v2.0.12 ([ab1f6a5](https://github.com/kguardian-dev/kguardian/commit/ab1f6a5599e58d8fe745d7c966fe9c2f99d6c52f))
* **deps:** update rust crate time to v0.3.37 ([1bd7ceb](https://github.com/kguardian-dev/kguardian/commit/1bd7cebd3323dc0308f18f664b50981505ba8237))
* **deps:** update rust crate time to v0.3.37 ([9cd083a](https://github.com/kguardian-dev/kguardian/commit/9cd083afe38326e92ce35f23f698e2b6ff7a5ac8))
* **deps:** update rust crate uuid to v1.18.1 ([#317](https://github.com/kguardian-dev/kguardian/issues/317)) ([1385d0a](https://github.com/kguardian-dev/kguardian/commit/1385d0a9a139c3def236181ae5b94fcc7c6cddcc))
* **deps:** update serde monorepo to v1.0.218 ([8be989b](https://github.com/kguardian-dev/kguardian/commit/8be989b2e33f2253362d8785b183d8f0dbff94e1))
* **deps:** update serde monorepo to v1.0.219 ([04694dc](https://github.com/kguardian-dev/kguardian/commit/04694dcbce8c9d6c539db5a9f24167a5ae7254bf))
* **deps:** update tokio-tracing monorepo ([a3a2db5](https://github.com/kguardian-dev/kguardian/commit/a3a2db5916163c0bfd1185c443b80b47b25a6ba1))
* **deps:** update tokio-tracing monorepo ([2e0ade3](https://github.com/kguardian-dev/kguardian/commit/2e0ade381fee773ef414ae058d382847b263d04c))
* Dockefile cleanups ([1dce05d](https://github.com/kguardian-dev/kguardian/commit/1dce05d032914290b2580c9b341a7c6497b75e86))
* Dockefile cleanups ([823da4c](https://github.com/kguardian-dev/kguardian/commit/823da4ce93a6999e3a7e8a720d5fdbd4f6d28641))
* linting ([6728f10](https://github.com/kguardian-dev/kguardian/commit/6728f1046bfc6361178dde0d796b1f8abc2aa0cc))
* send the syscall data as a batch and also introduce caching in network ([d13e517](https://github.com/kguardian-dev/kguardian/commit/d13e517d196f30dc42f7825881926cee9f3b29b5))
