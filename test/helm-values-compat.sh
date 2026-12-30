#!/usr/bin/env bash
# G4 chart values-compatibility gate.
#
# Renders the CURRENT chart with the value sets real operators are running —
# especially the legacy per-component AI flags that predate the ai.enabled
# umbrella — and asserts each still renders and produces the expected
# workloads. This guards the charter's "upgrade for a year without a migration
# guide" promise: a `helm upgrade` onto the new chart with an old values file
# must never break. A fast template-render check (no cluster), complementing
# the ct install-on-kind job.
set -euo pipefail

CHART="$(cd "$(dirname "$0")/../charts/kguardian" && pwd)"
fail=0

# Images that know every setting. The tags in values.yaml are raised only when a
# release is cut, and the chart refuses a setting that its image would ignore
# (kguardian.oldImagesGuard). A tag in a case's own arguments wins.
NEW=99.0.0
IMAGES=(--set "controller.image.tag=$NEW,broker.image.tag=$NEW,frontend.image.tag=$NEW,llmBridge.image.tag=$NEW,evaluator.image.tag=$NEW,supplychain.image.tag=$NEW,nodeCatalog.worker.image.tag=$NEW")

# render <name> <helm-args...> — template the chart, capture output or fail.
render() {
  local name="$1"; shift
  if ! OUT="$(helm template compat "$CHART" "${IMAGES[@]}" "$@" 2>/dev/null)"; then
    echo "FAIL [$name]: chart did not render with: $*"
    fail=1
    return 1
  fi
  return 0
}

# assert_has <label> <needle> — OUT must contain needle.
assert_has() { grep -q "$2" <<<"$OUT" || { echo "FAIL [$1]: expected to find '$2'"; fail=1; }; }
# assert_absent <label> <needle> — OUT must NOT contain needle.
assert_absent() { grep -q "$2" <<<"$OUT" && { echo "FAIL [$1]: did not expect '$2'"; fail=1; } || true; }
# assert_cgroup_volume <label> — the cgroupfs hostPath volume is declared.
# Matched on the hostPath block rather than on `name: cgroupfs`, which the
# volumeMount also carries: the two halves are gated separately in the
# template and a check that cannot tell them apart passes when only one
# renders. See the compute-off case for what that costs.
assert_cgroup_volume() {
  grep -A2 '^      - name: cgroupfs' <<<"$OUT" | grep -q 'path: /sys/fs/cgroup' || \
    { echo "FAIL [$1]: expected a cgroupfs hostPath volume"; fail=1; }
}
# assert_deploys <label> <n> — exactly n Deployment workloads.
assert_deploys() {
  local got; got="$(grep -c '^kind: Deployment' <<<"$OUT" || true)"
  [ "$got" = "$2" ] || { echo "FAIL [$1]: expected $2 Deployments, got $got"; fail=1; }
}
# assert_render_fails <label> <needle> <helm-args...> — the chart must REFUSE to
# render, and the error must mention needle. For guards that are supposed to
# stop a dangerous config at template time rather than ship it to the cluster.
assert_render_fails() {
  local name="$1" needle="$2"; shift 2
  local err
  if err="$(helm template compat "$CHART" "${IMAGES[@]}" "$@" 2>&1)"; then
    echo "FAIL [$name]: chart rendered, but should have refused with: $*"
    fail=1
    return
  fi
  grep -q "$needle" <<<"$err" || {
    echo "FAIL [$name]: render failed as expected but the error did not mention '$needle'"
    fail=1
  }
}

echo "G4 chart values-compatibility check"

# 1. Defaults: core only, no AI workloads.
render "defaults" && {
  assert_deploys "defaults" 4
  assert_has     "defaults" "kguardian-broker"
  assert_absent  "defaults" "kguardian-llm-bridge"
  assert_absent  "defaults" "kguardian-mcp-server"
}

# 2. LEGACY per-component AI flags (pre-ai.enabled operators) must still work.
# The retired mcpServer.enabled / advisor.enabled keys are still passed here on
# purpose: an operator upgrading with an OLD values file that sets them must
# render without error (Helm ignores unknown values) and must NOT resurrect the
# retired workloads. The assistant is now a single workload (llm-bridge).
render "legacy-ai-flags" \
  --set llmBridge.enabled=true --set mcpServer.enabled=true --set advisor.enabled=true && {
  assert_deploys "legacy-ai-flags" 5
  assert_has     "legacy-ai-flags" "kguardian-llm-bridge"
  assert_absent  "legacy-ai-flags" "kguardian-mcp-server"
  assert_absent  "legacy-ai-flags" "kguardian-advisor"
}

# 3. New ai.enabled umbrella renders the single-workload assistant.
render "ai-umbrella" --set ai.enabled=true && {
  assert_deploys "ai-umbrella" 5
  assert_has     "ai-umbrella" "kguardian-llm-bridge"
  assert_absent  "ai-umbrella" "kguardian-mcp-server"
  assert_absent  "ai-umbrella" "kguardian-advisor"
}

# 3b. One-line provider path (ai.provider + ai.secret) wires the right env var.
render "ai-provider" --set ai.enabled=true --set ai.provider=anthropic --set ai.secret=my-llm-key && {
  assert_has "ai-provider" "ANTHROPIC_API_KEY"
  assert_has "ai-provider" "name: my-llm-key"
}

# 4. External database (database.enabled=false) must render with no bundled DB.
render "external-db" \
  --set database.enabled=false --set database.external.host=pg.example.com && {
  # External DB: core drops from 4 Deployments to 3 (no bundled postgres).
  # The kguardian-db-credentials Secret still renders (it holds the external
  # creds), so assert on the workload count, not the name string.
  assert_deploys "external-db" 3
  assert_has     "external-db" "kguardian-broker"
}

# 5. Broker auth. Default (off): no token env anywhere, so a default install
# is byte-for-byte what it was.
render "broker-auth-off" --set broker.auth.enabled=false && {
  assert_absent "broker-auth-off" "kguardian-broker-auth"
  assert_absent "broker-auth-off" "BROKER_AUTH_TOKEN"
  assert_absent "broker-auth-off" "BROKER_TOKEN_"
}

# workload <kind> <name> — the one rendered document of that kind and name.
workload() {
  # 141 is SIGPIPE: a grep -q after it may stop reading early.
  awk -v k="kind: $1" -v n="  name: $2" 'BEGIN { RS = "\n---\n" }
    index($0, k "\n") && index($0, "\n" n "\n") { print }' <<<"$OUT" || [ $? = 141 ]
}
# assert_client_key <label> <kind> <name> <key> — the workload's
# BROKER_AUTH_TOKEN comes from Secret key <key>.
assert_client_key() {
  local got
  got="$(workload "$2" "$3" | { grep -A4 'name: BROKER_AUTH_TOKEN' || true; } | sed -n 's/^ *key: //p')"
  [ "$got" = "$4" ] || { echo "FAIL [$1]: $2/$3 BROKER_AUTH_TOKEN key: want '$4', got '$got'"; fail=1; }
}

# 5a. Scoped auth (the default mode): each client mounts only its scope's key,
# the broker gets one env per scope, and the optional scopes stay optional.
render "broker-auth-scoped" \
  --set broker.auth.enabled=true --set broker.auth.existingSecret=kg-broker-token \
  --set llmBridge.enabled=true && {
  assert_client_key "broker-auth-scoped" DaemonSet  kguardian-controller ingest
  assert_client_key "broker-auth-scoped" Deployment kguardian-frontend   read
  assert_client_key "broker-auth-scoped" Deployment kguardian-llm-bridge read
  # Captured, not piped into grep -q: under pipefail an early-exiting grep
  # SIGPIPEs awk and fails the pipeline at random.
  broker_doc="$(workload Deployment kguardian-broker)"
  for v in READ INGEST SUPPLYCHAIN ADMIN; do
    grep -q "name: BROKER_TOKEN_$v" <<<"$broker_doc" || \
      { echo "FAIL [broker-auth-scoped]: broker lacks BROKER_TOKEN_$v"; fail=1; }
  done
  grep -q 'name: BROKER_AUTH_TOKEN' <<<"$broker_doc" && \
    { echo "FAIL [broker-auth-scoped]: broker must not get the legacy shared token"; fail=1; }
  # read/ingest are required keys; supplychain/admin optional while unused.
  [ "$(grep -c 'optional: true' <<<"$broker_doc")" = "2" ] || \
    { echo "FAIL [broker-auth-scoped]: expected exactly 2 optional token keys"; fail=1; }
}

# 5b. Legacy shared mode: the same values file an operator used before
# scopes (existingSecret + secretKey) still renders, with every component on
# the one key.
render "broker-auth-shared" \
  --set broker.auth.enabled=true --set broker.auth.existingSecret=kg-broker-token \
  --set broker.auth.mode=shared --set broker.auth.secretKey=token && {
  assert_client_key "broker-auth-shared" DaemonSet  kguardian-controller token
  assert_client_key "broker-auth-shared" Deployment kguardian-broker     token
  assert_absent     "broker-auth-shared" "BROKER_TOKEN_"
  # The shared token can write, so the frontend doesn't get it by default.
  assert_client_key "broker-auth-shared" Deployment kguardian-frontend   ""
}
render "broker-auth-shared-frontend-optin" \
  --set broker.auth.enabled=true --set broker.auth.existingSecret=kg-broker-token \
  --set broker.auth.mode=shared --set frontend.brokerAuth.allowSharedToken=true && {
  assert_client_key "broker-auth-shared-frontend-optin" Deployment kguardian-frontend token
}

# 5c. Custom key names are honoured.
render "broker-auth-custom-keys" \
  --set broker.auth.enabled=true --set broker.auth.existingSecret=kg \
  --set broker.auth.keys.read=ui-token --set broker.auth.keys.ingest=node-token && {
  assert_client_key "broker-auth-custom-keys" Deployment kguardian-frontend   ui-token
  assert_client_key "broker-auth-custom-keys" DaemonSet  kguardian-controller node-token
}

# 5d. On by default. Without a cluster nothing random is rendered, only named:
# Argo CD would replace the tokens on every sync (test/broker-auth-secret.sh has
# the rest).
render "broker-auth-default" && {
  assert_client_key "broker-auth-default" DaemonSet  kguardian-controller ingest
  assert_client_key "broker-auth-default" Deployment kguardian-frontend   read
  [ -z "$(workload Secret kguardian-broker-auth)" ] || \
    { echo "FAIL [broker-auth-default]: tokens rendered without a cluster to keep them in"; fail=1; }
}
# A browser has no token: the chart's Ingress must not send it to the Broker.
IN_ON=(--set frontend.ingress.enabled=true --set 'frontend.ingress.hosts[0].host=ui.example.com')
render "ingress-auth-on" "${IN_ON[@]}" && assert_absent "ingress-auth-on" "path: /api"
render "ingress-auth-off" "${IN_ON[@]}" --set broker.auth.enabled=false && {
  grep -q "path: /api" <<<"$OUT" || { echo "FAIL [ingress-auth-off]: apiPath no longer routes /api"; fail=1; }
}

# 5e. Guards.
assert_render_fails "broker-auth-shared-no-secret" "broker.auth.mode=shared requires broker.auth.existingSecret" \
  --set broker.auth.mode=shared
assert_render_fails "broker-auth-bad-mode" "broker.auth.mode must be" \
  --set broker.auth.enabled=true --set broker.auth.existingSecret=kg --set broker.auth.mode=open
# Supply-chain data never ships from an open broker, nor with a shared token.
assert_render_fails "supplychain-needs-auth" "supplychain.enabled=true requires broker.auth.enabled=true" --set broker.auth.enabled=false \
  --set supplychain.enabled=true
assert_render_fails "supplychain-needs-scoped" "requires broker.auth.mode=scoped" \
  --set supplychain.enabled=true --set broker.auth.enabled=true \
  --set broker.auth.existingSecret=kg --set broker.auth.mode=shared
render "supplychain-with-auth" \
  --set supplychain.enabled=true --set broker.auth.enabled=true --set broker.auth.existingSecret=kg && {
  # With a supply-chain component on, its key becomes required.
  [ "$(workload Deployment kguardian-broker | grep -c 'optional: true')" = "1" ] || \
    { echo "FAIL [supplychain-with-auth]: the supplychain key must be required"; fail=1; }
}

# ---------------------------------------------------------------------------
# Gateway support (ai.baseUrl / ai.model) and the external MCP endpoint.
# Both features are opt-in and default-off; these cases pin that down so a
# future change cannot start emitting them on a default install.
# ---------------------------------------------------------------------------

# 6. Defaults emit NONE of the new env vars. Deliberately a separate render
# from case 1 so the original default-install assertions stay untouched.
render "defaults-no-new-env" && {
  for v in MCP_ENABLED MCP_AUTH_TOKEN MCP_RATE_LIMIT_PER_MIN \
           OPENAI_BASE_URL ANTHROPIC_BASE_URL GEMINI_BASE_URL COPILOT_BASE_URL \
           OPENAI_MODEL ANTHROPIC_MODEL GEMINI_MODEL COPILOT_MODEL; do
    assert_absent "defaults-no-new-env" "$v"
  done
  # And the assistant itself is still off, so behaviour is wholly unchanged.
  assert_deploys "defaults-no-new-env" 4
}

# 6b. The assistant enabled WITHOUT the new keys must also emit none of them —
# this is the shape an existing operator upgrades into, and it must be a no-op.
render "ai-enabled-no-new-env" --set ai.enabled=true --set ai.provider=anthropic --set ai.secret=k && {
  assert_has    "ai-enabled-no-new-env" "ANTHROPIC_API_KEY"
  assert_absent "ai-enabled-no-new-env" "ANTHROPIC_BASE_URL"
  assert_absent "ai-enabled-no-new-env" "ANTHROPIC_MODEL"
  assert_absent "ai-enabled-no-new-env" "MCP_ENABLED"
}

# 7. ai.baseUrl / ai.model map onto the right env var for every provider.
# Note the gemini row: the API key is GOOGLE_API_KEY while the base and model
# are GEMINI_*. That asymmetry is intentional (the key is named for the vendor,
# the endpoint for the provider kguardian exposes) and the bridge reads exactly
# these names — assert it so nobody "fixes" it into a silent breakage.
while read -r provider key base model; do
  render "gateway-$provider" \
    --set ai.enabled=true --set ai.provider="$provider" --set ai.secret=k \
    --set ai.baseUrl=http://gw.example.com:4000/v1 --set ai.model=local-model-id && {
    assert_has "gateway-$provider" "$key"
    assert_has "gateway-$provider" "name: $base"
    assert_has "gateway-$provider" "name: $model"
    assert_has "gateway-$provider" "http://gw.example.com:4000/v1"
  }
done <<'PROVIDERS'
openai    OPENAI_API_KEY    OPENAI_BASE_URL    OPENAI_MODEL
anthropic ANTHROPIC_API_KEY ANTHROPIC_BASE_URL ANTHROPIC_MODEL
gemini    GOOGLE_API_KEY    GEMINI_BASE_URL    GEMINI_MODEL
copilot   GITHUB_TOKEN      COPILOT_BASE_URL   COPILOT_MODEL
PROVIDERS

# 7b. Whitespace-only counts as unset — no env var at all, rather than one
# carrying "   ". The bridge trims and would treat it as unset either way, but
# an emitted-but-blank var is a confusing thing to find in `kubectl describe`.
render "gateway-whitespace" \
  --set ai.enabled=true --set ai.provider=openai --set ai.secret=k \
  --set 'ai.baseUrl=   ' --set 'ai.model=  ' && {
  assert_has    "gateway-whitespace" "OPENAI_API_KEY"
  assert_absent "gateway-whitespace" "OPENAI_BASE_URL"
  assert_absent "gateway-whitespace" "OPENAI_MODEL"
}

# 7c. A base URL with no provider is a silent no-op waiting to happen — the
# chart cannot know which env var to write. Fail loudly instead.
assert_render_fails "gateway-no-provider" "require ai.provider" \
  --set ai.enabled=true --set ai.baseUrl=http://gw.example.com:4000/v1

# Image tags for the ai.allowedModels and ai.chat.auth cases below. The chart
# refuses either value on a release that ignores it (7e and 8o), so every case
# that sets one names its tags instead of leaning on the chart's defaults,
# which move with every release. 1.13.2 and 1.21.1 are the last llm-bridge and
# frontend releases that ignore the variables.
OLD_BRIDGE=(--set llmBridge.image.tag=1.13.2)
OLD_FRONTEND=(--set frontend.image.tag=1.21.1)
NEW_BRIDGE=(--set llmBridge.image.tag=1.13.3)
NEW_FRONTEND=(--set frontend.image.tag=1.21.2)
# default_tag <component> — the component's image.tag default in values.yaml.
default_tag() {
  awk -v c="$1:" '$0 == c { f = 1 } f && /^    tag:/ { gsub(/"/, "", $2); print $2; exit }' "$CHART/values.yaml"
}
# at_or_below <version> <limit> — version sorts at or below limit.
at_or_below() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n1)" = "$2" ]; }

# 7d. ai.allowedModels: the model ids a chat request may name, as
# ALLOWED_MODELS on the llm-bridge. Opt-in: empty (the default) emits nothing
# and the bridge keeps passing through every id its request schema accepts.
# allowed_models — the value of the llm-bridge's ALLOWED_MODELS, "" if unset.
allowed_models() {
  workload Deployment kguardian-llm-bridge | { grep -A1 'name: ALLOWED_MODELS' || true; } | sed -n 's/^ *value: //p'
}
MODELS_ON=(--set ai.enabled=true "${NEW_BRIDGE[@]}")
# Unset renders on the releases that ignore the variable, with none of it.
render "allowed-models-off" --set ai.enabled=true --set ai.provider=openai --set ai.secret=k \
  --set ai.model=gpt-4o-mini "${OLD_BRIDGE[@]}" "${OLD_FRONTEND[@]}" && \
  assert_absent "allowed-models-off" "ALLOWED_MODELS"
render "allowed-models-off-defaults" && assert_absent "allowed-models-off-defaults" "ALLOWED_MODELS"
render "allowed-models" "${MODELS_ON[@]}" \
  --set 'ai.allowedModels={gpt-4o-mini,my-team/llama-3.3-70b}' && {
  got="$(allowed_models)"
  [ "$got" = '"gpt-4o-mini,my-team/llama-3.3-70b"' ] || \
    { echo "FAIL [allowed-models]: ALLOWED_MODELS: got '$got'"; fail=1; }
  # Only the llm-bridge reads it.
  got="$(grep -c 'name: ALLOWED_MODELS' <<<"$OUT" || true)"
  [ "$got" = "1" ] || { echo "FAIL [allowed-models]: expected ALLOWED_MODELS on 1 workload, got $got"; fail=1; }
}
# A string is split on commas and line breaks, so one --set value, a
# comma-separated string and a YAML block scalar all work. Blank pieces are
# dropped: a trailing comma or newline is not an entry, and a string of
# nothing but separators is no list at all.
render "allowed-models-string" "${MODELS_ON[@]}" --set 'ai.allowedModels= gpt-4o-mini ' && {
  got="$(allowed_models)"
  [ "$got" = '"gpt-4o-mini"' ] || { echo "FAIL [allowed-models-string]: ALLOWED_MODELS: got '$got'"; fail=1; }
}
render "allowed-models-block" "${MODELS_ON[@]}" \
  --set-json 'ai.allowedModels="gpt-4o-mini\n  my-team/llama-3.3-70b ,@cf/meta/llama-3.1-8b-instruct,\n"' && {
  got="$(allowed_models)"
  [ "$got" = '"gpt-4o-mini,my-team/llama-3.3-70b,@cf/meta/llama-3.1-8b-instruct"' ] || \
    { echo "FAIL [allowed-models-block]: ALLOWED_MODELS: got '$got'"; fail=1; }
}
render "allowed-models-blank" "${MODELS_ON[@]}" --set-json 'ai.allowedModels=" ,\n, "' && \
  assert_absent "allowed-models-blank" "ALLOWED_MODELS"
render "allowed-models-empty-list" "${MODELS_ON[@]}" --set-json 'ai.allowedModels=[]' && \
  assert_absent "allowed-models-empty-list" "ALLOWED_MODELS"

# Anything else is refused, not rendered. A number, a boolean, a null or a
# map used to come out as "123", "true", "<nil>" or "map[a:1]": entries no
# request can name, so the list silently allowed less than was written, or
# nothing. An entry holding a separator or a space is the same mistake.
assert_render_fails "allowed-models-number" "ai.allowedModels" "${MODELS_ON[@]}" \
  --set-json 'ai.allowedModels=["gpt-4o-mini",123]'
assert_render_fails "allowed-models-bool" "ai.allowedModels" "${MODELS_ON[@]}" \
  --set-json 'ai.allowedModels=[true]'
assert_render_fails "allowed-models-null-entry" "ai.allowedModels" "${MODELS_ON[@]}" \
  --set-json 'ai.allowedModels=["gpt-4o-mini",null]'
assert_render_fails "allowed-models-map-entry" "ai.allowedModels" "${MODELS_ON[@]}" \
  --set-json 'ai.allowedModels=[{"name":"gpt-4o-mini"}]'
assert_render_fails "allowed-models-map" "ai.allowedModels" "${MODELS_ON[@]}" \
  --set-json 'ai.allowedModels={"a":1}'
assert_render_fails "allowed-models-scalar" "ai.allowedModels" "${MODELS_ON[@]}" \
  --set-json 'ai.allowedModels=123'
assert_render_fails "allowed-models-empty-entry" "ai.allowedModels" "${MODELS_ON[@]}" \
  --set-json 'ai.allowedModels=["gpt-4o-mini","  "]'
assert_render_fails "allowed-models-entry-with-comma" "ai.allowedModels" "${MODELS_ON[@]}" \
  --set-json 'ai.allowedModels=["gpt-4o-mini,gpt-4o"]'
assert_render_fails "allowed-models-entry-with-newline" "ai.allowedModels" "${MODELS_ON[@]}" \
  --set-json 'ai.allowedModels=["gpt-4o-mini\ngpt-4o"]'
assert_render_fails "allowed-models-entry-with-space" "ai.allowedModels" "${MODELS_ON[@]}" \
  --set-json 'ai.allowedModels="gpt 4o"'
# The refusal says which entry and what to write instead.
err="$(helm template compat "$CHART" "${MODELS_ON[@]}" --set-json 'ai.allowedModels=["gpt-4o-mini",123]' 2>&1 || true)"
grep -q 'entry 2' <<<"$err" && grep -q 'quote' <<<"$err" || \
  { echo "FAIL [allowed-models-number]: the error must name the entry and say to quote it"; fail=1; }

# So is a string the llm-bridge would refuse in a request: at most 200
# characters of letters, digits and . _ : / @ + -, with no "..". Such an entry
# rendered, and then matched nothing, because no request can carry it. The
# helper mirrors the bridge's rule (ModelSchema in llm-bridge/src/types).
long_id="$(printf 'a%.0s' $(seq 1 201))"
while IFS= read -r json; do
  assert_render_fails "allowed-models-not-an-id" "is not a model id the llm-bridge accepts" "${MODELS_ON[@]}" \
    --set-json "ai.allowedModels=$json"
done <<IDS
["gpt-4o-mini","gpt-4o!"]
["a?b"]
["x..y"]
["user~model"]
["mod\u00e8le"]
["$long_id"]
"gpt-4o-mini,gpt-4o(prod)"
IDS
err="$(helm template compat "$CHART" "${MODELS_ON[@]}" --set-json 'ai.allowedModels=["gpt-4o-mini","gpt-4o!"]' 2>&1 || true)"
grep -q 'entry 2 ("gpt-4o!")' <<<"$err" || \
  { echo "FAIL [allowed-models-not-an-id]: the error must name the entry"; fail=1; }
# Every form the bridge accepts still renders, a leading @ or / included.
render "allowed-models-id-forms" "${MODELS_ON[@]}" \
  --set-json "ai.allowedModels=[\"@cf/meta/llama-3.1-8b-instruct\",\"/models/llama-3\",\"us.amazon.nova-pro-v1:0\",\"text-bison@002\",\"${long_id%a}\"]" && \
  assert_has "allowed-models-id-forms" "name: ALLOWED_MODELS"

# llmBridge.env must not set ALLOWED_MODELS as well: it renders last, so its
# list would replace the chart's on the llm-bridge while NOTES report the
# chart's. Without the chart value it can still be set by hand, as before.
assert_render_fails "allowed-models-env-conflict" "llmBridge.env also sets ALLOWED_MODELS" "${MODELS_ON[@]}" \
  --set 'ai.allowedModels={gpt-4o-mini}' \
  --set 'llmBridge.env[0].name=ALLOWED_MODELS' --set 'llmBridge.env[0].value=o3-pro'
render "allowed-models-env-by-hand" --set ai.enabled=true \
  --set 'llmBridge.env[0].name=ALLOWED_MODELS' --set 'llmBridge.env[0].value=o3-pro' && {
  got="$(allowed_models)"
  [ "$got" = "o3-pro" ] || { echo "FAIL [allowed-models-env-by-hand]: ALLOWED_MODELS: got '$got'"; fail=1; }
}

# `helm upgrade --reuse-values` from a release that predates the key.
render "allowed-models-reuse-values" --set ai.enabled=true --set ai.allowedModels=null && \
  assert_absent "allowed-models-reuse-values" "ALLOWED_MODELS"
# Inert while the assistant is off, whatever the tag.
render "allowed-models-without-assistant" --set 'ai.allowedModels={gpt-4o-mini}' "${OLD_BRIDGE[@]}" && \
  assert_absent "allowed-models-without-assistant" "ALLOWED_MODELS"

# 7e. The list on an llm-bridge that ignores it is refused. llm-bridge v1.13.2
# and older never read ALLOWED_MODELS, so the list would be written into the
# Deployment and enforced by nothing. The chart checks the tag it is about to
# deploy: a version at or below 1.13.2 fails the render, naming the value, the
# tag and the minimum.
MODELS=(--set ai.enabled=true --set 'ai.allowedModels={gpt-4o-mini}')
for tag in 1.13.2 v1.13.2 1.13.2-rc.1 1.13.1 1.12.5 0.9.0; do
  assert_render_fails "allowed-models-bridge-$tag" "ai.allowedModels is set, but llmBridge.image.tag is $tag" \
    "${MODELS[@]}" --set-string "llmBridge.image.tag=$tag"
done
err="$(helm template compat "$CHART" "${MODELS[@]}" "${OLD_BRIDGE[@]}" 2>&1 || true)"
grep -q 'llm-bridge image newer than v1.13.2' <<<"$err" || \
  { echo "FAIL [allowed-models-bridge-1.13.2]: the error must name the image and the minimum version"; fail=1; }
# A newer version renders. So does a tag that is not a version (latest, a
# branch or PR build) and an image pinned by digest: the chart cannot tell
# what those contain, so it does not guess. The frontend's tag is not its
# business here: the frontend never sees the list.
for tag in 1.13.3 v1.13.3 1.13.3-rc.1 1.14.0 2.0.0 latest main pr-2051 sha-0a1b2c3; do
  render "allowed-models-bridge-$tag" "${MODELS[@]}" --set-string "llmBridge.image.tag=$tag" && \
    assert_has "allowed-models-bridge-$tag" "name: ALLOWED_MODELS"
done
render "allowed-models-bridge-digest" "${MODELS[@]}" "${OLD_BRIDGE[@]}" \
  --set llmBridge.image.sha=sha256:0000000000000000000000000000000000000000000000000000000000000000 && \
  assert_has "allowed-models-bridge-digest" "name: ALLOWED_MODELS"
render "allowed-models-old-frontend" "${MODELS[@]}" "${NEW_BRIDGE[@]}" "${OLD_FRONTEND[@]}" && \
  assert_has "allowed-models-old-frontend" "name: ALLOWED_MODELS"
# The chart's own default tag, read from values.yaml so that this case follows
# the default instead of blocking the PR that moves it: refused while the
# default is still a release that ignores the list, rendered once it is not.
KEPT=("${IMAGES[@]}"); IMAGES=()
if at_or_below "$(default_tag llmBridge)" 1.13.2; then
  assert_render_fails "allowed-models-default-tag" "llmBridge.image.tag is $(default_tag llmBridge)" "${MODELS[@]}"
else
  render "allowed-models-default-tag" "${MODELS[@]}" && assert_has "allowed-models-default-tag" "name: ALLOWED_MODELS"
fi
IMAGES=("${KEPT[@]}")

# NOTES. They print the list, what the chart checked about the image and what
# it could not, and how to see the list in force. Unset, the block is not
# printed. Every check here is on a line of that block and nothing looser:
# other notes are free to talk about models or lists.
if notes="$(helm install compat "$CHART" -n kg --dry-run=client "${MODELS_ON[@]}" \
    --set 'ai.allowedModels={gpt-4o-mini,my-team/llama-3.3-70b}' 2>/dev/null)"; then
  grep -q '^Model allowlist: a chat request may name only gpt-4o-mini, my-team/llama-3.3-70b (ai.allowedModels)\.$' <<<"$notes" || \
    { echo "FAIL [allowed-models-notes]: NOTES must print the list"; fail=1; }
  grep -q '^The chart checked the llm-bridge image tag: it is newer than llm-bridge v1.13.2' <<<"$notes" || \
    { echo "FAIL [allowed-models-notes]: NOTES must say the chart checked the image tag, and the version the list needs"; fail=1; }
  grep -q "grep 'Models a request may name'" <<<"$notes" || \
    { echo "FAIL [allowed-models-notes]: NOTES must say how to check the list is in force"; fail=1; }
else
  echo "FAIL [allowed-models-notes]: dry-run install failed"; fail=1
fi
if notes="$(helm install compat "$CHART" -n kg --dry-run=client "${MODELS[@]}" \
    --set llmBridge.image.tag=latest 2>/dev/null)"; then
  grep -q '^The chart could not check the llm-bridge image' <<<"$notes" && \
    grep -q 'Releases up to llm-bridge v1.13.2 ignore the list' <<<"$notes" || \
    { echo "FAIL [allowed-models-notes-unchecked]: NOTES must say the image could not be checked, and the version it needs"; fail=1; }
else
  echo "FAIL [allowed-models-notes-unchecked]: dry-run install failed"; fail=1
fi
if notes="$(helm install compat "$CHART" -n kg --dry-run=client --set ai.enabled=true 2>/dev/null)"; then
  grep -q "^Model allowlist: \|^Confirm the list is in force\|grep 'Models a request may name'" <<<"$notes" && \
    { echo "FAIL [allowed-models-notes-off]: NOTES must not print the allowlist block when no list is set"; fail=1; } || true
else
  echo "FAIL [allowed-models-notes-off]: dry-run install failed"; fail=1
fi

# 8. MCP endpoint: enabled with a token emits MCP_ENABLED plus a secretKeyRef.
render "mcp-enabled" \
  --set ai.enabled=true --set ai.mcp.enabled=true \
  --set ai.mcp.auth.existingSecret=kguardian-mcp-token \
  --set ai.mcp.rateLimitPerMin=600 && {
  assert_has "mcp-enabled" "MCP_ENABLED"
  assert_has "mcp-enabled" "MCP_AUTH_TOKEN"
  assert_has "mcp-enabled" "name: kguardian-mcp-token"
  assert_has "mcp-enabled" "MCP_RATE_LIMIT_PER_MIN"
  # No new listener, Service or workload — /mcp rides the existing port 8080.
  assert_deploys "mcp-enabled" 5
}

# 8b. The token secretKeyRef must NOT be optional. An optional ref whose Secret
# is missing leaves MCP_AUTH_TOKEN unset, and the bridge reads unset as "no
# auth" — a typo'd Secret name would silently serve the endpoint wide open.
render "mcp-token-not-optional" \
  --set ai.enabled=true --set ai.mcp.enabled=true \
  --set ai.mcp.auth.existingSecret=kguardian-mcp-token && {
  # Extract just the MCP_AUTH_TOKEN env entry and assert it carries no
  # `optional:` line (the provider API keys above legitimately do).
  block="$(awk '/name: MCP_AUTH_TOKEN/{f=1} f&&/optional:/{print} f&&/^ *- name:/&&!/MCP_AUTH_TOKEN/{f=0}' <<<"$OUT")"
  [ -z "$block" ] || { echo "FAIL [mcp-token-not-optional]: MCP_AUTH_TOKEN must not be optional"; fail=1; }
}

# 8c. Enabling MCP with neither a token nor an explicit opt-out must REFUSE to
# render. The endpoint serves cluster telemetry to anything that can reach the
# ClusterIP Service, so insecure-by-accident is not an available outcome.
assert_render_fails "mcp-no-auth" "requires ai.mcp.auth.existingSecret" \
  --set ai.enabled=true --set ai.mcp.enabled=true

# ---------------------------------------------------------------------------
# Compute gauges (values.yaml `compute`). The master switch owns BOTH the
# read-only /sys/fs/cgroup hostPath and the controller's COMPUTE_* env; the
# broker's retention/threshold env renders regardless so a disabled cluster
# still prunes what it collected. Pinned here so a refactor cannot start
# mounting cgroupfs on an operator who turned the feature off.
# ---------------------------------------------------------------------------

# 9. Defaults: gauges on, scheduler probe off, cgroupfs mounted read-only.
render "compute-defaults" && {
  assert_has "compute-defaults" "name: COMPUTE_ENABLED"
  assert_has "compute-defaults" "name: COMPUTE_CONTENTION_ENABLED"
  assert_has "compute-defaults" "name: cgroupfs"
  assert_has "compute-defaults" "path: /sys/fs/cgroup"
  assert_has "compute-defaults" "name: COMPUTE_HISTORY_RETENTION_DAYS"
  assert_has "compute-defaults" "name: COMPUTE_THRESHOLD_BLAME_SHARE"
  grep -A1 'name: COMPUTE_THRESHOLD_REFAULT_PER_MIN' <<<"$OUT" | grep -q 'value: "1000"' || \
    { echo "FAIL [compute-defaults]: COMPUTE_THRESHOLD_REFAULT_PER_MIN must default to 1000"; fail=1; }
  grep -A1 'name: COMPUTE_THRESHOLD_MIN_RUNQ_EVENTS' <<<"$OUT" | grep -q 'value: "50"' || \
    { echo "FAIL [compute-defaults]: COMPUTE_THRESHOLD_MIN_RUNQ_EVENTS must default to 50"; fail=1; }
  grep -q 'name: COMPUTE_CONTENTION_ENABLED' <<<"$OUT" && \
    grep -A1 'name: COMPUTE_CONTENTION_ENABLED' <<<"$OUT" | grep -q 'value: "false"' || \
    { echo "FAIL [compute-defaults]: COMPUTE_CONTENTION_ENABLED must default to false"; fail=1; }
  assert_deploys "compute-defaults" 4
}

# 9b. compute.enabled=false: COMPUTE_ENABLED=false is still rendered (the
# controller must not fall back to its own default), and no sampler env, no
# probe env.
#
# The cgroup mount is deliberately NOT asserted absent here any more. It used
# to be compute-specific, and this case pinned that. Denial attribution now
# resolves a cgroup id to a container through the same registry — that is how
# a `hostNetwork: true` pod's denials reach the right workload, since every
# such pod shares one network namespace inode — so the mount renders under
# `or compute.enabled seccomp.denials.enabled`. Asserting it absent on
# compute alone would pin the coupling that made the denial fix inert.
# 9b-ii below covers the case where it really must not render.
render "compute-off" --set compute.enabled=false && {
  assert_has    "compute-off" "name: COMPUTE_ENABLED"
  assert_absent "compute-off" "COMPUTE_SAMPLE_INTERVAL_SECS"
  assert_absent "compute-off" "COMPUTE_CONTENTION_ENABLED"
  assert_absent "compute-off" "COMPUTE_MIN_RUNQ_LATENCY_US"
  # Broker-side retention still renders: prune what was collected.
  assert_has    "compute-off" "name: COMPUTE_HISTORY_RETENTION_DAYS"
  # ... and with denial capture at its default (on), the mount IS present,
  # because the cgroup is what identifies the container the verdict came from.
  #
  # Both halves are asserted separately, and that is the point. `name:
  # cgroupfs` appears twice in a correct render — once on the volumeMount and
  # once on the volume — so a bare `assert_has` for it is satisfied by either
  # one alone. Re-couple only the volumeMount to compute and the volume still
  # renders, the substring is still found, and the check passes while the
  # controller gets a volume it never mounts: `/sys/fs/cgroup` inside the pod
  # is then its own cgroup directory rather than the host root, no container
  # resolves, and every hostNetwork workload reports no denials. `mountPath:`
  # is unique to the mount and `hostPath:` to the volume.
  assert_has    "compute-off" "mountPath: /sys/fs/cgroup"
  assert_cgroup_volume "compute-off"
}

# 9b-ii. Both consumers off: the mount and its volume disappear entirely.
# This is the assertion that keeps the mount honest — it must be tied to
# something wanting it, not rendered unconditionally.
render "cgroup-consumers-off" --set compute.enabled=false \
  --set seccomp.denials.enabled=false && {
  assert_absent "cgroup-consumers-off" "name: cgroupfs"
  assert_absent "cgroup-consumers-off" "path: /sys/fs/cgroup"
}

# 9c. Scheduler probe on: same mount, probe env flips, filter propagates.
render "compute-contention" --set compute.contention.enabled=true \
  --set compute.contention.minRunqLatencyUs=250 && {
  assert_has "compute-contention" "name: cgroupfs"
  grep -A1 'name: COMPUTE_CONTENTION_ENABLED' <<<"$OUT" | grep -q 'value: "true"' || \
    { echo "FAIL [compute-contention]: COMPUTE_CONTENTION_ENABLED must render true"; fail=1; }
  grep -A1 'name: COMPUTE_MIN_RUNQ_LATENCY_US' <<<"$OUT" | grep -q 'value: "250"' || \
    { echo "FAIL [compute-contention]: COMPUTE_MIN_RUNQ_LATENCY_US must carry the configured value"; fail=1; }
}

# 9d. retentionDays: 0 (disable history) must propagate — a `with` guard would
# swallow the zero, the same trap the audit retention block documents.
render "compute-history-off" --set compute.history.retentionDays=0 && {
  grep -A1 'name: COMPUTE_HISTORY_RETENTION_DAYS' <<<"$OUT" | grep -q 'value: "0"' || \
    { echo "FAIL [compute-history-off]: COMPUTE_HISTORY_RETENTION_DAYS=0 must propagate"; fail=1; }
}

# 8d. ...but the operator can still say "yes, unauthenticated, I mean it".
# That opt-out is deliberately a value they have to write down, so it shows up
# in a values diff and in review the way a missing token never would.
render "mcp-unauthenticated-optout" \
  --set ai.enabled=true --set ai.mcp.enabled=true \
  --set ai.mcp.auth.allowUnauthenticated=true && {
  assert_has    "mcp-unauthenticated-optout" "MCP_ENABLED"
  assert_absent "mcp-unauthenticated-optout" "MCP_AUTH_TOKEN"
}

# 8e. MCP toggled on while the assistant is off renders cleanly (the value is
# inert — no llm-bridge to serve /mcp). It must not fail, and must not smuggle
# the env var into some other workload. NOTES.txt points this out to the user.
render "mcp-without-assistant" --set ai.mcp.enabled=true && {
  assert_deploys "mcp-without-assistant" 4
  assert_absent  "mcp-without-assistant" "MCP_ENABLED"
}

# ---------------------------------------------------------------------------
# Chat route token (ai.chat.auth). One Secret, mounted as CHAT_AUTH_TOKEN on
# the llm-bridge (which then requires it on /api/chat/stream) and on the
# frontend (whose /llm-api proxy sends it). Opt-in: unset, neither workload
# gets the variable and the route takes no token, as before.
# ---------------------------------------------------------------------------

# assert_chat_token <label> <kind> <name> <secret/key> — the workload's
# CHAT_AUTH_TOKEN comes from that Secret and key; "" means it has none.
assert_chat_token() {
  local block got
  block="$(workload "$2" "$3" | { grep -A4 'name: CHAT_AUTH_TOKEN' || true; })"
  got="$(awk '/secretKeyRef:/{getline; sub(/^ *name: /, ""); printf "%s", $0}' <<<"$block")"
  got="$got$(sed -n 's/^ *key: /\//p' <<<"$block")"
  [ "$got" = "$4" ] || { echo "FAIL [$1]: $2/$3 CHAT_AUTH_TOKEN: want '$4', got '$got'"; fail=1; }
}

CHAT_ON=(--set ai.enabled=true --set ai.chat.auth.existingSecret=kguardian-chat-token "${NEW_BRIDGE[@]}" "${NEW_FRONTEND[@]}")

# 8f. Not set: the assistant renders with no chat token, on its own and next
# to the settings an existing operator already has, on the releases that
# ignore the variable too.
render "chat-auth-off" --set ai.enabled=true --set ai.provider=anthropic --set ai.secret=k \
  --set ai.mcp.enabled=true --set ai.mcp.auth.existingSecret=kguardian-mcp-token \
  "${OLD_BRIDGE[@]}" "${OLD_FRONTEND[@]}" && {
  assert_absent "chat-auth-off" "CHAT_AUTH_TOKEN"
  assert_has    "chat-auth-off" "MCP_AUTH_TOKEN"
}
render "chat-auth-off-defaults" && assert_absent "chat-auth-off-defaults" "CHAT_AUTH_TOKEN"

# 8g. Set: both ends read the same Secret and key, and nothing else gets it.
render "chat-auth" "${CHAT_ON[@]}" && {
  assert_chat_token "chat-auth" Deployment kguardian-llm-bridge '"kguardian-chat-token"/"token"'
  assert_chat_token "chat-auth" Deployment kguardian-frontend   '"kguardian-chat-token"/"token"'
  got="$(grep -c 'name: CHAT_AUTH_TOKEN' <<<"$OUT" || true)"
  [ "$got" = "2" ] || { echo "FAIL [chat-auth]: expected CHAT_AUTH_TOKEN on 2 workloads, got $got"; fail=1; }
  assert_deploys "chat-auth" 5
  # Not optional, for the reason 8b gives for MCP_AUTH_TOKEN: a missing Secret
  # must stop the pod, not leave the variable unset and the route open. On the
  # frontend a missing token would be a 401 on every chat, so it fails early too.
  # Captured, not piped into grep -q, for the pipefail reason given in 5a.
  for d in kguardian-llm-bridge kguardian-frontend; do
    entry="$(workload Deployment "$d" | { grep -A5 'name: CHAT_AUTH_TOKEN' || true; })"
    grep -q 'optional:' <<<"$entry" && \
      { echo "FAIL [chat-auth]: $d CHAT_AUTH_TOKEN must not be optional"; fail=1; } || true
  done
  # A Secret that exists but holds an empty value still starts the pod, and
  # the bridge reads an empty token as "no auth". CHAT_AUTH_REQUIRED tells it
  # the operator opted in, so it refuses to start instead. Only the bridge
  # gets it: a frontend without a token sends none and gets 401s, which is
  # already closed.
  bridge_doc="$(workload Deployment kguardian-llm-bridge)"
  frontend_doc="$(workload Deployment kguardian-frontend)"
  grep -A1 'name: CHAT_AUTH_REQUIRED' <<<"$bridge_doc" | grep -q 'value: "true"' || \
    { echo "FAIL [chat-auth]: llm-bridge must get CHAT_AUTH_REQUIRED=true with the token"; fail=1; }
  grep -q 'CHAT_AUTH_REQUIRED' <<<"$frontend_doc" && \
    { echo "FAIL [chat-auth]: the frontend must not get CHAT_AUTH_REQUIRED"; fail=1; } || true
}

# 8h. The legacy llmBridge.enabled flag and a custom key are honoured, and the
# MCP token stays a separate secret.
render "chat-auth-custom-key" --set llmBridge.enabled=true "${NEW_BRIDGE[@]}" "${NEW_FRONTEND[@]}" \
  --set ai.chat.auth.existingSecret=kg-chat --set ai.chat.auth.secretKey=chat \
  --set ai.mcp.enabled=true --set ai.mcp.auth.existingSecret=kguardian-mcp-token && {
  assert_chat_token "chat-auth-custom-key" Deployment kguardian-llm-bridge '"kg-chat"/"chat"'
  assert_chat_token "chat-auth-custom-key" Deployment kguardian-frontend   '"kg-chat"/"chat"'
  frontend_doc="$(workload Deployment kguardian-frontend)"
  grep -q 'MCP_AUTH_TOKEN' <<<"$frontend_doc" && \
    { echo "FAIL [chat-auth-custom-key]: the frontend must not get the MCP token"; fail=1; } || true
}

# 8i. Whitespace-only counts as unset, as for ai.baseUrl (7b).
render "chat-auth-whitespace" --set ai.enabled=true --set 'ai.chat.auth.existingSecret=   ' && {
  assert_absent "chat-auth-whitespace" "CHAT_AUTH_TOKEN"
}

# 8j. Set while the assistant is off, it is inert: no llm-bridge to check the
# token, so the frontend must not be handed one either. Whatever the tags.
render "chat-auth-without-assistant" --set ai.chat.auth.existingSecret=kguardian-chat-token \
  "${OLD_BRIDGE[@]}" "${OLD_FRONTEND[@]}" && {
  assert_deploys "chat-auth-without-assistant" 4
  assert_absent  "chat-auth-without-assistant" "CHAT_AUTH_TOKEN"
}

# 8k. `helm upgrade --reuse-values` from a release that predates the key hands
# the templates no ai.chat at all. That must render, and render no token.
render "chat-auth-reuse-values" --set ai.enabled=true --set ai.chat=null && {
  assert_deploys "chat-auth-reuse-values" 5
  assert_absent  "chat-auth-reuse-values" "CHAT_AUTH_TOKEN"
  assert_absent  "chat-auth-reuse-values" "CHAT_AUTH_REQUIRED"
}

# 8l. The Secret name and key are quoted. --set hands 123 over as a number,
# and an unquoted `name: 123` is an integer the API server refuses.
render "chat-auth-numeric-name" --set ai.enabled=true "${NEW_BRIDGE[@]}" "${NEW_FRONTEND[@]}" \
  --set ai.chat.auth.existingSecret=123 --set ai.chat.auth.secretKey=456 && {
  assert_chat_token "chat-auth-numeric-name" Deployment kguardian-llm-bridge '"123"/"456"'
  assert_chat_token "chat-auth-numeric-name" Deployment kguardian-frontend   '"123"/"456"'
}

# 8m. llmBridge.env must not carry the variables the chart sets here. Kubernetes
# keeps the last entry of a duplicated name, so a CHAT_AUTH_TOKEN there would
# win on the llm-bridge alone and leave the frontend sending the Secret's
# token to a bridge that wants another one; a CHAT_AUTH_REQUIRED there would
# undo the fail-closed flag. Refuse both.
assert_render_fails "chat-auth-env-conflict" "llmBridge.env also sets CHAT_AUTH_TOKEN" "${CHAT_ON[@]}" \
  --set 'llmBridge.env[0].name=OTHER' --set 'llmBridge.env[0].value=x' \
  --set 'llmBridge.env[1].name=CHAT_AUTH_TOKEN' --set 'llmBridge.env[1].value=other-token'
assert_render_fails "chat-auth-env-conflict-required" "llmBridge.env also sets CHAT_AUTH_REQUIRED" "${CHAT_ON[@]}" \
  --set 'llmBridge.env[0].name=CHAT_AUTH_REQUIRED' --set-string 'llmBridge.env[0].value=false'
# Other extra env is untouched, and without the chart value the variable can
# still be set by hand through llmBridge.env, as before.
render "chat-auth-env-other" "${CHAT_ON[@]}" \
  --set 'llmBridge.env[0].name=LOG_LEVEL' --set 'llmBridge.env[0].value=debug' && {
  assert_has "chat-auth-env-other" "name: LOG_LEVEL"
  assert_chat_token "chat-auth-env-other" Deployment kguardian-llm-bridge '"kguardian-chat-token"/"token"'
}
render "chat-auth-env-by-hand" --set ai.enabled=true \
  --set 'llmBridge.env[0].name=CHAT_AUTH_TOKEN' --set 'llmBridge.env[0].value=by-hand' && {
  got="$(grep -c 'name: CHAT_AUTH_TOKEN' <<<"$OUT" || true)"
  [ "$got" = "1" ] || { echo "FAIL [chat-auth-env-by-hand]: expected the one llmBridge.env entry, got $got"; fail=1; }
  assert_absent "chat-auth-env-by-hand" "CHAT_AUTH_REQUIRED"
}

# 8o. The token on images that ignore it is refused. llm-bridge v1.13.2 and
# older never read CHAT_AUTH_TOKEN, so the route would stay open with the
# Secret mounted; frontend v1.21.1 and older never send it, so the assistant
# would get 401s. The chart checks the two tags it is about to deploy and
# fails the render on a version at or below those, naming the value, the tag
# and the minimum. Either image alone is enough to refuse.
CHAT=(--set ai.enabled=true --set ai.chat.auth.existingSecret=kguardian-chat-token)
for tag in 1.13.2 v1.13.2 1.13.2-rc.1 1.12.5; do
  assert_render_fails "chat-auth-bridge-$tag" "ai.chat.auth.existingSecret is set, but llmBridge.image.tag is $tag" \
    "${CHAT[@]}" "${NEW_FRONTEND[@]}" --set-string "llmBridge.image.tag=$tag"
done
for tag in 1.21.1 v1.21.1 1.21.1-rc.1 1.20.8; do
  assert_render_fails "chat-auth-frontend-$tag" "ai.chat.auth.existingSecret is set, but frontend.image.tag is $tag" \
    "${CHAT[@]}" "${NEW_BRIDGE[@]}" --set-string "frontend.image.tag=$tag"
done
err="$(helm template compat "$CHART" "${CHAT[@]}" "${OLD_BRIDGE[@]}" "${NEW_FRONTEND[@]}" 2>&1 || true)"
grep -q 'llm-bridge image newer than v1.13.2' <<<"$err" || \
  { echo "FAIL [chat-auth-bridge-1.13.2]: the error must name the image and the minimum version"; fail=1; }
err="$(helm template compat "$CHART" "${CHAT[@]}" "${NEW_BRIDGE[@]}" "${OLD_FRONTEND[@]}" 2>&1 || true)"
grep -q 'frontend image newer than v1.21.1' <<<"$err" || \
  { echo "FAIL [chat-auth-frontend-1.21.1]: the error must name the image and the minimum version"; fail=1; }
# Newer versions render. So does a tag that is not a version, and an image
# pinned by digest: the chart cannot tell what those contain.
for tags in "1.13.3 1.21.2" "v1.14.0 v1.22.0" "1.13.3-rc.1 1.21.2-rc.1" "2.0.0 2.0.0" "latest latest" "pr-2051 pr-2051" "main 1.21.2" "1.13.3 sha-0a1b2c3"; do
  render "chat-auth-tags-${tags// /+}" "${CHAT[@]}" \
    --set-string "llmBridge.image.tag=${tags% *}" --set-string "frontend.image.tag=${tags#* }" && {
    got="$(grep -c 'name: CHAT_AUTH_TOKEN' <<<"$OUT" || true)"
    [ "$got" = "2" ] || { echo "FAIL [chat-auth-tags-${tags// /+}]: expected CHAT_AUTH_TOKEN on 2 workloads, got $got"; fail=1; }
  }
done
ZERO_DIGEST=sha256:0000000000000000000000000000000000000000000000000000000000000000
render "chat-auth-digests" "${CHAT[@]}" "${OLD_BRIDGE[@]}" "${OLD_FRONTEND[@]}" \
  --set llmBridge.image.sha=$ZERO_DIGEST --set frontend.image.sha=$ZERO_DIGEST && {
  got="$(grep -c 'name: CHAT_AUTH_TOKEN' <<<"$OUT" || true)"
  [ "$got" = "2" ] || { echo "FAIL [chat-auth-digests]: expected CHAT_AUTH_TOKEN on 2 workloads, got $got"; fail=1; }
}
# The chart's own default tags, read from values.yaml so that this case follows
# the defaults instead of blocking the PR that moves them: refused while
# either default is still a release that ignores the token, rendered once
# neither is.
KEPT=("${IMAGES[@]}"); IMAGES=()
if at_or_below "$(default_tag llmBridge)" 1.13.2 || at_or_below "$(default_tag frontend)" 1.21.1; then
  assert_render_fails "chat-auth-default-tags" "ai.chat.auth.existingSecret is set, but" "${CHAT[@]}"
else
  render "chat-auth-default-tags" "${CHAT[@]}" && assert_has "chat-auth-default-tags" "name: CHAT_AUTH_TOKEN"
fi
IMAGES=("${KEPT[@]}")

# 8n. NOTES. They name the Secret, say what the chart checked about the two
# images and what it could not, and how to see the route take the token.
# Unset, the block is not printed. Every check here is on a line of that
# block and nothing looser: "chat route" on its own is also how a note about
# who can reach the llm-bridge describes it, with or without a token.
if notes="$(helm install compat "$CHART" -n kg --dry-run=client "${CHAT_ON[@]}" 2>/dev/null)"; then
  grep -q '^Chat route: the bearer token in Secret "kguardian-chat-token" is mounted on llm-bridge and the frontend\.$' <<<"$notes" || \
    { echo "FAIL [chat-auth-notes]: NOTES must name the Secret"; fail=1; }
  grep -q '^The chart checked both image tags: they are newer than llm-bridge v1.13.2 and frontend v1.21.1' <<<"$notes" || \
    { echo "FAIL [chat-auth-notes]: NOTES must say the chart checked the image tags, and the versions the token needs"; fail=1; }
  # Reaching the route and using it are different things, and another note
  # may say who can reach it: this one must say what a caller without the
  # token gets.
  grep -q 'a request without the token gets a 401' <<<"$notes" || \
    { echo "FAIL [chat-auth-notes]: NOTES must say what a request without the token gets"; fail=1; }
  grep -q "grep 'Chat endpoint'" <<<"$notes" || \
    { echo "FAIL [chat-auth-notes]: NOTES must say how to check the route takes the token"; fail=1; }
else
  echo "FAIL [chat-auth-notes]: dry-run install failed"; fail=1
fi
if notes="$(helm install compat "$CHART" -n kg --dry-run=client "${CHAT[@]}" "${NEW_FRONTEND[@]}" \
    --set llmBridge.image.tag=latest 2>/dev/null)"; then
  grep -q '^The chart could not check the llm-bridge image' <<<"$notes" && \
    grep -q 'Releases up to llm-bridge v1.13.2 and frontend v1.21.1' <<<"$notes" && \
    grep -q 'an llm-bridge that old leaves the route OPEN' <<<"$notes" || \
    { echo "FAIL [chat-auth-notes-unchecked]: NOTES must say the image could not be checked, the version it needs and that an older one leaves the route open"; fail=1; }
else
  echo "FAIL [chat-auth-notes-unchecked]: dry-run install failed"; fail=1
fi
if notes="$(helm install compat "$CHART" -n kg --dry-run=client --set ai.enabled=true 2>/dev/null)"; then
  grep -q "^Chat route: the bearer token in Secret\|^Confirm the route takes the token\|grep 'Chat endpoint'" <<<"$notes" && \
    { echo "FAIL [chat-auth-notes-off]: NOTES must not print the chat token block when no Secret is named"; fail=1; } || true
else
  echo "FAIL [chat-auth-notes-off]: dry-run install failed"; fail=1
fi

# 9. GitOps inputs: values a kustomize/Argo CD consumer would otherwise have to
# patch into the rendered output. Each defaults to today's behaviour, so an
# existing values file keeps rendering identically.

# 9a. Defaults render no priorityClassName anywhere, so nothing changes for
# operators who never set these.
render "gitops-defaults" --set frontend.ingress.enabled=true && {
  assert_absent "gitops-defaults" "priorityClassName"
  assert_absent "gitops-defaults" "updateStrategy"
}

# 9b. global.priorityClassName reaches every workload, including the in-cluster
# database and the assistant, and a per-component value wins over it.
render "gitops-priorityclass" \
  --set global.priorityClassName=medium-priority \
  --set broker.priorityClassName=high-priority \
  --set ai.enabled=true --set ai.provider=openai --set ai.secret=k && {
  assert_has "gitops-priorityclass" "high-priority"
  # 5 of the 6 workloads take the global; the Broker takes its override.
  got="$(grep -c 'priorityClassName: "medium-priority"' <<<"$OUT" || true)"
  [ "$got" = "5" ] || { echo "FAIL [gitops-priorityclass]: expected 5 global, got $got"; fail=1; }
}

# 9c. The Controller DaemonSet accepts an updateStrategy. Without one, Kubernetes
# updates a single node at a time and a node that refuses the pod holds that slot
# indefinitely, stalling the rollout for every remaining node.
render "gitops-updatestrategy" \
  --set controller.updateStrategy.rollingUpdate.maxUnavailable=20% && {
  assert_has "gitops-updatestrategy" "maxUnavailable: 20%"
}

# 9d. apiPath=false drops the /api rule for ingress controllers that do not
# rewrite the prefix. The UI image proxies /api to the Broker itself, so the
# application still works end to end from the UI Service alone.
render "gitops-no-apipath" \
  --set frontend.ingress.enabled=true --set frontend.ingress.apiPath=false && {
  assert_absent "gitops-no-apipath" "path: /api"
  assert_has    "gitops-no-apipath" "path: /"
}

# 10. Controller ClusterRole. Pods spawned by a CronJob are keyed on the
# CronJob, which needs a get on the owning Job; without it the controller logs
# "jobs.batch is forbidden" and keys every run on its throwaway Job name. The
# grant is get only, and the role never gains secrets (charter D3), with or
# without seccomp distribution.
for dist in false true; do
  label="clusterrole-distribute-$dist"
  if ! OUT="$(helm template compat "$CHART" -s templates/clusterrole.yaml \
      --set seccomp.distribute=$dist 2>/dev/null)"; then
    echo "FAIL [$label]: ClusterRole did not render"; fail=1; continue
  fi
  # The batch rule: from its apiGroups line up to the next rule.
  jobs_rule="$(awk '/^- apiGroups:/{inrule=/"batch"/} inrule' <<<"$OUT")"
  grep -q 'resources: \["jobs"\]' <<<"$jobs_rule" || \
    { echo "FAIL [$label]: expected a batch/jobs rule"; fail=1; }
  verbs="$(grep -E '^ +- [a-z*]+$' <<<"$jobs_rule" | tr -d ' -' | tr '\n' ' ')"
  [ "$verbs" = "get " ] || \
    { echo "FAIL [$label]: batch/jobs must be get only, got: $verbs"; fail=1; }
  assert_absent "$label" "cronjobs"
  assert_absent "$label" "secrets"
done

# ---------------------------------------------------------------------------
# Supplychain (#1533). Off by default; when on, its RBAC is read-only on the
# two Trivy Operator report resources and never touches Secrets (decision
# D3: kguardian does not read imagePullSecrets).
# ---------------------------------------------------------------------------

# supplychain requires scoped broker auth (guarded in the chart), so every
# enabled render below carries it.
SC_ON=(--set supplychain.enabled=true --set broker.auth.enabled=true --set broker.auth.existingSecret=kg)

# 11a. Defaults render nothing of it.
render "supplychain-default-off" && {
  assert_absent  "supplychain-default-off" "kguardian-supplychain"
  assert_absent  "supplychain-default-off" "aquasecurity.github.io"
  assert_deploys "supplychain-default-off" 4
}

# 11b. Enabled: one more Deployment, hardened, broker ingest still off.
render "supplychain-enabled" "${SC_ON[@]}" && {
  assert_deploys "supplychain-enabled" 5
  assert_has     "supplychain-enabled" "name: kguardian-supplychain"
  assert_has     "supplychain-enabled" 'args: \["serve"\]'
  assert_has     "supplychain-enabled" "readOnlyRootFilesystem: true"
  # Its token is the supplychain-scoped key, never read/ingest/admin.
  workload Deployment kguardian-supplychain | grep -A4 'name: BROKER_AUTH_TOKEN' | grep -q 'key: supplychain' || \
    { echo "FAIL [supplychain-enabled]: supplychain must mount the supplychain-scoped broker token"; fail=1; }
  grep -A1 'name: BROKER_INGEST_ENABLED' <<<"$OUT" | grep -q 'value: "false"' || \
    { echo "FAIL [supplychain-enabled]: BROKER_INGEST_ENABLED must default to false"; fail=1; }
  grep -A1 'name: TRIVY_OPERATOR_ENABLED' <<<"$OUT" | grep -q 'value: "true"' || \
    { echo "FAIL [supplychain-enabled]: TRIVY_OPERATOR_ENABLED must default to true"; fail=1; }
  # Registry lookups are opt-in.
  grep -A1 'name: REGISTRY_LOOKUP_ENABLED' <<<"$OUT" | grep -q 'value: "false"' || \
    { echo "FAIL [supplychain-enabled]: REGISTRY_LOOKUP_ENABLED must default to false"; fail=1; }
  grep -A1 'name: REGISTRY_ALLOW_PRIVATE' <<<"$OUT" | grep -q 'value: "false"' || \
    { echo "FAIL [supplychain-enabled]: REGISTRY_ALLOW_PRIVATE must default to false"; fail=1; }
  grep -A1 'name: REGISTRY_SBOM_ENABLED' <<<"$OUT" | grep -q 'value: "false"' || \
    { echo "FAIL [supplychain-enabled]: REGISTRY_SBOM_ENABLED must default to false"; fail=1; }
}

# 11b-ii. Every registry egress path is opt-in: broker ingest alone turns
# on neither the digest-kind lookup nor the registry SBOM source.
render "supplychain-ingest-only-no-registry-egress" "${SC_ON[@]}" \
  --set supplychain.brokerIngest.enabled=true && {
  grep -A1 'name: REGISTRY_LOOKUP_ENABLED' <<<"$OUT" | grep -q 'value: "false"' || \
    { echo "FAIL [supplychain-ingest-only-no-registry-egress]: registry lookup must stay off with ingest"; fail=1; }
  grep -A1 'name: REGISTRY_SBOM_ENABLED' <<<"$OUT" | grep -q 'value: "false"' || \
    { echo "FAIL [supplychain-ingest-only-no-registry-egress]: registry SBOM source must stay off with ingest"; fail=1; }
  # Signature discovery (registry + Sigstore TUF egress) is off unless asked.
  if grep -A1 'name: ATTESTATION_ENABLED' <<<"$OUT" | grep -q 'value: "true"'; then
    echo "FAIL [supplychain-ingest-only-no-registry-egress]: signature discovery must stay off with ingest"; fail=1
  fi
}
render "supplychain-signature-discovery-on" "${SC_ON[@]}" \
  --set supplychain.brokerIngest.enabled=true --set supplychain.signatureDiscovery.enabled=true \
  --set-string 'supplychain.signatureDiscovery.publicKeys.release=-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----' && {
  grep -A1 'name: ATTESTATION_ENABLED' <<<"$OUT" | grep -q 'value: "true"' || \
    { echo "FAIL [supplychain-signature-discovery-on]: explicit true must turn discovery on"; fail=1; }
  grep -q 'checksum/signing-keys:' <<<"$OUT" || \
    { echo "FAIL [supplychain-signature-discovery-on]: a signing-keys checksum must roll the pod on key changes"; fail=1; }
  grep -q 'name: kguardian-supplychain-signing-keys' <<<"$OUT" || \
    { echo "FAIL [supplychain-signature-discovery-on]: the signing-keys ConfigMap must render"; fail=1; }
}
render "supplychain-lookup-explicit-on" "${SC_ON[@]}" \
  --set supplychain.brokerIngest.enabled=true --set supplychain.registryLookup.enabled=true && {
  grep -A1 'name: REGISTRY_LOOKUP_ENABLED' <<<"$OUT" | grep -q 'value: "true"' || \
    { echo "FAIL [supplychain-lookup-explicit-on]: explicit true must turn the lookup on"; fail=1; }
}
render "supplychain-registry-sbom-explicit-on" "${SC_ON[@]}" \
  --set supplychain.brokerIngest.enabled=true --set supplychain.sources.registry.enabled=true && {
  grep -A1 'name: REGISTRY_SBOM_ENABLED' <<<"$OUT" | grep -q 'value: "true"' || \
    { echo "FAIL [supplychain-registry-sbom-explicit-on]: explicit true must turn the source on"; fail=1; }
}
render "supplychain-lookup-explicit-off" "${SC_ON[@]}" \
  --set supplychain.brokerIngest.enabled=true --set supplychain.registryLookup.enabled=false && {
  grep -A1 'name: REGISTRY_LOOKUP_ENABLED' <<<"$OUT" | grep -q 'value: "false"' || \
    { echo "FAIL [supplychain-lookup-explicit-off]: explicit false must win"; fail=1; }
}
render "supplychain-lookup-private" "${SC_ON[@]}" \
  --set supplychain.registryLookup.allowPrivateRegistries=true && {
  grep -A1 'name: REGISTRY_ALLOW_PRIVATE' <<<"$OUT" | grep -q 'value: "true"' || \
    { echo "FAIL [supplychain-lookup-private]: allowPrivateRegistries must propagate"; fail=1; }
}

# 11c. The ClusterRole is exactly get/list/watch on the two report resources.
# Rendered alone so nothing else in the chart can satisfy or mask the checks.
if role="$(helm template compat "$CHART" "${SC_ON[@]}" \
    --show-only templates/supplychain/clusterrole.yaml 2>/dev/null)"; then
  rules="$(awk '/^kind: ClusterRole$/{f=1} /^---/{f=0} f' <<<"$role" | sed -n '/^rules:/,$p')"
  grep -q 'apiGroups: \["aquasecurity.github.io"\]' <<<"$rules" || \
    { echo "FAIL [supplychain-rbac]: missing aquasecurity.github.io rule"; fail=1; }
  grep -q 'resources: \[vulnerabilityreports, sbomreports\]' <<<"$rules" || \
    { echo "FAIL [supplychain-rbac]: rule must cover exactly vulnerabilityreports, sbomreports"; fail=1; }
  grep -q 'verbs: \[get, list, watch\]' <<<"$rules" || \
    { echo "FAIL [supplychain-rbac]: verbs must be exactly get, list, watch"; fail=1; }
  [ "$(grep -c 'apiGroups:' <<<"$rules")" = "1" ] || \
    { echo "FAIL [supplychain-rbac]: expected exactly one rule"; fail=1; }
  grep -qiE 'secrets|\*' <<<"$rules" && \
    { echo "FAIL [supplychain-rbac]: ClusterRole must never grant secrets or wildcards (D3)"; fail=1; } || true
else
  echo "FAIL [supplychain-rbac]: clusterrole did not render"; fail=1
fi

# 11d. Source off: no ClusterRole, and no API token mounted.
render "supplychain-no-trivy" "${SC_ON[@]}" \
  --set supplychain.sources.trivyOperator.enabled=false && {
  assert_absent  "supplychain-no-trivy" "aquasecurity.github.io"
  assert_has     "supplychain-no-trivy" "automountServiceAccountToken: false"
  assert_deploys "supplychain-no-trivy" 5
}

# 11e. With the broker NetworkPolicy on, supplychain is an admitted peer;
# without supplychain, it is not.
render "supplychain-broker-netpol" "${SC_ON[@]}" \
  --set broker.networkPolicy.enabled=true --set 'broker.networkPolicy.allowedNodeCIDRs={10.0.0.0/16}' && {
  grep -B1 -A2 'podSelector:' <<<"$OUT" | grep -q 'app.kubernetes.io/name: kguardian-supplychain' || \
    { echo "FAIL [supplychain-broker-netpol]: broker policy must admit supplychain"; fail=1; }
}
render "broker-netpol-no-supplychain" --set broker.networkPolicy.enabled=true \
  --set 'broker.networkPolicy.allowedNodeCIDRs={10.0.0.0/16}' && {
  assert_absent "broker-netpol-no-supplychain" "kguardian-supplychain"
}

# 11f. Its own NetworkPolicy: closed ingress unless scrapers are listed.
render "supplychain-netpol" "${SC_ON[@]}" \
  --set supplychain.networkPolicy.enabled=true && {
  assert_has "supplychain-netpol" "ingress: \[\]"
}

# 11g. Grype matcher sidecar (#1533 option B): off by default; when on, a
# second container that listens on loopback only, gets no API token (the
# pod never auto-mounts one; only the supplychain container gets a
# projected token) and owns the DB volume.
render "supplychain-grype-off" "${SC_ON[@]}" && {
  assert_absent "supplychain-grype-off" "grype-matcher"
  assert_absent "supplychain-grype-off" "GRYPE_MATCHER_URL"
  assert_absent "supplychain-grype-off" "kguardian-supplychain-grype-db"
}
if dep="$(helm template compat "$CHART" "${SC_ON[@]}" --set supplychain.grype.enabled=true \
    --show-only templates/supplychain/deployment.yaml 2>/dev/null)"; then
  grep -q 'automountServiceAccountToken: false' <<<"$dep" || \
    { echo "FAIL [supplychain-grype]: pod must not auto-mount a token"; fail=1; }
  # The matcher container block: from its name to the volumes list.
  matcher="$(awk '/- name: grype-matcher/{f=1} /^      volumes:/{f=0} f' <<<"$dep")"
  [ -n "$matcher" ] || { echo "FAIL [supplychain-grype]: no matcher container"; fail=1; }
  grep -q 'value: "127.0.0.1:8090"' <<<"$matcher" || \
    { echo "FAIL [supplychain-grype]: matcher must listen on loopback"; fail=1; }
  if grep -qE 'serviceaccount|BROKER_AUTH_TOKEN|secretKeyRef' <<<"$matcher"; then
    echo "FAIL [supplychain-grype]: matcher must get no Kubernetes or broker token"; fail=1
  fi
  grep -q 'mountPath: /var/lib/grype' <<<"$matcher" || \
    { echo "FAIL [supplychain-grype]: matcher must mount the DB volume"; fail=1; }
  grep -q 'value: "http://127.0.0.1:8090"' <<<"$dep" || \
    { echo "FAIL [supplychain-grype]: supplychain must point GRYPE_MATCHER_URL at the sidecar"; fail=1; }
  grep -A2 -- '- name: grype-db' <<<"$dep" | grep -q 'sizeLimit: 12Gi' || \
    { echo "FAIL [supplychain-grype]: default DB volume must be a 12Gi emptyDir"; fail=1; }
  grep -q 'ephemeral-storage: 9Gi' <<<"$matcher" && grep -q 'ephemeral-storage: 13Gi' <<<"$matcher" || \
    { echo "FAIL [supplychain-grype]: emptyDir mode must request 9Gi / limit 13Gi ephemeral storage"; fail=1; }
  set_limit="$(helm template compat "$CHART" "${SC_ON[@]}" --set supplychain.grype.enabled=true \
    --set supplychain.grype.resources.limits.ephemeral-storage=20Gi 2>/dev/null || true)"
  grep -q 'ephemeral-storage: 20Gi' <<<"$set_limit" || \
    { echo "FAIL [supplychain-grype]: an ephemeral-storage limit that is set must be used"; fail=1; }
  grep -A1 'name: GRYPE_DB_UPDATE_INTERVAL' <<<"$matcher" | grep -q 'value: "12h"' || \
    { echo "FAIL [supplychain-grype]: DB update interval must default to 12h"; fail=1; }
  # The supplychain container still reaches the API (Trivy Operator on).
  sc="$(awk '/- name: supplychain$/{f=1} /- name: grype-matcher/{f=0} f' <<<"$dep")"
  grep -q 'mountPath: /var/run/secrets/kubernetes.io/serviceaccount' <<<"$sc" || \
    { echo "FAIL [supplychain-grype]: supplychain container lost its projected token"; fail=1; }
  # It holds up to 96 MiB of SBOMs: GOMEMLIMIT keeps the heap under its
  # 256Mi limit (80% = 214748364), on the supplychain container itself.
  grep -A1 'name: GOMEMLIMIT' <<<"$sc" | grep -q 'value: "214748364"' || \
    { echo "FAIL [supplychain-grype]: supplychain GOMEMLIMIT must default to 80% of 256Mi"; fail=1; }
else
  echo "FAIL [supplychain-grype]: deployment did not render"; fail=1
fi
# supplychain GOMEMLIMIT follows the memory limit, can be set outright, and
# is left out without a limit; a limit it cannot read refuses to render.
sc_gomemlimit() {
  helm template compat "$CHART" "${SC_ON[@]}" "$@" --show-only templates/supplychain/deployment.yaml 2>/dev/null |
    awk '/- name: supplychain$/{f=1} /- name: grype-matcher/{f=0} f' | grep -A1 'name: GOMEMLIMIT' | sed -n 's/.*value: //p' || true
}
for c in '1Gi="858993459"' '512M="409600000"' '1.5Gi="1288490188"' '268435456="214748364"'; do
  lim="${c%%=*}" want="${c#*=}"
  got="$(sc_gomemlimit --set supplychain.resources.limits.memory="$lim")"
  [ "$got" = "$want" ] || { echo "FAIL [supplychain-gomemlimit]: limit $lim gave '$got', want $want"; fail=1; }
done
got="$(sc_gomemlimit --set supplychain.goMemLimit=150MiB)"
[ "$got" = '"150MiB"' ] || { echo "FAIL [supplychain-gomemlimit]: explicit goMemLimit gave '$got'"; fail=1; }
got="$(sc_gomemlimit --set supplychain.resources.limits=null)"
[ -z "$got" ] || { echo "FAIL [supplychain-gomemlimit]: no memory limit must mean no GOMEMLIMIT, got '$got'"; fail=1; }
# A GOMEMLIMIT already set in supplychain.env is the only one: a duplicate
# env name breaks server-side apply on upgrade.
if dep="$(helm template compat "$CHART" "${SC_ON[@]}" --set 'supplychain.env[0].name=GOMEMLIMIT' \
    --set 'supplychain.env[0].value=100MiB' --show-only templates/supplychain/deployment.yaml 2>/dev/null)"; then
  sc="$(awk '/- name: supplychain$/{f=1} /- name: grype-matcher/{f=0} f' <<<"$dep")"
  n="$(grep -c 'name: GOMEMLIMIT' <<<"$sc" || true)"
  v="$(grep -A1 'name: GOMEMLIMIT' <<<"$sc" | sed -n 's/.*value: //p' || true)"
  [ "$n" = 1 ] && [ "$v" = 100MiB ] || \
    { echo "FAIL [supplychain-gomemlimit-user-env]: want one GOMEMLIMIT=100MiB, got $n: $v"; fail=1; }
else
  echo "FAIL [supplychain-gomemlimit-user-env]: did not render"; fail=1
fi
assert_render_fails "supplychain-gomemlimit-bad-limit" "cannot derive GOMEMLIMIT" \
  "${SC_ON[@]}" --set supplychain.resources.limits.memory=lots
render "supplychain-grype-pvc" "${SC_ON[@]}" --set supplychain.grype.enabled=true \
  --set supplychain.grype.persistence.enabled=true && {
  assert_has "supplychain-grype-pvc" "name: kguardian-supplychain-grype-db"
  assert_has "supplychain-grype-pvc" "type: Recreate"
  assert_has "supplychain-grype-pvc" "claimName: kguardian-supplychain-grype-db"
  assert_absent "supplychain-grype-pvc" "ephemeral-storage"
}
render "supplychain-grype-existing-claim" "${SC_ON[@]}" --set supplychain.grype.enabled=true \
  --set supplychain.grype.persistence.enabled=true --set supplychain.grype.persistence.existingClaim=my-db && {
  assert_has    "supplychain-grype-existing-claim" "claimName: my-db"
  assert_absent "supplychain-grype-existing-claim" "name: kguardian-supplychain-grype-db"
}
# Trivy source off: no projected token anywhere in the pod. Scoped to the
# supplychain Deployment: the broker mounts its own for leader election.
render "supplychain-no-api" "${SC_ON[@]}" --set supplychain.sources.trivyOperator.enabled=false \
  --set supplychain.grype.enabled=true -s templates/supplychain/deployment.yaml && {
  assert_absent "supplychain-no-api" "kube-api-access"
}

# 12. ApplicationSecurityProfile (#1533 P2-6): off by default — no CRD, no
# RBAC, no broker env on the evaluator.
render "asp-default-off" && {
  assert_absent "asp-default-off" "applicationsecurityprofiles"
  assert_absent "asp-default-off" "ASP_ENABLED"
}

# 12a. On: CRD kept on uninstall, env wired, READ-scope token (never ingest).
ASP_ON=(--set evaluator.applicationSecurityProfiles.enabled=true)
render "asp-on" "${ASP_ON[@]}" && {
  assert_has    "asp-on" "name: applicationsecurityprofiles.kguardian.dev"
  assert_has    "asp-on" "helm.sh/resource-policy: keep"
  assert_has    "asp-on" "name: ASP_ENABLED"
  assert_has    "asp-on" "name: ASP_RESYNC_INTERVAL"
  assert_deploys "asp-on" 4
}
if ev="$(helm template compat "$CHART" "${ASP_ON[@]}" --set broker.auth.enabled=true \
    --set broker.auth.existingSecret=kg-auth --show-only templates/evaluator/deployment.yaml 2>/dev/null)"; then
  grep -A4 'name: BROKER_AUTH_TOKEN' <<<"$ev" | grep -q 'key: read' || \
    { echo "FAIL [asp-auth]: evaluator must present the read-scope token"; fail=1; }
  grep -A4 'name: BROKER_AUTH_TOKEN' <<<"$ev" | grep -q 'key: ingest' && \
    { echo "FAIL [asp-auth]: evaluator must never hold the ingest token"; fail=1; } || true
else
  echo "FAIL [asp-auth]: evaluator deployment did not render"; fail=1
fi

# 12b. RBAC: list/watch on the resource, patch on status only. No create,
# delete, update or wildcard.
if role="$(helm template compat "$CHART" "${ASP_ON[@]}" \
    --show-only templates/evaluator/clusterrole.yaml 2>/dev/null)"; then
  grep -A1 'resources: \[applicationsecurityprofiles\]' <<<"$role" | grep -q 'verbs: \[list, watch\]' || \
    { echo "FAIL [asp-rbac]: applicationsecurityprofiles must be exactly list, watch"; fail=1; }
  grep -A1 'resources: \[applicationsecurityprofiles/status\]' <<<"$role" | grep -q 'verbs: \[patch\]' || \
    { echo "FAIL [asp-rbac]: applicationsecurityprofiles/status must be exactly patch"; fail=1; }
  grep -qE 'verbs: \[.*(create|delete|\*).*\]' <<<"$(grep -A1 applicationsecurityprofiles <<<"$role")" && \
    { echo "FAIL [asp-rbac]: no create/delete/wildcard on applicationsecurityprofiles"; fail=1; } || true
else
  echo "FAIL [asp-rbac]: evaluator clusterrole did not render"; fail=1
fi

# 12c. installCRD=false leaves the CRD to the operator.
render "asp-no-crd" "${ASP_ON[@]}" --set evaluator.applicationSecurityProfiles.installCRD=false && {
  assert_absent "asp-no-crd" "name: applicationsecurityprofiles.kguardian.dev"
  assert_has    "asp-no-crd" "name: ASP_ENABLED"
}

# 12d. Broker NetworkPolicy admits the evaluator only when the feature is on.
render "asp-broker-netpol" "${ASP_ON[@]}" --set broker.networkPolicy.enabled=true \
  --set 'broker.networkPolicy.allowedNodeCIDRs={10.0.0.0/16}' && {
  awk '/^kind: NetworkPolicy$/{f=1} /^---/{f=0} f' <<<"$OUT" | grep -q 'app.kubernetes.io/name: kguardian-evaluator' || \
    { echo "FAIL [asp-broker-netpol]: broker policy must admit the evaluator"; fail=1; }
}
render "broker-netpol-no-asp" --set broker.networkPolicy.enabled=true \
  --set 'broker.networkPolicy.allowedNodeCIDRs={10.0.0.0/16}' && {
  awk '/^kind: NetworkPolicy$/{f=1} /^---/{f=0} f' <<<"$OUT" | grep -q 'app.kubernetes.io/name: kguardian-evaluator' && \
    { echo "FAIL [broker-netpol-no-asp]: evaluator admitted without the feature"; fail=1; } || true
}

# 12f. staleAfter: unset leaves the default to the binary (3x resync);
# set, it is passed through; malformed, the render fails.
render "asp-stale-default" "${ASP_ON[@]}" && assert_absent "asp-stale-default" "ASP_STALE_AFTER"
render "asp-stale-set" "${ASP_ON[@]}" --set evaluator.applicationSecurityProfiles.staleAfter=20m && {
  assert_has "asp-stale-set" "name: ASP_STALE_AFTER"
  assert_has "asp-stale-set" 'value: "20m"'
}
assert_render_fails "asp-stale-bad" "is not a Go duration" \
  "${ASP_ON[@]}" --set evaluator.applicationSecurityProfiles.staleAfter=soon

# 12e. Refuses to render without the evaluator that writes the status.
assert_render_fails "asp-without-evaluator" "requires evaluator.enabled=true" \
  "${ASP_ON[@]}" --set evaluator.enabled=false

# 12g. RBAC inventory: off by default, and off grants nothing.
RBAC_ON=(--set evaluator.rbacInventory.enabled=true)
render "rbac-default-off" --set broker.auth.enabled=true --set broker.auth.existingSecret=kg-auth && {
  assert_absent "rbac-default-off" "RBAC_INVENTORY"
  assert_absent "rbac-default-off" "_RBAC"
  assert_absent "rbac-default-off" "clusterrolebindings"
}
# On: list and nothing more on RBAC objects; both sides read the rbac key;
# the evaluator still holds neither the ingest token nor, for this alone, read.
render "rbac-on" "${RBAC_ON[@]}" --set broker.auth.enabled=true --set broker.auth.existingSecret=kg-auth \
  --set broker.networkPolicy.enabled=true --set 'broker.networkPolicy.allowedNodeCIDRs={10.0.0.0/16}' && {
  ev="$(workload Deployment kguardian-evaluator)"
  br="$(workload Deployment kguardian-broker)"
  grep -A1 'resources: \[roles, clusterroles, rolebindings, clusterrolebindings\]' <<<"$OUT" | grep -q 'verbs: \[list\]$' || \
    { echo "FAIL [rbac-on]: RBAC objects must be exactly list"; fail=1; }
  grep -q 'name: BROKER_URL' <<<"$ev" || { echo "FAIL [rbac-on]: evaluator needs BROKER_URL"; fail=1; }
  grep -A5 'name: BROKER_RBAC_TOKEN' <<<"$ev" | grep -q 'key: rbac' || \
    { echo "FAIL [rbac-on]: evaluator must present the rbac token"; fail=1; }
  grep -A5 'name: BROKER_TOKEN_RBAC' <<<"$br" | grep -q 'optional: true' || \
    { echo "FAIL [rbac-on]: broker BROKER_TOKEN_RBAC must be optional"; fail=1; }
  if grep -qE 'key: (ingest|read|admin)|name: BROKER_AUTH_TOKEN' <<<"$ev"; then
    echo "FAIL [rbac-on]: evaluator must hold only the rbac token"; fail=1
  fi
  workload NetworkPolicy kguardian-broker | grep -q 'app.kubernetes.io/name: kguardian-evaluator' || \
    { echo "FAIL [rbac-on]: broker NetworkPolicy must admit the evaluator"; fail=1; }
}
assert_render_fails "rbac-no-auth" "requires broker.auth.enabled=true" --set broker.auth.enabled=false "${RBAC_ON[@]}"
assert_render_fails "rbac-shared-auth" "requires broker.auth.mode=scoped" "${RBAC_ON[@]}" \
  --set broker.auth.enabled=true --set broker.auth.existingSecret=kg-auth --set broker.auth.mode=shared
render "rbac-evaluator-off" "${RBAC_ON[@]}" --set evaluator.enabled=false && assert_absent "rbac-evaluator-off" "_RBAC"

# 12h. CI scans: off by default; on, only the broker holds the ci token.
render "ci-scans-default-off" --set broker.auth.enabled=true --set broker.auth.existingSecret=kg-auth && \
  assert_absent "ci-scans-default-off" "BROKER_TOKEN_CI"
render "ci-scans-on" --set broker.ciScans.enabled=true --set broker.auth.enabled=true \
  --set broker.auth.existingSecret=kg-auth --set broker.ciScans.retentionDays=0 && {
  br="$(workload Deployment kguardian-broker)"
  grep -A4 'name: BROKER_TOKEN_CI$' <<<"$br" | grep -q 'key: ci$' || \
    { echo "FAIL [ci-scans-on]: broker must read the ci token"; fail=1; }
  grep -A1 'name: CI_SCANS_RETENTION_DAYS' <<<"$br" | grep -q 'value: "0"' || \
    { echo "FAIL [ci-scans-on]: retentionDays 0 must reach the broker"; fail=1; }
  [ "$(grep -c 'key: ci$' <<<"$OUT")" = 1 ] || { echo "FAIL [ci-scans-on]: only the broker may hold the ci token"; fail=1; }
}
assert_render_fails "ci-scans-no-auth" "requires broker.auth.enabled=true" --set broker.auth.enabled=false --set broker.ciScans.enabled=true
assert_render_fails "ci-scans-shared-auth" "broker.auth.mode=scoped" --set broker.ciScans.enabled=true \
  --set broker.auth.enabled=true --set broker.auth.existingSecret=kg-auth --set broker.auth.mode=shared

# 12h. Access log: off by default, needs scoped auth; the user only with SSO.
AL_ON=(--set broker.accessLog.enabled=true --set broker.auth.enabled=true --set broker.auth.existingSecret=kg-auth)
render "access-log-default-off" && {
  assert_absent "access-log-default-off" "SSO_USER_HEADER"
  grep -A1 'name: ACCESS_LOG_ENABLED' <<<"$OUT" | grep -q '"false"' || { echo "FAIL [access-log-default-off]: must be off"; fail=1; }
  grep -A1 'name: ACCESS_LOG_DAYS' <<<"$OUT" | grep -q '"365"' || { echo "FAIL [access-log-default-off]: old entries must still expire"; fail=1; }
}
render "access-log-on" "${AL_ON[@]}" --set broker.accessLog.retentionDays=1000000 --set frontend.sso.enabled=true \
  --set frontend.sso.httpRouteName=r --set 'frontend.sso.hostnames[0]=kg.example.com' && {
  grep -A1 'name: ACCESS_LOG_DAYS' <<<"$OUT" | grep -q 'value: "1000000"' || \
    { echo "FAIL [access-log-on]: retentionDays must reach the broker as a whole number"; fail=1; }
  grep -A1 'name: SSO_USER_HEADER' <<<"$(workload Deployment kguardian-frontend)" | grep -q 'x-auth-request-email' || \
    { echo "FAIL [access-log-on]: the frontend must know the user header"; fail=1; }
}
render "access-log-own-sso" "${AL_ON[@]}" --set frontend.sso.userHeader=x-forwarded-user && {
  grep -A1 'name: SSO_USER_HEADER' <<<"$OUT" | grep -q 'x-forwarded-user' || \
    { echo "FAIL [access-log-own-sso]: a header set for one's own proxy must reach the frontend"; fail=1; }
}
render "access-log-no-sso" "${AL_ON[@]}" && assert_absent "access-log-no-sso" "SSO_USER_HEADER"
assert_render_fails "access-log-user-header" "must be one of frontend.sso.headersToBackend" "${AL_ON[@]}" \
  --set frontend.sso.enabled=true --set frontend.sso.httpRouteName=r --set frontend.sso.userHeader=x-other
assert_render_fails "access-log-no-auth" "requires broker.auth.enabled=true" --set broker.auth.enabled=false --set broker.accessLog.enabled=true
assert_render_fails "access-log-shared-auth" "broker.auth.mode=scoped" "${AL_ON[@]}" --set broker.auth.mode=shared
for d in 0 -1; do
  assert_render_fails "access-log-days" "at least 1" "${AL_ON[@]}" --set broker.accessLog.retentionDays=$d
done

# 12h. Compliance history: 0 (off) must reach the broker.
for c in '400:broker.replicaCount=1' '0:broker.compliance.historyDays=0'; do
  render "compliance-history" --set "${c#*:}" && {
    grep -A1 'name: COMPLIANCE_HISTORY_DAYS' <<<"$OUT" | grep -q "value: \"${c%%:*}\"" || \
      { echo "FAIL [compliance-history]: ${c#*:} must give ${c%%:*} days"; fail=1; }
  }
done

# 12i. Compliance exceptions: a ConfigMap and its mount, only when there are any.
EX=(--set 'broker.compliance.exceptions[0].namespace=monitoring' --set 'broker.compliance.exceptions[0].checks={hostPathVolumes}'
  --set 'broker.compliance.exceptions[0].reason=host metrics' --set 'broker.compliance.exceptions[0].owner=platform')
render "compliance-default-none" && assert_absent "compliance-default-none" "compliance-exceptions"
for le in true false; do
  render "compliance-exceptions-le-$le" "${EX[@]}" --set-string 'broker.compliance.exceptions[0].expires=2027-03-31' \
    --set broker.leaderElection.enabled=$le && {
    br="$(workload Deployment kguardian-broker)"
    [ "$(grep -c '^      volumes:' <<<"$br")" = 1 ] && [ "$(grep -c '^          volumeMounts:' <<<"$br")" = 1 ] || \
      { echo "FAIL [compliance-exceptions-le-$le]: want one volumes and one volumeMounts"; fail=1; }
    [ "$(grep -c 'name: compliance-exceptions' <<<"$br")" = 2 ] || { echo "FAIL [compliance-exceptions-le-$le]: not mounted"; fail=1; }
    n="$(grep -c 'name: kube-api-access' <<<"$br" || true)"
    [ "$n" = "$([ $le = true ] && echo 2 || echo 0)" ] || { echo "FAIL [compliance-exceptions-le-$le]: API token mounts: $n"; fail=1; }
    assert_has "compliance-exceptions-le-$le" '2027-03-31'
  }
done
assert_render_fails "compliance-exception-no-expiry" "expires" "${EX[@]}"
NODE_EX=(--set-string 'broker.compliance.exceptions[0].node=*' --set 'broker.compliance.exceptions[0].checks={nodeVulnerabilities}'
  --set 'broker.compliance.exceptions[0].reason=r' --set 'broker.compliance.exceptions[0].owner=o'
  --set-string 'broker.compliance.exceptions[0].expires=2027-03-31')
render "compliance-exception-node" "${NODE_EX[@]}" && assert_has "compliance-exception-node" 'node..:..[*]'
assert_render_fails "compliance-exception-node-and-namespace" "oneOf" "${NODE_EX[@]}" --set 'broker.compliance.exceptions[0].namespace=x'
assert_render_fails "compliance-exception-nowhere" "oneOf" "${NODE_EX[@]:2}"
assert_render_fails "compliance-exception-name-only" "kind" "${EX[@]}" \
  --set-string 'broker.compliance.exceptions[0].expires=2027-03-31' --set 'broker.compliance.exceptions[0].name=x'

# 12j. Network policy inventory: off by default; on, list only on Cilium's
# policies, one rbac token each side, also next to the RBAC inventory.
NP_ON=(--set evaluator.networkPolicyInventory.enabled=true)
AUTH_ON=(--set broker.auth.enabled=true --set broker.auth.existingSecret=kg-auth)
render "netpol-inventory-default-off" "${AUTH_ON[@]}" && {
  assert_absent "netpol-inventory-default-off" "NETWORK_POLICY_INVENTORY"
  assert_absent "netpol-inventory-default-off" "ciliumnetworkpolicies"
}
for extra in evaluator.enabled=true evaluator.rbacInventory.enabled=true; do
  render "netpol-inventory-on" "${NP_ON[@]}" "${AUTH_ON[@]}" --set "$extra" && {
    ev="$(workload Deployment kguardian-evaluator)"
    grep -A1 'name: NETWORK_POLICY_INVENTORY_ENABLED' <<<"$ev" | grep -q 'value: "true"' || \
      { echo "FAIL [netpol-inventory-on $extra]: evaluator not told"; fail=1; }
    [ "$(grep -c 'name: BROKER_RBAC_TOKEN$' <<<"$ev")" = 1 ] && [ "$(grep -c 'name: BROKER_URL$' <<<"$ev")" = 1 ] || \
      { echo "FAIL [netpol-inventory-on $extra]: want one token and one URL"; fail=1; }
    workload Deployment kguardian-broker | grep -q 'name: BROKER_TOKEN_RBAC$' || \
      { echo "FAIL [netpol-inventory-on $extra]: broker must hold the rbac token"; fail=1; }
    grep -A1 'ciliumclusterwidenetworkpolicies' <<<"$OUT" | grep -q 'verbs: \[list\]' || \
      { echo "FAIL [netpol-inventory-on $extra]: want list only"; fail=1; }
  }
done
assert_render_fails "netpol-inventory-no-auth" "requires broker.auth.enabled=true" --set broker.auth.enabled=false "${NP_ON[@]}"

# Secrets in ConfigMaps: off by default, get and nothing more.
CM_ON=(--set evaluator.configMapSecrets.enabled=true)
render "configmap-secrets-default-off" "${AUTH_ON[@]}" && {
  assert_absent "configmap-secrets-default-off" "CONFIGMAP_SECRETS"
  assert_absent "configmap-secrets-default-off" "resources: \[configmaps\]"
}
render "configmap-secrets-on" "${CM_ON[@]}" "${AUTH_ON[@]}" --set evaluator.enabled=true --set broker.networkPolicy.enabled=true && {
  ev="$(workload Deployment kguardian-evaluator)"
  grep -A1 'name: CONFIGMAP_SECRETS_ENABLED' <<<"$ev" | grep -q 'value: "true"' || \
    { echo "FAIL [configmap-secrets-on]: evaluator not told"; fail=1; }
  [ "$(grep -c 'name: BROKER_RBAC_TOKEN$' <<<"$ev")" = 1 ] && [ "$(grep -c 'name: BROKER_URL$' <<<"$ev")" = 1 ] || \
    { echo "FAIL [configmap-secrets-on]: want one token and one URL"; fail=1; }
  br="$(workload Deployment kguardian-broker)"
  grep -q 'name: BROKER_TOKEN_RBAC$' <<<"$br" || \
    { echo "FAIL [configmap-secrets-on]: broker must hold the rbac token"; fail=1; }
  np="$(workload NetworkPolicy kguardian-broker)"
  grep -q 'kguardian-evaluator' <<<"$np" || \
    { echo "FAIL [configmap-secrets-on]: broker policy must admit the evaluator"; fail=1; }
  grep -A1 'resources: \[configmaps\]' <<<"$OUT" | grep -q 'verbs: \[get\]$' || \
    { echo "FAIL [configmap-secrets-on]: want get only"; fail=1; }
}
assert_render_fails "configmap-secrets-no-auth" "requires broker.auth.enabled=true" --set broker.auth.enabled=false "${CM_ON[@]}"
assert_render_fails "configmap-secrets-shared" "broker.auth.mode=scoped" "${CM_ON[@]}" "${AUTH_ON[@]}" --set broker.auth.mode=shared

# Managed cluster: off by default, each provider with its own settings.
MC=(--set evaluator.enabled=true --set evaluator.managedCluster.name=prod --set evaluator.managedCluster.region=r1 --set evaluator.managedCluster.project=p1 --set evaluator.managedCluster.resourceID=/subscriptions/x)
render "managed-cluster-default-off" "${AUTH_ON[@]}" "${MC[@]}" && \
  assert_absent "managed-cluster-default-off" "MANAGED_CLUSTER\|azure.workload.identity"
for want in "eks NAME REGION" "gke NAME PROJECT REGION" "aks RESOURCE_ID"; do
  p=${want%% *}
  render "managed-cluster-$p" "${MC[@]}" "${AUTH_ON[@]}" --set evaluator.managedCluster.provider="$p" --set broker.networkPolicy.enabled=true && {
    ev="$(workload Deployment kguardian-evaluator)"
    got="$(grep -oE 'MANAGED_CLUSTER_[A-Z_]+' <<<"$ev" | grep -vE '_(PROVIDER|INTERVAL)$' | sed 's/MANAGED_CLUSTER_//' | sort | xargs)"
    [ "$got" = "${want#* }" ] || { echo "FAIL [managed-cluster-$p]: evaluator told '$got'"; fail=1; }
    [ "$(grep -c 'name: BROKER_RBAC_TOKEN$' <<<"$ev")" = 1 ] && [ "$(grep -c 'name: BROKER_URL$' <<<"$ev")" = 1 ] || \
      { echo "FAIL [managed-cluster-$p]: want one token and one URL"; fail=1; }
    [ "$(grep -c 'azure.workload.identity/use: "true"' <<<"$ev")" = "$([ "$p" = aks ] && echo 1 || echo 0)" ] || \
      { echo "FAIL [managed-cluster-$p]: the label for Azure is for AKS only"; fail=1; }
    workload Deployment kguardian-broker | grep -q 'name: BROKER_TOKEN_RBAC$' || \
      { echo "FAIL [managed-cluster-$p]: broker must hold the rbac token"; fail=1; }
    workload NetworkPolicy kguardian-broker | grep -q 'kguardian-evaluator' || \
      { echo "FAIL [managed-cluster-$p]: broker policy must admit the evaluator"; fail=1; }
  }
done
assert_render_fails "managed-cluster-no-auth" "requires broker.auth.enabled=true" --set broker.auth.enabled=false "${MC[@]}" --set evaluator.managedCluster.provider=eks
assert_render_fails "managed-cluster-unknown" "must be eks, gke or aks" "${AUTH_ON[@]}" --set evaluator.enabled=true --set evaluator.managedCluster.provider=EKS
assert_render_fails "managed-cluster-no-name" "requires evaluator.managedCluster.region" "${AUTH_ON[@]}" --set evaluator.enabled=true --set evaluator.managedCluster.provider=eks

# Node identity: off by default, and the pieces only work together.
NI_ON=(--set broker.auth.nodeIdentity.enabled=true)
render "node-identity-default-off" "${AUTH_ON[@]}" && {
  assert_absent "node-identity-default-off" "tokenreviews"
  assert_absent "node-identity-default-off" "NODE_IDENTITY\|POD_LOCATIONS\|BROKER_NODE_TOKEN_FILE\|broker-node-token"
}
for le in true false; do
  render "node-identity-on le=$le" "${NI_ON[@]}" "${AUTH_ON[@]}" --set evaluator.enabled=true --set nodeCatalog.enabled=true \
    --set broker.networkPolicy.enabled=true --set broker.leaderElection.enabled=$le && {
    br="$(workload Deployment kguardian-broker)"
    grep -A1 'name: NODE_IDENTITY_ACCOUNT' <<<"$br" | grep -q 'system:serviceaccount:[a-z0-9-]*:controller"' || \
      { echo "FAIL [node-identity-on le=$le]: broker not told whose tokens to accept"; fail=1; }
    [ "$(grep -c 'name: kube-api-access$' <<<"$br")" = 2 ] && grep -q 'name: BROKER_TOKEN_RBAC$' <<<"$br" || \
      { echo "FAIL [node-identity-on le=$le]: broker needs API credentials and the rbac token"; fail=1; }
    grep -A1 'resources: \[tokenreviews\]' <<<"$OUT" | grep -q 'verbs: \[create\]$' || \
      { echo "FAIL [node-identity-on le=$le]: want create only"; fail=1; }
    ds="$(workload DaemonSet kguardian-controller)"
    [ "$(grep -c 'name: broker-node-token$' <<<"$ds")" = 2 ] && grep -q 'audience: kguardian-broker$' <<<"$ds" || \
      { echo "FAIL [node-identity-on le=$le]: one volume and one mount, for the broker alone"; fail=1; }
    ! sed -n '/name: cataloger$/,/^      volumes:/p' <<<"$ds" | grep -q broker-node-token || \
      { echo "FAIL [node-identity-on le=$le]: the worker must not hold the token"; fail=1; }
    ev="$(workload Deployment kguardian-evaluator)"
    grep -A1 'name: POD_LOCATIONS_ENABLED' <<<"$ev" | grep -q 'value: "true"' && \
      [ "$(grep -c 'name: BROKER_RBAC_TOKEN$' <<<"$ev")" = 1 ] && [ "$(grep -c 'name: BROKER_URL$' <<<"$ev")" = 1 ] || \
      { echo "FAIL [node-identity-on le=$le]: evaluator needs the switch, one token and one URL"; fail=1; }
    workload NetworkPolicy kguardian-broker | grep -q 'kguardian-evaluator' || \
      { echo "FAIL [node-identity-on le=$le]: broker policy must admit the evaluator"; fail=1; }
  }
done
assert_render_fails "node-identity-no-auth" "requires broker.auth.enabled=true" --set broker.auth.enabled=false "${NI_ON[@]}" --set evaluator.enabled=true
assert_render_fails "node-identity-shared" "broker.auth.mode=scoped" "${NI_ON[@]}" "${AUTH_ON[@]}" --set evaluator.enabled=true --set broker.auth.mode=shared
render "node-identity-refuse" "${NI_ON[@]}" "${AUTH_ON[@]}" --set evaluator.enabled=true --set broker.auth.nodeIdentity.refuse=true && \
  { grep -A1 'name: NODE_IDENTITY_REFUSE' <<<"$(workload Deployment kguardian-broker)" | grep -q 'value: "true"' || \
    { echo "FAIL [node-identity-refuse]: broker not told"; fail=1; }; }
render "node-identity-count" "${NI_ON[@]}" "${AUTH_ON[@]}" --set evaluator.enabled=true && \
  assert_absent "node-identity-count" "NODE_IDENTITY_REFUSE"
assert_render_fails "node-identity-refuse-alone" "requires broker.auth.nodeIdentity.enabled=true" "${AUTH_ON[@]}" --set broker.auth.nodeIdentity.refuse=true
assert_render_fails "node-identity-no-evaluator" "requires evaluator.enabled=true" "${NI_ON[@]}" "${AUTH_ON[@]}" --set evaluator.enabled=false

# 12j2. Outside access: off by default; on by itself it brings the token, the
# URL, list-only rights and the Broker's NetworkPolicy opening.
OA_ON=(--set evaluator.outsideAccess.enabled=true)
render "outside-access-default-off" "${AUTH_ON[@]}" && {
  assert_absent "outside-access-default-off" "OUTSIDE_ACCESS"
  assert_absent "outside-access-default-off" "httproutes"
}
render "outside-access-on" "${OA_ON[@]}" "${AUTH_ON[@]}" --set broker.networkPolicy.enabled=true && {
  ev="$(workload Deployment kguardian-evaluator)"
  grep -A1 'name: OUTSIDE_ACCESS_ENABLED' <<<"$ev" | grep -q 'value: "true"' || \
    { echo "FAIL [outside-access-on]: evaluator not told"; fail=1; }
  [ "$(grep -c 'name: BROKER_RBAC_TOKEN$' <<<"$ev")" = 1 ] && [ "$(grep -c 'name: BROKER_URL$' <<<"$ev")" = 1 ] || \
    { echo "FAIL [outside-access-on]: want one token and one URL"; fail=1; }
  workload Deployment kguardian-broker | grep -q 'name: BROKER_TOKEN_RBAC$' || \
    { echo "FAIL [outside-access-on]: broker must hold the rbac token"; fail=1; }
  grep -A1 'httproutes' <<<"$OUT" | grep -q 'verbs: \[list\]' || \
    { echo "FAIL [outside-access-on]: want list only"; fail=1; }
  workload NetworkPolicy kguardian-broker | grep -q 'kguardian-evaluator' || \
    { echo "FAIL [outside-access-on]: broker must admit the evaluator"; fail=1; }
}
assert_render_fails "outside-access-no-auth" "requires broker.auth.enabled=true" --set broker.auth.enabled=false "${OA_ON[@]}"
assert_render_fails "outside-access-shared" "broker.auth.mode=scoped" "${OA_ON[@]}" "${AUTH_ON[@]}" --set broker.auth.mode=shared

assert_render_fails "netpol-inventory-shared" "broker.auth.mode=scoped" "${NP_ON[@]}" "${AUTH_ON[@]}" --set broker.auth.mode=shared

# 13. ImageTrustPolicy evaluation (#1533 P2-2) follows signature discovery.
IT_ON=("${SC_ON[@]}" --set supplychain.brokerIngest.enabled=true --set supplychain.signatureDiscovery.enabled=true)
render "image-trust-on" "${IT_ON[@]}" && {
  workload Deployment kguardian-evaluator | grep -A1 'name: IMAGE_TRUST_ENABLED' | grep -q 'value: "true"' || \
    { echo "FAIL [image-trust-on]: evaluator must evaluate ImageTrustPolicies when discovery is on"; fail=1; }
  assert_client_key "image-trust-on" Deployment kguardian-evaluator read
  assert_has "image-trust-on" "imagetrustpolicies/status, clusterimagetrustpolicies/status"
}
render "image-trust-default-off" "${SC_ON[@]}" && {
  assert_absent "image-trust-default-off" "name: IMAGE_TRUST_ENABLED"
  assert_absent "image-trust-default-off" "imagetrustpolicies/status"
}
# The broker NetworkPolicy must admit the evaluator when image trust alone
# needs the broker, or every pass fails.
render "image-trust-broker-netpol" "${IT_ON[@]}" --set broker.networkPolicy.enabled=true \
  --set 'broker.networkPolicy.allowedNodeCIDRs={10.0.0.0/16}' && {
  workload NetworkPolicy kguardian-broker | grep -q 'app.kubernetes.io/name: kguardian-evaluator' || \
    { echo "FAIL [image-trust-broker-netpol]: broker NetworkPolicy must admit the evaluator for image trust"; fail=1; }
}
render "image-trust-off-broker-netpol" "${SC_ON[@]}" --set broker.networkPolicy.enabled=true \
  --set 'broker.networkPolicy.allowedNodeCIDRs={10.0.0.0/16}' && {
  if workload NetworkPolicy kguardian-broker | grep -q 'app.kubernetes.io/name: kguardian-evaluator'; then
    echo "FAIL [image-trust-off-broker-netpol]: evaluator must not be admitted when nothing needs it"; fail=1
  fi
}

# Profile contract v1.8: the broker is told whether image signature
# discovery is configured. "true" only with supplychain AND
# signatureDiscovery on; every other combination is an explicit "false"
# (the broker reads unset as on, so the chart must never leave it out).
sig_env() {
  workload Deployment kguardian-broker | awk '/name: SIGNATURE_DISCOVERY_ENABLED/ { getline; print $2 }'
}
for case in "sig-env-default:false" "sig-env-supplychain-only:false" "sig-env-discovery-on:true" "sig-env-discovery-without-supplychain:false"; do
  name=${case%%:*} want=${case##*:}
  case "$name" in
    sig-env-default) args=() ;;
    sig-env-supplychain-only) args=("${SC_ON[@]}") ;;
    sig-env-discovery-on) args=("${SC_ON[@]}" --set supplychain.signatureDiscovery.enabled=true --set supplychain.brokerIngest.enabled=true) ;;
    sig-env-discovery-without-supplychain) args=(--set supplychain.signatureDiscovery.enabled=true) ;;
  esac
  render "$name" "${args[@]}" && {
    got="$(sig_env)"
    [ "$got" = "\"$want\"" ] || { echo "FAIL [$name]: SIGNATURE_DISCOVERY_ENABLED is ${got:-missing}, want \"$want\""; fail=1; }
  }
done

# 13a. The ImageTrustPolicy CRDs are release resources, rendered by
# default (whether or not evaluation or the evaluator is on) and kept on
# uninstall. They must not be in crds/: Helm (and Flux) never upgrade that
# directory, so an upgraded install would have no CRDs.
itp_crds_rendered() {
  local label="$1" crd doc
  for crd in imagetrustpolicies.kguardian.dev clusterimagetrustpolicies.kguardian.dev; do
    doc="$(workload CustomResourceDefinition "$crd")"
    [ -n "$doc" ] || { echo "FAIL [$label]: CRD $crd not rendered"; fail=1; continue; }
    grep -q 'helm.sh/resource-policy: keep' <<<"$doc" || \
      { echo "FAIL [$label]: CRD $crd must carry helm.sh/resource-policy: keep"; fail=1; }
  done
}
render "itp-crds-default" && itp_crds_rendered "itp-crds-default"
render "itp-crds-image-trust-on" "${IT_ON[@]}" && itp_crds_rendered "itp-crds-image-trust-on"
render "itp-crds-evaluator-off" --set evaluator.enabled=false && itp_crds_rendered "itp-crds-evaluator-off"
render "itp-crds-off" --set evaluator.imageTrust.installCRDs=false && {
  assert_absent "itp-crds-off" "imagetrustpolicies.kguardian.dev"
}
if grep -lqE 'kind: (Cluster)?ImageTrustPolicy$' "$CHART"/crds/*.yaml 2>/dev/null; then
  echo "FAIL [itp-crds-not-in-crds-dir]: ImageTrustPolicy CRDs must not ship in crds/ (never upgraded)"; fail=1
fi

# 14. Runtime inventory (#1533 P1-2) and capability counting (P2-7) are
# opt-in: by default the controller loads neither probe. Each switch flips
# only its own env var, and neither adds RBAC.
# env_value <env-name> — the value rendered for that controller env var.
env_value() { workload DaemonSet kguardian-controller | grep -A1 -- "- name: $1\$" | sed -n 's/^ *value: //p' | head -1; }
BASE_RBAC="$(helm template compat "$CHART" --show-only templates/clusterrole.yaml 2>/dev/null)"
render "runtime-inventory-default-off" && {
  [ "$(env_value RUNTIME_INVENTORY)" = '"off"' ] || \
    { echo "FAIL [runtime-inventory-default-off]: RUNTIME_INVENTORY must default to \"off\" (got $(env_value RUNTIME_INVENTORY))"; fail=1; }
  [ "$(env_value RUNTIME_INVENTORY_CAPABILITIES)" = '"false"' ] || \
    { echo "FAIL [runtime-inventory-default-off]: RUNTIME_INVENTORY_CAPABILITIES must default to \"false\""; fail=1; }
}
for mode in exec full; do
  render "runtime-inventory-$mode" --set controller.runtimeInventory.mode=$mode && {
    [ "$(env_value RUNTIME_INVENTORY)" = "\"$mode\"" ] || \
      { echo "FAIL [runtime-inventory-$mode]: mode=$mode must render RUNTIME_INVENTORY=\"$mode\""; fail=1; }
    [ "$(env_value RUNTIME_INVENTORY_CAPABILITIES)" = '"false"' ] || \
      { echo "FAIL [runtime-inventory-$mode]: setting the mode must not turn capabilities on"; fail=1; }
  }
done
render "runtime-inventory-capabilities" --set controller.runtimeInventory.mode=exec \
  --set controller.runtimeInventory.capabilities=true && {
  [ "$(env_value RUNTIME_INVENTORY_CAPABILITIES)" = '"true"' ] || \
    { echo "FAIL [runtime-inventory-capabilities]: capabilities=true must render \"true\""; fail=1; }
  [ "$(env_value RUNTIME_INVENTORY)" = '"exec"' ] || \
    { echo "FAIL [runtime-inventory-capabilities]: capabilities must not change the mode"; fail=1; }
}
if [ "$(helm template compat "$CHART" --set controller.runtimeInventory.mode=full \
    --set controller.runtimeInventory.capabilities=true \
    --show-only templates/clusterrole.yaml 2>/dev/null)" != "$BASE_RBAC" ]; then
  echo "FAIL [runtime-inventory-rbac]: runtime inventory and capabilities must not change the ClusterRole"; fail=1
fi
# Capabilities with the inventory off would be silently dropped by the
# controller, so the chart refuses it (default mode and explicit off).
CAPS_NEEDS_MODE="controller.runtimeInventory.capabilities requires controller.runtimeInventory.mode exec or full"
assert_render_fails "runtime-inventory-capabilities-mode-default" "$CAPS_NEEDS_MODE" \
  --set controller.runtimeInventory.capabilities=true
assert_render_fails "runtime-inventory-capabilities-mode-off" "$CAPS_NEEDS_MODE" \
  --set controller.runtimeInventory.mode=off --set controller.runtimeInventory.capabilities=true
assert_render_fails "runtime-inventory-capabilities-mode-off-mixed-case" "$CAPS_NEEDS_MODE" \
  --set controller.runtimeInventory.mode=Off --set controller.runtimeInventory.capabilities=true
# "On" is the controller's reading: case-insensitive and trimmed.
assert_render_fails "runtime-inventory-capabilities-upper-string" "$CAPS_NEEDS_MODE" \
  --set-string controller.runtimeInventory.capabilities=TRUE
assert_render_fails "runtime-inventory-capabilities-padded-on" "$CAPS_NEEDS_MODE" \
  --set-string "controller.runtimeInventory.capabilities= On "
# ...but an explicit "false" (string or bool) with mode off still renders.
render "runtime-inventory-capabilities-false-string" --set-string controller.runtimeInventory.capabilities=false && {
  [ "$(env_value RUNTIME_INVENTORY_CAPABILITIES)" = '"false"' ] || \
    { echo "FAIL [runtime-inventory-capabilities-false-string]: capabilities=\"false\" must render \"false\""; fail=1; }
}
# Other clusters in the UI. A wrong entry would show one cluster under the name
# of another, or send its token in the clear.
render clusters-none && assert_absent clusters-none CLUSTERS
render clusters-two --set 'frontend.clusters[0].id=staging,frontend.clusters[0].url=https://b.example,frontend.clusters[0].existingSecret=s0,frontend.clusters[0].caKey=ca.crt' \
  --set 'frontend.clusters[1].id=lab,frontend.clusters[1].name=The lab,frontend.clusters[1].url=http://b.lab,frontend.clusters[1].allowHttp=true' && {
  for want in 'name: CLUSTER_0_TOKEN' 'name: CLUSTER_0_CA' '\"name\":\"The lab\"'; do
    grep -qF -- "$want" <<<"$OUT" || { echo "FAIL [clusters-two]: no $want"; fail=1; }
  done
  ! grep -q 'CLUSTER_1_' <<<"$OUT" || { echo "FAIL [clusters-two]: a Secret for the one without"; fail=1; }
}
assert_render_fails clusters-http "frontend.clusters.0..url must start with https://" \
  --set 'frontend.clusters[0].id=a,frontend.clusters[0].url=http://b'
assert_render_fails clusters-bad-id "frontend.clusters.0..id .*A/b.* must be" \
  --set 'frontend.clusters[0].id=A/b,frontend.clusters[0].url=https://b'
assert_render_fails clusters-ca-alone "caKey is a key in existingSecret, which is not set" \
  --set 'frontend.clusters[0].id=a,frontend.clusters[0].url=https://b,frontend.clusters[0].caKey=ca.crt'
assert_render_fails clusters-taken "is taken" \
  --set 'frontend.clusters[0].id=primary,frontend.clusters[0].url=https://b'

# Roles in the UI. A mistake in one must not end in a UI that is open to all.
ROLES_ON=(--set frontend.image.tag=99.0.0 --set frontend.roles.enabled=true --set frontend.roles.userinfoUrl=https://sso.example/oauth2/userinfo)
render roles-none && assert_absent roles-none "name: ROLES"
render roles-sso --set frontend.image.tag=99.0.0 --set frontend.roles.enabled=true --set 'frontend.roles.rules[0].name=Ops,frontend.roles.rules[0].groups[0]=ops' \
  --set frontend.sso.enabled=true --set frontend.sso.httpRouteName=r --set 'frontend.sso.hostnames[0]=kg.example.com' && {
  for want in 'value: "http://oauth2-proxy.network-system.svc.cluster.local:80/oauth2/userinfo"' '[{\"groups\":[\"ops\"],\"name\":\"Ops\"}]'; do
    grep -qF -- "$want" <<<"$OUT" || { echo "FAIL [roles-sso]: no $want"; fail=1; }
  done
}
assert_render_fails roles-old-image "know no roles, so everyone would see everything" "${ROLES_ON[@]}" --set 'frontend.roles.rules[0].name=a,frontend.roles.rules[0].everyone=true' --set frontend.image.tag=1.21.1
for on in True yes 1; do
  assert_render_fails "roles-enabled-$on" "must be true or false" "${ROLES_ON[@]}" --set-string "frontend.roles.enabled=$on" --set 'frontend.roles.rules[0].name=a,frontend.roles.rules[0].everyone=true'
done
render roles-own-proxy "${ROLES_ON[@]}" --set 'frontend.roles.rules[0].name=a,frontend.roles.rules[0].everyone=true' && {
  grep -qF 'name: SSO_USER_HEADER' <<<"$OUT" || { echo "FAIL [roles-own-proxy]: the checked name does not reach the access log"; fail=1; }
}
for bad in 'groups[0]=12345' 'groups=ops' 'groups=false' 'clusters[0]=1'; do
  assert_render_fails "roles-type-$bad" "must be a list\\|must be text" "${ROLES_ON[@]}" --set "frontend.roles.rules[0].name=a,frontend.roles.rules[0].everyone=true,frontend.roles.rules[0].$bad"
done
assert_render_fails roles-map "rules must be a list" "${ROLES_ON[@]}" --set frontend.roles.rules.a=b
assert_render_fails roles-no-sso "needs to know who is signed in" --set frontend.image.tag=99.0.0 --set frontend.roles.enabled=true --set 'frontend.roles.rules[0].name=a,frontend.roles.rules[0].everyone=true'
ROLE_A=(--set 'frontend.roles.rules[0].name=a,frontend.roles.rules[0].everyone=true')
assert_render_fails roles-api-ingress "past the roles" "${ROLES_ON[@]}" "${ROLE_A[@]}" --set frontend.ingress.enabled=true
assert_render_fails roles-api-ingress-string "past the roles" "${ROLES_ON[@]}" "${ROLE_A[@]}" --set frontend.ingress.enabled=true --set-string frontend.ingress.apiPath=false
render roles-ui-ingress "${ROLES_ON[@]}" "${ROLE_A[@]}" --set frontend.ingress.enabled=true,frontend.ingress.apiPath=false
assert_render_fails roles-empty "rules is empty" "${ROLES_ON[@]}"
assert_render_fails roles-nobody "is for nobody" "${ROLES_ON[@]}" --set 'frontend.roles.rules[0].name=a'
assert_render_fails roles-unknown-key "unknown setting" "${ROLES_ON[@]}" --set 'frontend.roles.rules[0].name=a,frontend.roles.rules[0].everyone=true,frontend.roles.rules[0].teams[0]=x'
assert_render_fails roles-bad-cluster "there is no cluster" "${ROLES_ON[@]}" --set 'frontend.roles.rules[0].name=a,frontend.roles.rules[0].everyone=true,frontend.roles.rules[0].clusters[0]=prod'
render roles-namespaces "${ROLES_ON[@]}" "${ROLE_A[@]}" --set 'frontend.roles.rules[0].namespaces={shop,shop-jobs}' && {
  grep -qF '\"namespaces\":[\"shop\",\"shop-jobs\"]' <<<"$OUT" || { echo "FAIL [roles-namespaces]: the UI is not told the namespaces"; fail=1; }
}
assert_render_fails roles-namespaces-empty "is empty: leave it out" "${ROLES_ON[@]}" "${ROLE_A[@]}" --set-json 'frontend.roles.rules[0].namespaces=[]'
assert_render_fails roles-namespaces-null "is empty: leave it out" "${ROLES_ON[@]}" --set-json 'frontend.roles.rules=[{"name":"a","everyone":true,"namespaces":null}]'
assert_render_fails roles-namespaces-pattern "patterns are not supported" "${ROLES_ON[@]}" "${ROLE_A[@]}" --set 'frontend.roles.rules[0].namespaces={shop-*}'
assert_render_fails roles-namespaces-text "must be a list" "${ROLES_ON[@]}" "${ROLE_A[@]}" --set 'frontend.roles.rules[0].namespaces=shop'
assert_render_fails roles-namespaces-assistant "reads the whole cluster" "${ROLES_ON[@]}" "${ROLE_A[@]}" --set 'frontend.roles.rules[0].namespaces={shop},frontend.roles.rules[0].assistant=true'
render siem-off "${AL_ON[@]}" && assert_absent siem-off "ACCESS_LOG_FORWARD"
FW_ON=("${AL_ON[@]}" --set broker.image.tag=99.0.0,broker.accessLog.forward.enabled=true,broker.accessLog.forward.existingSecret=siem)
render siem-off-text "${AL_ON[@]}" --set broker.accessLog.forward.existingSecret=siem --set-string broker.accessLog.forward.enabled=false && assert_absent siem-off-text "ACCESS_LOG_FORWARD"
render siem-on "${FW_ON[@]}" --set broker.accessLog.forward.format=splunk,broker.accessLog.forward.clusterName=prod && {
  got="$(workload Deployment kguardian-broker | grep -A6 'name: ACCESS_LOG_FORWARD')"
  [ "$(grep -c 'name: siem$' <<<"$got")" = 2 ] || { echo "FAIL [siem-on]: address and token must come from the Secret"; fail=1; }
  for want in '"splunk"' '"prod"' 'key: url' 'optional: true'; do
    grep -qF -- "$want" <<<"$got" || { echo "FAIL [siem-on]: no $want"; fail=1; }
  done
}
assert_render_fails siem-no-log "there is nothing to send" --set broker.accessLog.forward.enabled=true,broker.accessLog.forward.existingSecret=siem
assert_render_fails siem-no-secret "existingSecret is required" "${AL_ON[@]}" --set broker.image.tag=99.0.0,broker.accessLog.forward.enabled=true
assert_render_fails siem-format "must be json, ndjson or splunk" "${FW_ON[@]}" --set broker.accessLog.forward.format=syslog
assert_render_fails siem-old-broker "send nothing on" "${FW_ON[@]}" --set broker.image.tag=1.20.1
# What is on, for the Health page.
render setup-parts-default && {
  grep -A1 'name: SETUP_PARTS' <<<"$OUT" | grep -q 'value: ""' || { echo "FAIL [setup-parts-default]: nothing optional is on"; fail=1; }
}
render setup-parts "${AL_ON[@]}" --set 'supplychain.enabled=true,supplychain.brokerIngest.enabled=true,supplychain.signatureDiscovery.enabled=true,evaluator.enabled=true,evaluator.outsideAccess.enabled=true,controller.nodeChecks.enabled=true' && {
  grep -A1 'name: SETUP_PARTS' <<<"$OUT" | grep -q '"vulnerabilities,signatures,nodeChecks,outsideAccess"' || { echo "FAIL [setup-parts]: the Broker is not told what is on"; fail=1; }
}
# The database's backup: off unless asked for, and it survives an uninstall.
render backup-off && assert_absent backup-off "db-backup"
render backup-on --set database.backup.enabled=true && {
  [ "$(grep -c '^kind: CronJob' <<<"$OUT")" = 2 ] || { echo "FAIL [backup-on]: a backup and a restore"; fail=1; }
  [ "$(grep -c 'suspend: true' <<<"$OUT")" = 1 ] || { echo "FAIL [backup-on]: a restore must not start by itself"; fail=1; }
  assert_has backup-on 'helm.sh/resource-policy: keep'
  assert_has backup-on 'claimName: kguardian-db-backup'
  grep -A1 'name: SETUP_PARTS' <<<"$OUT" | grep -q '"backup"' || { echo "FAIL [backup-on]: the Broker is not told"; fail=1; }
}
render backup-external --set 'database.backup.enabled=true,database.backup.existingClaim=mine,database.enabled=false,database.external.host=db.example.com,database.external.sslMode=verify-full,database.existingSecret=s' && {
  assert_has backup-external 'claimName: mine'
  assert_absent backup-external 'kind: PersistentVolumeClaim'
  [ "$(grep -A1 'name: PGSSLMODE' <<<"$OUT" | grep -c 'verify-full')" = 3 ] || { echo "FAIL [backup-external]: sslmode"; fail=1; }
}
assert_render_fails backup-keep "keep must be 1" --set database.backup.enabled=true,database.backup.keep=0
# API keys: only with the access log, and with their own token only for a role that has them.
KEYS_ON=("${AL_ON[@]}" --set broker.apiKeys.enabled=true,broker.image.tag=99.0.0,frontend.image.tag=99.0.0)
render api-keys-off "${AL_ON[@]}" && {
  assert_absent api-keys-off "name: API_KEYS$"
  assert_absent api-keys-off "APIKEYS"
  grep -A1 'name: API_KEYS_ENABLED' <<<"$OUT" | grep -q '"false"' || { echo "FAIL [api-keys-off]: must be off"; fail=1; }
}
render api-keys-on "${KEYS_ON[@]}" && {
  grep -A1 'name: API_KEYS_ENABLED' <<<"$OUT" | grep -q '"true"' || { echo "FAIL [api-keys-on]: the Broker takes none"; fail=1; }
  grep -A1 'name: API_KEYS$' <<<"$(workload Deployment kguardian-frontend)" | grep -q '"true"' || { echo "FAIL [api-keys-on]: the UI has no /v1"; fail=1; }
  assert_absent api-keys-on "APIKEYS"
  assert_absent api-keys-on "frontend-api"
}
render api-keys-sso "${KEYS_ON[@]}" --set 'frontend.sso.enabled=true,frontend.sso.httpRouteName=r,frontend.sso.hostnames[0]=kg.example.com,frontend.sso.parentRefs[0].name=gw' && {
  route=$(workload HTTPRoute kguardian-frontend-api)
  for want in 'value: /v1/' 'kg.example.com' 'name: kguardian-frontend'; do
    grep -qF -- "$want" <<<"$route" || { echo "FAIL [api-keys-sso]: no $want in the route past the sign-in"; fail=1; }
  done
  grep -A60 'kind: SecurityPolicy' <<<"$OUT" | grep -q 'name: r$' || { echo "FAIL [api-keys-sso]: the UI's own route must stay behind the sign-in"; fail=1; }
}
render api-keys-role "${KEYS_ON[@]}" "${ROLES_ON[@]}" "${ROLE_A[@]}" --set 'frontend.roles.rules[0].apiKeys=true' && {
  [ "$(grep -c 'key: apikeys$' <<<"$OUT")" = 2 ] || { echo "FAIL [api-keys-role]: the Broker and the UI, and nothing else, need the token"; fail=1; }
}
# Follow-ups: their own token, only for a role that has them; with namespaces too.
FU_ON=(--set broker.auth.enabled=true,broker.auth.existingSecret=kg-auth,broker.image.tag=99.0.0,frontend.image.tag=99.0.0 "${ROLES_ON[@]}" "${ROLE_A[@]}")
render follow-ups-off "${FU_ON[@]}" && assert_absent follow-ups-off "FOLLOWUPS"
render follow-ups-role "${FU_ON[@]}" --set 'frontend.roles.rules[0].followUps=true,frontend.roles.rules[0].namespaces={shop}' && {
  [ "$(grep -c 'key: followups$' <<<"$OUT")" = 2 ] || { echo "FAIL [follow-ups-role]: the Broker and the UI, and nothing else, need the token"; fail=1; }
}
# Exceptions: asked for with the follow-ups token, decided on with another one.
render approve-off "${FU_ON[@]}" --set 'frontend.roles.rules[0].followUps=true' && assert_absent approve-off "TOKEN_EXCEPTIONS\|EXCEPTIONS_TOKEN"
render approve-role "${FU_ON[@]}" --set 'frontend.roles.rules[0].followUps=true,frontend.roles.rules[0].approveExceptions=true,frontend.roles.rules[0].namespaces={shop},broker.compliance.selfApproval=true,broker.compliance.maxExceptionDays=90' && {
  assert_has approve-role 'name: BROKER_TOKEN_EXCEPTIONS'
  assert_has approve-role 'name: BROKER_EXCEPTIONS_TOKEN'
  [ "$(grep -c 'key: exceptions$' <<<"$OUT")" = 2 ] || { echo "FAIL [approve-role]: the Broker and the UI, and nothing else, need the token"; fail=1; }
  grep -A1 'name: COMPLIANCE_SELF_APPROVAL' <<<"$OUT" | grep -q '"true"' || { echo "FAIL [approve-role]: selfApproval does not reach the Broker"; fail=1; }
  grep -A1 'name: COMPLIANCE_EXCEPTION_MAX_DAYS' <<<"$OUT" | grep -q '"90"' || { echo "FAIL [approve-role]: maxExceptionDays does not reach the Broker"; fail=1; }
}
assert_render_fails approve-alone "nobody could ask" "${FU_ON[@]}" --set 'frontend.roles.rules[0].approveExceptions=true'
assert_render_fails approve-old-broker "nothing to approve" "${FU_ON[@]}" --set 'frontend.roles.rules[0].approveExceptions=true,broker.image.tag=1.20.1'
render edit-roles-off "${FU_ON[@]}" && assert_absent edit-roles-off "_ROLES$\|ROLES_TOKEN"
render edit-roles "${FU_ON[@]}" --set 'frontend.roles.rules[0].editRoles=true' && {
  assert_has edit-roles 'name: BROKER_TOKEN_ROLES'
  assert_has edit-roles 'name: BROKER_ROLES_TOKEN'
  [ "$(grep -c '^ *key: roles$' <<<"$OUT")" = 2 ] || { echo "FAIL [edit-roles]: only the Broker and the UI get that token"; fail=1; }
}
assert_render_fails edit-roles-namespaces "decides about everything" "${FU_ON[@]}" --set 'frontend.roles.rules[0].editRoles=true,frontend.roles.rules[0].namespaces={shop}'
render scim-off "${FU_ON[@]}" && assert_absent scim-off "SCIM"
render scim "${FU_ON[@]}" --set 'frontend.roles.scim.enabled=true' && {
  assert_has scim 'name: BROKER_TOKEN_SCIM'
  assert_has scim 'name: BROKER_SCIM_TOKEN'
  [ "$(grep -c '^ *key: scim$' <<<"$OUT")" = 2 ] || { echo "FAIL [scim]: only the Broker and the UI get that token"; fail=1; }
}
render scim-route "${FU_ON[@]}" --set 'frontend.roles.scim.enabled=true,frontend.sso.enabled=true,frontend.sso.httpRouteName=r,frontend.sso.hostnames[0]=kg.example.com,frontend.sso.parentRefs[0].name=gw' && {
  assert_has scim-route 'value: /scim/v2/'
  assert_absent scim-route 'value: /v1/'
}
assert_render_fails scim-no-roles "requires frontend.roles.enabled" --set 'frontend.roles.scim.enabled=true'
assert_render_fails scim-shared "mode=scoped" "${FU_ON[@]}" --set 'frontend.roles.scim.enabled=true,broker.auth.mode=shared'
assert_render_fails scim-old-ui "would keep access" "${FU_ON[@]}" --set 'frontend.roles.scim.enabled=true,frontend.image.tag=1.21.1'
assert_render_fails edit-roles-old-broker "cannot keep roles" "${FU_ON[@]}" --set 'frontend.roles.rules[0].editRoles=true,broker.image.tag=1.20.1'
assert_render_fails follow-ups-old-broker "have no follow-ups" "${FU_ON[@]}" --set 'frontend.roles.rules[0].followUps=true,broker.image.tag=1.20.1'
# Mail: the password from its Secret, and no use of mail without a server.
MAIL=(--set broker.image.tag=99.0.0,broker.email.host=mail.example.com,broker.email.from=kg@example.com)
REPORT=(--set 'broker.reports[0].name=weekly,broker.reports[0].every=week,broker.reports[0].to[0]=a@example.com')
MAIL_ROUTE=(--set 'broker.image.tag=99.0.0,broker.alerts.enabled=true,broker.alerts.routes[0].name=team,broker.alerts.routes[0].format=email')
render reports "${MAIL[@]}" "${REPORT[@]}" --set broker.email.existingSecret=kguardian-email && {
  assert_has reports 'name: SMTP_PASSWORD'
  assert_has reports 'name: kguardian-email'
  assert_has reports 'name: REPORTS'
}
render mail-unused "${MAIL[@]}" && assert_absent mail-unused 'name: SMTP_'
render mail-route "${MAIL[@]}" "${MAIL_ROUTE[@]}" --set 'broker.alerts.routes[0].to[0]=a@example.com' && {
  grep -A1 'name: ALERT_ROUTES' <<<"$OUT" | grep -q 'to.*a@example.com' || { echo "FAIL [mail-route]: the Broker is not told who gets it"; fail=1; }
  assert_absent mail-route 'name: ALERT_ROUTE_0_URL'
}
assert_render_fails reports-no-server "broker.email.host" "${REPORT[@]}"
assert_render_fails mail-route-no-server "broker.email.host" "${MAIL_ROUTE[@]}" --set 'broker.alerts.routes[0].to[0]=a@example.com'
assert_render_fails mail-route-nobody "to" "${MAIL[@]}" "${MAIL_ROUTE[@]}"
assert_render_fails mail-plain-password "unencrypted" "${MAIL[@]}" "${REPORT[@]}" --set broker.email.existingSecret=kguardian-email,broker.email.tls=none
assert_render_fails mail-old-broker "send no mail" "${MAIL[@]}" "${REPORT[@]}" --set broker.image.tag=1.20.1
# Jira: the token from its Secret, and only when someone can use it.
JIRA=("${FU_ON[@]}" --set 'broker.jira.url=https://x.atlassian.net,broker.jira.project=SEC,frontend.roles.rules[0].followUps=true')
render jira "${JIRA[@]}" --set 'broker.jira.existingSecret=kguardian-jira,broker.jira.labels={kguardian,security},broker.alerts.uiUrl=https://ui.example' && {
  assert_has jira 'name: JIRA_TOKEN'
  assert_has jira 'value: "kguardian,security"'
  assert_has jira 'name: ALERT_UI_URL'
}
render jira-off "${FU_ON[@]}" && assert_absent jira-off 'JIRA_'
assert_render_fails jira-no-secret "broker.jira.existingSecret" "${JIRA[@]}"
assert_render_fails jira-nobody "nobody could create" "${JIRA[@]}" --set 'broker.jira.existingSecret=x,frontend.roles.rules[0].followUps=false'
assert_render_fails follow-ups-shared "mode=scoped" "${FU_ON[@]}" --set 'frontend.roles.rules[0].followUps=true,broker.auth.mode=shared'
assert_render_fails follow-ups-text "must be true or false" "${FU_ON[@]}" --set-string 'frontend.roles.rules[0].followUps=true'
assert_render_fails follow-ups-cluster "followUps are set in" "${FU_ON[@]}" --set 'frontend.clusters[0].id=lab,frontend.clusters[0].name=Lab,frontend.clusters[0].url=https://lab.example,frontend.roles.rules[0].followUps=true,frontend.roles.rules[0].clusters={lab}'
assert_render_fails api-keys-no-log "requires broker.accessLog.enabled=true" --set broker.auth.enabled=true,broker.auth.existingSecret=kg-auth,broker.apiKeys.enabled=true
assert_render_fails api-keys-old-broker "have no API keys" "${KEYS_ON[@]}" --set broker.image.tag=1.20.1
assert_render_fails api-keys-old-ui "have no /v1" "${KEYS_ON[@]}" --set frontend.image.tag=1.21.1
assert_render_fails api-keys-role-off "needs broker.apiKeys.enabled=true" "${AL_ON[@]}" "${ROLES_ON[@]}" "${ROLE_A[@]}" --set 'frontend.roles.rules[0].apiKeys=true'
assert_render_fails api-keys-role-namespaces "can read the whole cluster" "${KEYS_ON[@]}" "${ROLES_ON[@]}" "${ROLE_A[@]}" --set 'frontend.roles.rules[0].apiKeys=true,frontend.roles.rules[0].namespaces={shop}'
assert_render_fails api-keys-role-cluster "apiKeys are those of" "${KEYS_ON[@]}" "${ROLES_ON[@]}" "${ROLE_A[@]}" --set 'frontend.clusters[0].id=lab,frontend.clusters[0].name=Lab,frontend.clusters[0].url=https://lab.example,frontend.roles.rules[0].apiKeys=true,frontend.roles.rules[0].clusters={lab}'
assert_render_fails roles-string-bool "must be true or false" "${ROLES_ON[@]}" --set 'frontend.roles.rules[0].name=a' --set-string 'frontend.roles.rules[0].everyone=false'
# The exec guard can refuse programs: off unless asked for, and a typo must not
# pass as either.
render exec-guard-off && assert_absent exec-guard-off EXEC_GUARD
render exec-guard-off-bool --set controller.execGuard.mode=false && assert_absent exec-guard-off-bool EXEC_GUARD
render exec-guard-on --set controller.execGuard.mode=audit --set 'controller.execGuard.namespaces={a,b}' && {
  [ "$(env_value EXEC_GUARD) $(env_value EXEC_GUARD_NAMESPACES)" = '"audit" "a,b"' ] || \
    { echo "FAIL [exec-guard-on]: EXEC_GUARD or EXEC_GUARD_NAMESPACES"; fail=1; }
}
assert_render_fails exec-guard-bad-mode "controller.execGuard.mode must be one of off, audit, block" \
  --set controller.execGuard.mode=enforce
render file-changes-off && assert_absent file-changes-off FILE_CHANGES
render file-changes-on --set controller.fileChanges.enabled=true --set 'controller.fileChanges.namespaces={a,b}' \
  --set 'controller.fileChanges.paths={/app/config,/home/*/.kube}' && {
  [ "$(env_value FILE_CHANGES) $(env_value FILE_CHANGES_NAMESPACES) $(env_value FILE_CHANGES_PATHS)" = \
    '"on" "a,b" "/app/config,/home/*/.kube"' ] || \
    { echo "FAIL [file-changes-on]: FILE_CHANGES, FILE_CHANGES_NAMESPACES or FILE_CHANGES_PATHS"; fail=1; }
}
assert_render_fails file-changes-bad-path "must start with / and have no comma" \
  --set controller.fileChanges.enabled=true --set 'controller.fileChanges.paths={app/config}'
render dns-names-off && assert_absent dns-names-off DNS_NAMES
render dns-names-on --set controller.dnsNames.enabled=true --set 'controller.dnsNames.namespaces={a,b}' \
  --set global.clusterDomain=k8s.corp && {
  [ "$(env_value DNS_NAMES) $(env_value DNS_NAMES_NAMESPACES) $(env_value DNS_NAMES_CLUSTER_DOMAIN)" = '"on" "a,b" "k8s.corp"' ] || \
    { echo "FAIL [dns-names-on]: DNS_NAMES, DNS_NAMES_NAMESPACES or DNS_NAMES_CLUSTER_DOMAIN"; fail=1; }
}
assert_render_fails "runtime-inventory-bad-mode" "controller.runtimeInventory.mode must be one of off, exec, full" \
  --set controller.runtimeInventory.mode=on

# ---------------------------------------------------------------------------
# Seccomp distribution live-node window. A node posts its node-status once
# per distribution pass, so `broker.seccomp.nodeStatusStaleSeconds` under
# three passes reads a healthy fleet as stale and every SeccompProfile as
# Pending; the chart refuses that at template time, where both values are
# known. The interval falls back to the controller default (30) when unset,
# 0 disables the window and with it the check, and a fleet without
# distribution posts nothing, so nothing is checked either.
# ---------------------------------------------------------------------------
broker_env_value() { workload Deployment kguardian-broker | grep -A1 -- "- name: $1\$" | sed -n 's/^ *value: //p' | head -1; }
STALE_RULE="must be at least 3x seccomp.distributeIntervalSeconds"
render "seccomp-stale-window-default" --set seccomp.distribute=true && {
  [ "$(broker_env_value SECCOMP_NODE_STATUS_STALE_SECS)" = '"900"' ] || \
    { echo "FAIL [seccomp-stale-window-default]: expected the 900 default rendered as SECCOMP_NODE_STATUS_STALE_SECS"; fail=1; }
}
# The boundary: 900 is exactly three 300 s passes, the cadence large
# clusters run, and it renders.
render "seccomp-stale-window-three-passes" --set seccomp.distribute=true \
  --set seccomp.distributeIntervalSeconds=300
# A string interval (an old values file quoting it) is read as a number.
render "seccomp-stale-window-string-interval" --set seccomp.distribute=true \
  --set-string seccomp.distributeIntervalSeconds=300
assert_render_fails "seccomp-stale-window-under-three-passes" "$STALE_RULE" \
  --set seccomp.distribute=true --set seccomp.distributeIntervalSeconds=301
assert_render_fails "seccomp-stale-window-lowered" "$STALE_RULE" \
  --set seccomp.distribute=true --set seccomp.distributeIntervalSeconds=300 \
  --set broker.seccomp.nodeStatusStaleSeconds=600
# The message names both values and the rule, so the fix is in the error.
assert_render_fails "seccomp-stale-window-message" "nodeStatusStaleSeconds (600) must be at least 3x seccomp.distributeIntervalSeconds (300, so 900)" \
  --set seccomp.distribute=true --set seccomp.distributeIntervalSeconds=300 \
  --set broker.seccomp.nodeStatusStaleSeconds=600
# 0 is the documented "no window": nothing to be shorter than, and it still
# reaches the Broker (hasKey, not `with`).
render "seccomp-stale-window-disabled" --set seccomp.distribute=true \
  --set seccomp.distributeIntervalSeconds=3600 --set broker.seccomp.nodeStatusStaleSeconds=0 && {
  [ "$(broker_env_value SECCOMP_NODE_STATUS_STALE_SECS)" = '"0"' ] || \
    { echo "FAIL [seccomp-stale-window-disabled]: 0 must render as SECCOMP_NODE_STATUS_STALE_SECS"; fail=1; }
}
# Without distribution no node ever posts, so the interval is not checked.
render "seccomp-stale-window-no-distribution" --set seccomp.distributeIntervalSeconds=3600

# UI host allowlist (ALLOWED_HOSTS). Set only when the chart knows the names
# users open the UI on; with none, an existing install keeps answering every
# host (the server logs a warning), so an upgrade never locks anyone out.
SVC_HOSTS="kguardian-frontend,kguardian-frontend.kg,kguardian-frontend.kg.svc,kguardian-frontend.kg.svc.cluster.local"
render "allowed-hosts-default" -n kg && assert_absent "allowed-hosts-default" "ALLOWED_HOSTS"
render "allowed-hosts-ingress" -n kg --set frontend.ingress.enabled=true \
  --set 'frontend.ingress.tls[0].secretName=kg-tls' --set 'frontend.ingress.tls[0].hosts[0]=kguardian.example.com' \
  --set 'frontend.ingress.tls[0].hosts[1]=alt.example.com' && \
  assert_has "allowed-hosts-ingress" "value: \"kguardian.example.com,alt.example.com,$SVC_HOSTS\""
render "allowed-hosts-sso" -n kg --set frontend.sso.enabled=true --set frontend.sso.httpRouteName=kg \
  --set 'frontend.sso.hostnames[0]=kg.example.com' --set 'frontend.sso.parentRefs[0].name=gw' && \
  assert_has "allowed-hosts-sso" "value: \"kg.example.com,$SVC_HOSTS\""
render "allowed-hosts-extra" -n kg --set 'frontend.allowedHosts[0]=*.corp.example.com' && \
  assert_has "allowed-hosts-extra" "value: \"\*.corp.example.com,$SVC_HOSTS\""
# A catch-all ingress rule (empty host) answers every name, so its TLS hosts
# alone must not lock the UI down to them.
# (--set-json: `--set hosts[0].host=` drops the rule instead of emptying the host.)
CATCH_ALL=(--set frontend.ingress.enabled=true
  --set-json 'frontend.ingress.hosts=[{"host":"","paths":[{"path":"/","pathType":"Prefix"}]}]'
  --set 'frontend.ingress.tls[0].secretName=kg-tls' --set 'frontend.ingress.tls[0].hosts[0]=a.example.com')
render "allowed-hosts-catch-all-ingress" -n kg "${CATCH_ALL[@]}" && {
  assert_has    "allowed-hosts-catch-all-ingress" 'host: ""'
  assert_absent "allowed-hosts-catch-all-ingress" "ALLOWED_HOSTS"
}
# A rule with no host key at all is a catch-all too.
render "allowed-hosts-hostless-ingress" -n kg --set frontend.ingress.enabled=true \
  --set-json 'frontend.ingress.hosts=[{"paths":[{"path":"/","pathType":"Prefix"}]}]' && \
  assert_absent "allowed-hosts-hostless-ingress" "ALLOWED_HOSTS"
# ...unless the operator lists names explicitly.
render "allowed-hosts-catch-all-ingress-explicit" -n kg "${CATCH_ALL[@]}" --set 'frontend.allowedHosts[0]=b.example.com' && \
  assert_has "allowed-hosts-catch-all-ingress-explicit" "value: \"a.example.com,b.example.com,$SVC_HOSTS\""
# The same for an empty SSO hostname.
render "allowed-hosts-catch-all-sso" -n kg --set frontend.sso.enabled=true --set frontend.sso.httpRouteName=kg \
  --set-json 'frontend.sso.hostnames=["kg.example.com",""]' --set 'frontend.sso.parentRefs[0].name=gw' && \
  assert_absent "allowed-hosts-catch-all-sso" "ALLOWED_HOSTS"
# A comma-separated string works (--set frontend.allowedHosts=a,b needs escaping; a quoted string is the common form).
render "allowed-hosts-string" -n kg --set-string 'frontend.allowedHosts=foo.example.com\, bar.example.com' && \
  assert_has "allowed-hosts-string" "value: \"foo.example.com,bar.example.com,$SVC_HOSTS\""
render "allowed-hosts-single-string" -n kg --set 'frontend.allowedHosts=foo.example.com' && \
  assert_has "allowed-hosts-single-string" "value: \"foo.example.com,$SVC_HOSTS\""
assert_render_fails "allowed-hosts-map" "frontend.allowedHosts must be a list" -n kg --set 'frontend.allowedHosts.a=b'
# The full in-cluster name follows global.clusterDomain.
render "allowed-hosts-cluster-domain" -n kg --set 'frontend.allowedHosts[0]=x.example.com' --set global.clusterDomain=corp.internal && \
  assert_has "allowed-hosts-cluster-domain" "kguardian-frontend.kg.svc.corp.internal\""
# The UI container runs read-only, with writable /tmp and the .vite-temp
# directory older frontend images bundle their config into at startup.
if dep="$(helm template compat "$CHART" -n kg -s templates/frontend/deployment.yaml 2>/dev/null)"; then
  grep -q "readOnlyRootFilesystem: true" <<<"$dep" || \
    { echo "FAIL [frontend-read-only]: frontend root filesystem must be read-only"; fail=1; }
  for path in /tmp /app/node_modules/.vite-temp; do
    grep -q "mountPath: $path$" <<<"$dep" || \
      { echo "FAIL [frontend-read-only]: expected a writable mount at $path"; fail=1; }
  done
  [ "$(grep -c 'emptyDir:' <<<"$dep")" = 2 ] || \
    { echo "FAIL [frontend-read-only]: expected two emptyDir volumes"; fail=1; }
else
  echo "FAIL [frontend-read-only]: frontend Deployment did not render"; fail=1
fi
# NOTES prints the same list the Deployment gets (one helper feeds both), or
# says the check is off and how to turn it on.
if notes="$(helm install compat "$CHART" -n kg --dry-run=client --set 'frontend.allowedHosts[0]=x.example.com' 2>/dev/null)"; then
  grep -q "UI answers only these host names" <<<"$notes" && \
    grep -q "  x.example.com, kguardian-frontend, kguardian-frontend.kg," <<<"$notes" || \
    { echo "FAIL [allowed-hosts-notes]: NOTES must print the effective host list"; fail=1; }
else
  echo "FAIL [allowed-hosts-notes]: dry-run install failed"; fail=1
fi
if notes="$(helm install compat "$CHART" -n kg --dry-run=client 2>/dev/null)"; then
  grep -q "UI host check: OFF" <<<"$notes" && grep -q "frontend.allowedHosts={" <<<"$notes" || \
    { echo "FAIL [allowed-hosts-notes-off]: NOTES must say the UI answers any host and how to restrict it"; fail=1; }
else
  echo "FAIL [allowed-hosts-notes-off]: dry-run install failed"; fail=1
fi

# 15. Broker leader election. On by default at any replica count: a Role
# limited to the broker's own Lease in the namespace it runs in, the downward
# API identity, and a token mounted only for it (the pod keeps
# automountServiceAccountToken: false).
for replicas in 1 3; do
  label="leader-election-replicas-$replicas"
  render "$label" -n kg --set broker.replicaCount=$replicas && {
    assert_has "$label" "kind: Role$"
    assert_has "$label" "name: compat-kguardian-broker-leader-election"
    assert_has "$label" 'resourceNames: \["compat-kguardian-broker-leader"\]'
    assert_has "$label" "value: \"compat-kguardian-broker-leader\""
    assert_has "$label" "fieldPath: metadata.name"
    assert_has "$label" "mountPath: /var/run/secrets/kubernetes.io/serviceaccount"
    assert_has "$label" "automountServiceAccountToken: false"
  }
done
if OUT="$(helm template compat "$CHART" -n kg -s templates/broker/role.yaml 2>/dev/null)"; then
  # Leases only, namespaced, never cluster-wide or list/watch/patch/delete.
  assert_absent "leader-election-rbac" "ClusterRole"
  assert_absent "leader-election-rbac" "list\|watch\|patch\|delete"
  assert_has    "leader-election-rbac" "namespace: kg"
  [ "$(grep -c 'resources: \[leases\]' <<<"$OUT")" = 2 ] || \
    { echo "FAIL [leader-election-rbac]: expected exactly two leases rules"; fail=1; }
  grep -A1 'resourceNames:' <<<"$OUT" | grep -q 'verbs: \[get, update\]' || \
    { echo "FAIL [leader-election-rbac]: get/update must be pinned to the Lease name"; fail=1; }
else
  echo "FAIL [leader-election-rbac]: Role did not render"; fail=1
fi
# Off: no Role, no token, and the broker is told election is off.
# namespace.name moves the broker, and its Role has to go with it: without it
# the broker never leads, and retention and the other background jobs stop.
render "leader-election-namespace" -n kg --set namespace.name=other && {
  for kind in Role RoleBinding; do
    ns="$(awk -v k="$kind" '/^---/{on=0} $0=="kind: " k{on=1} on&&/broker-leader-election$/{hit=1} on&&hit&&/^  namespace:/{print $2; exit}' <<<"$OUT")"
    [ "$ns" = other ] || { echo "FAIL [leader-election-namespace]: $kind is in '$ns', the broker is in other"; fail=1; }
  done
  assert_absent "leader-election-namespace" "namespace: kg$"
}

render "leader-election-off" -n kg --set broker.leaderElection.enabled=false && {
  assert_absent "leader-election-off" "broker-leader-election"
  assert_absent "leader-election-off" "kube-api-access"
  assert_absent "leader-election-off" "LEADER_ELECTION_LEASE_NAME"
  assert_has    "leader-election-off" "name: LEADER_ELECTION_ENABLED"
}
# A custom ServiceAccount name is the RoleBinding's subject.
render "leader-election-custom-sa" -n kg --set broker.serviceAccount.name=kg-broker && \
  assert_has "leader-election-custom-sa" "name: kg-broker"
# Timings reach the broker.
render "leader-election-timings" -n kg --set broker.leaderElection.leaseDurationSeconds=30 && \
  assert_has "leader-election-timings" 'value: "30"'
render "leader-election-timings-30-20-4" -n kg --set broker.leaderElection.leaseDurationSeconds=30 \
  --set broker.leaderElection.renewDeadlineSeconds=20 --set broker.leaderElection.retryPeriodSeconds=4
# Off is fine at one replica, and refused at more: every replica would run
# every background job.
render "leader-election-off-one-replica" -n kg --set broker.leaderElection.enabled=false --set broker.replicaCount=1
assert_render_fails "leader-election-off-replicas" "every broker replica would run every background job" \
  -n kg --set broker.leaderElection.enabled=false --set broker.replicaCount=2
# Timings the broker would silently replace with 15/10/2 (leader.rs
# Timings::from_secs: lease > renew > 1.2 x retry, retry > 0) are refused.
LE_ORDER="leaseDurationSeconds > renewDeadlineSeconds > 1.2 x retryPeriodSeconds"
assert_render_fails "leader-election-renew-equals-lease" "$LE_ORDER" \
  -n kg --set broker.leaderElection.renewDeadlineSeconds=15
assert_render_fails "leader-election-renew-above-lease" "$LE_ORDER" \
  -n kg --set broker.leaderElection.leaseDurationSeconds=10 --set broker.leaderElection.renewDeadlineSeconds=12
assert_render_fails "leader-election-retry-zero" "$LE_ORDER" \
  -n kg --set broker.leaderElection.retryPeriodSeconds=0
# 1.2 x 5 = 6: renew must be strictly above it.
assert_render_fails "leader-election-retry-jitter" "$LE_ORDER" \
  -n kg --set broker.leaderElection.renewDeadlineSeconds=6 --set broker.leaderElection.retryPeriodSeconds=5
render "leader-election-retry-jitter-edge" -n kg --set broker.leaderElection.renewDeadlineSeconds=7 \
  --set broker.leaderElection.retryPeriodSeconds=5
assert_render_fails "leader-election-not-a-number" "must be a whole number of seconds" \
  -n kg --set-string broker.leaderElection.leaseDurationSeconds=15s
# Timings are not checked when election is off (the broker never reads them).
render "leader-election-off-bad-timings" -n kg --set broker.leaderElection.enabled=false \
  --set broker.leaderElection.retryPeriodSeconds=0

# 16. Database connections vs broker pools. Every broker pod of a rolling
# update (replicaCount + 25% surge, rounded up) may hold a full pool, plus 13
# for other clients. The bundled database keeps the image default (100) while
# that fits, and is raised to it (rounded up to 10) once it does not.
render "db-conns-default" && assert_absent "db-conns-default" "max_connections"
render "db-conns-replicas-3" --set broker.replicaCount=3 && \
  assert_has "db-conns-replicas-3" 'max_connections=150'
# The pool the broker really uses: dbPoolMaxSize raised to inflightPermits + 8.
render "db-conns-permit-floor" --set broker.replicaCount=10 --set broker.dbPoolMaxSize=16 && \
  assert_has "db-conns-permit-floor" 'max_connections=330'
render "db-conns-explicit" --set database.maxConnections=300 && \
  assert_has "db-conns-explicit" 'max_connections=300'
assert_render_fails "db-conns-explicit-too-low" "database.maxConnections=50 is below" \
  --set broker.replicaCount=3 --set database.maxConnections=50
# Raised: NOTES says the database pod restarts once to apply it; not at 1.
if notes="$(helm install compat "$CHART" --dry-run=client --set broker.replicaCount=3 2>/dev/null)"; then
  grep -q "database pod" <<<"$notes" || \
    { echo "FAIL [db-conns-restart-notes]: NOTES must warn of the one database restart"; fail=1; }
else
  echo "FAIL [db-conns-restart-notes]: dry-run install failed"; fail=1
fi
if notes="$(helm install compat "$CHART" --dry-run=client 2>/dev/null)"; then
  grep -q "^max_connections" <<<"$notes" && \
    { echo "FAIL [db-conns-default-notes]: no max_connections note at replicaCount 1"; fail=1; }
fi
# External database: nothing to size, but NOTES states the requirement.
render "db-conns-external" --set database.enabled=false --set database.external.host=db.example.com \
  --set database.existingSecret=kg-db --set broker.replicaCount=3 && \
  assert_absent "db-conns-external" "max_connections="
if notes="$(helm install compat "$CHART" --dry-run=client --set database.enabled=false \
    --set database.external.host=db.example.com --set database.existingSecret=kg-db \
    --set broker.replicaCount=3 2>/dev/null)"; then
  grep -q "max_connections must be at least 141" <<<"$notes" || \
    { echo "FAIL [db-conns-external-notes]: NOTES must state the required max_connections"; fail=1; }
else
  echo "FAIL [db-conns-external-notes]: dry-run install failed"; fail=1
fi

# 17. Node catalog (nodeCatalog). Off by default, and off must be byte-for-
# byte what the chart rendered before the block existed: no knob under
# nodeCatalog, and not broker.auth.keys.catalog, may reach the output while
# it is off. A values file without the block (nodeCatalog=null) is the
# pre-feature values. The DB password is fixed so the renders can be
# compared (it is random otherwise).
nc_cmp() { # nc_cmp <label> <helm-args...>: every variant renders the same bytes
  local label="$1"; shift
  local base variant
  base="$(helm template compat "$CHART" --set database.password=cmp "$@" 2>&1)" || \
    { echo "FAIL [$label]: base did not render"; fail=1; return; }
  grep -qE 'NODE_CATALOG|NODE_SBOM|GRYPE_NODE_GROUP|BROKER_TOKEN_CATALOG|cataloger|catalog-(socket|tmp|no-token)|node-catalog' <<<"$base" && \
    { echo "FAIL [$label]: node catalog output while nodeCatalog is off"; fail=1; }
  for v in "--set nodeCatalog=null" \
           "--set nodeCatalog.enabled=false --set nodeCatalog.epoch=5 --set nodeCatalog.maxEpoch=9 --set nodeCatalog.grants=false --set nodeCatalog.retentionDays=0 --set nodeCatalog.worker.image.tag=v9.9.9 --set nodeCatalog.worker.tmpLimit=64Mi --set nodeCatalog.readOnlyClone=true" \
           "--set broker.auth.keys.catalog=node-sbom" \
           "--set supplychain.sources.node=null --set supplychain.grype.nodeGroupMaxWait=null" \
           "--set supplychain.sources.node.interval=1m --set supplychain.grype.nodeGroupMaxWait=5m"; do
    # shellcheck disable=SC2086 # $v is a list of flags
    variant="$(helm template compat "$CHART" --set database.password=cmp "$@" $v 2>&1)" || \
      { echo "FAIL [$label]: did not render with $v"; fail=1; continue; }
    [ "$variant" = "$base" ] || { echo "FAIL [$label]: output changed with $v while nodeCatalog is off"; fail=1; }
  done
}
nc_cmp "node-catalog-off-defaults"
nc_cmp "node-catalog-off-auth" --set broker.auth.enabled=true --set broker.auth.existingSecret=kg \
  --set broker.metrics.prometheusRule.enabled=true --set supplychain.enabled=true \
  --set supplychain.grype.enabled=true

NC_ON=(--set broker.auth.enabled=true --set broker.auth.existingSecret=kg --set nodeCatalog.enabled=true)
# container <name> — the named container's spec from the Controller DaemonSet.
container() {
  workload DaemonSet kguardian-controller | awk -v c="        - name: $1" '
    $0 == c { on = 1; print; next }
    on && (/^        - name: / || /^      [a-z]/) { exit }
    on { print }'
}
render "node-catalog-on" "${NC_ON[@]}" && {
  ctl="$(container controller)"
  cat_c="$(container cataloger)"
  broker_doc="$(workload Deployment kguardian-broker)"
  [ -n "$cat_c" ] || { echo "FAIL [node-catalog-on]: no cataloger container"; fail=1; }
  grep -A1 'name: NODE_CATALOG$' <<<"$ctl" | grep -q 'value: "on"' || \
    { echo "FAIL [node-catalog-on]: controller lacks NODE_CATALOG=on"; fail=1; }
  grep -A5 'name: BROKER_TOKEN_CATALOG' <<<"$ctl" | tr -d ' ' | tr '\n' ' ' | \
    grep -q 'name:kg key:catalog optional:true' || \
    { echo "FAIL [node-catalog-on]: controller BROKER_TOKEN_CATALOG must be optional key catalog"; fail=1; }
  grep -A1 'name: NODE_CATALOG_EPOCH' <<<"$ctl" | grep -q 'value: "2"' || \
    { echo "FAIL [node-catalog-on]: controller NODE_CATALOG_EPOCH must default to 2"; fail=1; }
  grep -A3 'name: POD_UID' <<<"$ctl" | grep -q 'fieldPath: metadata.uid' || \
    { echo "FAIL [node-catalog-on]: controller POD_UID must come from metadata.uid"; fail=1; }
  grep -q 'name: catalog-socket' <<<"$ctl" || \
    { echo "FAIL [node-catalog-on]: controller must mount the socket emptyDir"; fail=1; }
  # The token shadow is the worker's alone: the Controller needs its token.
  grep -q 'catalog-no-token' <<<"$ctl" && \
    { echo "FAIL [node-catalog-on]: the controller must keep its service-account token"; fail=1; }
  for want in 'runAsUser: 0' 'runAsNonRoot: false' 'allowPrivilegeEscalation: false' \
              'readOnlyRootFilesystem: true' '- DAC_READ_SEARCH' '- SETUID' '- SETGID' \
              'type: RuntimeDefault' 'type: container_t' 'level: s0-s0:c0.c1023' \
              'image: "ghcr.io/kguardian-dev/kguardian/cataloger:v' 'name: CATALOG_MEMORY_LIMIT' \
              'mountPath: /var/run/secrets/kubernetes.io/serviceaccount' 'mountPath: /tmp' \
              'mountPath: /run/kguardian/catalog' 'memory: 1Gi' 'kguardian-cataloger", "ping"'; do
    grep -qF -- "$want" <<<"$cat_c" || { echo "FAIL [node-catalog-on]: cataloger lacks '$want'"; fail=1; }
  done
  [ "$(grep -A3 'add:' <<<"$cat_c" | grep -c '^ *- ')" = "3" ] || \
    { echo "FAIL [node-catalog-on]: cataloger must add exactly three capabilities"; fail=1; }
  grep -qE 'BROKER_|privileged|hostPath|name: hostproc' <<<"$cat_c" && \
    { echo "FAIL [node-catalog-on]: cataloger must get no token, privilege or host mount"; fail=1; }
  grep -A3 '^      - name: catalog-tmp' <<<"$OUT" | tr -d ' ' | tr '\n' ' ' | \
    grep -q 'medium:Memory sizeLimit:"201326592"' || \
    { echo "FAIL [node-catalog-on]: /tmp must be a memory emptyDir sized to tmpLimit (192Mi)"; fail=1; }
  grep -q 'readinessProbe' <<<"$cat_c" && \
    { echo "FAIL [node-catalog-on]: the cataloger must have no readiness probe"; fail=1; }
  grep -A2 'requests:' <<<"$cat_c" | grep -q 'memory: 512Mi' || \
    { echo "FAIL [node-catalog-on]: the cataloger must request 512Mi"; fail=1; }
  for a in 'eks.amazonaws.com/skip-containers: cataloger' 'azure.workload.identity/skip-containers: cataloger'; do
    grep -qF "$a" <<<"$OUT" || { echo "FAIL [node-catalog-on]: pod lacks annotation $a"; fail=1; }
  done
  grep -A5 'name: BROKER_TOKEN_CATALOG' <<<"$broker_doc" | grep -q 'optional: true' || \
    { echo "FAIL [node-catalog-on]: broker BROKER_TOKEN_CATALOG must be optional"; fail=1; }
  for v in 'NODE_CATALOG_GRANTS' 'NODE_CATALOG_RETENTION_DAYS' 'NODE_CATALOG_MAX_EPOCH' 'NODE_CATALOG_MAX_HOLD_SECS'; do
    grep -q "name: $v" <<<"$broker_doc" || { echo "FAIL [node-catalog-on]: broker lacks $v"; fail=1; }
  done
  assert_absent "node-catalog-on" "kguardian-broker-node-catalog"
}
render "node-catalog-custom" "${NC_ON[@]}" --set broker.auth.keys.catalog=node-sbom \
  --set nodeCatalog.epoch=7 --set nodeCatalog.maxEpoch=7 --set nodeCatalog.grants=false \
  --set broker.metrics.prometheusRule.enabled=true && {
  [ "$(grep -A4 'name: BROKER_TOKEN_CATALOG' <<<"$OUT" | grep -c 'key: node-sbom')" = "2" ] || \
    { echo "FAIL [node-catalog-custom]: broker and controller must both read key node-sbom"; fail=1; }
  grep -A1 'name: NODE_CATALOG_GRANTS' <<<"$OUT" | grep -q 'value: "false"' || \
    { echo "FAIL [node-catalog-custom]: grants=false must reach the broker"; fail=1; }
  assert_has "node-catalog-custom" "kguardian-broker-node-catalog"
}
# `helm upgrade --reuse-values` from a release before nodeCatalog existed
# renders the new templates over the OLD chart's values: no nodeCatalog
# block and no broker.auth.keys.catalog, then `--set nodeCatalog.enabled=true`.
# Simulated with a copy of the chart whose values.yaml has both removed.
# Every key must fall back to the value values.yaml ships, so the workloads
# match a normal install byte for byte, the cataloger image included (Renovate
# bumps its tag in values.yaml and _helpers.tpl in one PR; checked below).
PRE="$(mktemp -d)"
trap 'rm -rf "$PRE"' EXIT
cp -R "$CHART" "$PRE/kguardian"
awk '/^nodeCatalog:/ { skip = 1; next }
     skip && /^[a-zA-Z]/ { skip = 0 }
     /^    node:$/ { sub_skip = 1; next }
     sub_skip && /^ {0,4}[a-zA-Z]/ { sub_skip = 0 }
     !skip && !sub_skip && !/^      catalog: catalog$/ && !/^    nodeGroupMaxWait:/' \
  "$CHART/values.yaml" > "$PRE/kguardian/values.yaml"
if grep -qE '^nodeCatalog:|catalog: catalog|^    node:$|nodeGroupMaxWait' "$PRE/kguardian/values.yaml"; then
  echo "FAIL [node-catalog-reuse-values]: could not strip the nodeCatalog defaults"; fail=1
fi
nc_workloads() { # nc_workloads <chart>: the Controller and Broker docs, enabled
  local out
  out="$(helm template compat "$1" "${NC_ON[@]}" --set database.password=cmp \
    --set supplychain.enabled=true --set supplychain.grype.enabled=true 2>&1)" || { echo "RENDER FAILED: $out"; return; }
  OUT="$out"
  workload DaemonSet kguardian-controller
  workload Deployment kguardian-broker
  workload Deployment kguardian-supplychain
}
helper_tag="$(sed -nE 's|.*"repository" "ghcr.io/kguardian-dev/kguardian/cataloger" "pullPolicy" "[^"]*" "tag" "([^"]+)".*|\1|p' \
  "$CHART/templates/_helpers.tpl")"
values_tag="$(awk '/^nodeCatalog:/ { nc = 1 } nc && /^[a-zA-Z]/ && !/^nodeCatalog:/ { nc = 0 }
  nc && /repository: ghcr.io\/kguardian-dev\/kguardian\/cataloger/ { img = 1 }
  nc && img && /^ *tag:/ { gsub(/[" ]|tag:/, ""); print; exit }' "$CHART/values.yaml")"
if [ -z "$helper_tag" ] || [ "$helper_tag" != "$values_tag" ]; then
  echo "FAIL [node-catalog-tag]: _helpers.tpl cataloger tag '$helper_tag' != values.yaml '$values_tag'"; fail=1
fi
want="$(nc_workloads "$CHART")"
got="$(nc_workloads "$PRE/kguardian")"
grep -q 'RENDER FAILED' <<<"$got" && { echo "FAIL [node-catalog-reuse-values]: ${got:0:300}"; fail=1; }
[ "$got" = "$want" ] || {
  echo "FAIL [node-catalog-reuse-values]: output differs from a full install:"
  diff <(echo "$want") <(echo "$got") | head -20; fail=1; }
if notes="$(helm install compat "$PRE/kguardian" --dry-run=client "${NC_ON[@]}" 2>&1)"; then
  grep -q 'need the "catalog"' <<<"$notes" || \
    { echo "FAIL [node-catalog-reuse-values]: NOTES must name the catalog key"; fail=1; }
else
  echo "FAIL [node-catalog-reuse-values]: dry-run install failed"; fail=1
fi
# Sizes as numbers (YAML reads 671088640 as a float) and in Ti reach the
# worker as bytes.
render "node-catalog-numeric-sizes" "${NC_ON[@]}" --set nodeCatalog.worker.memoryLimit=671088640 \
  --set nodeCatalog.worker.tmpLimit=201326592 && {
  grep -A1 'name: CATALOG_MEMORY_LIMIT' <<<"$OUT" | grep -q 'value: "671088640"' || \
    { echo "FAIL [node-catalog-numeric-sizes]: numeric memoryLimit must render as bytes"; fail=1; }
}
render "node-catalog-ti" "${NC_ON[@]}" --set nodeCatalog.worker.memoryLimit=1Ti \
  --set nodeCatalog.worker.resources.limits.memory=2Ti && {
  grep -A1 'name: CATALOG_MEMORY_LIMIT' <<<"$OUT" | grep -q 'value: "1099511627776"' || \
    { echo "FAIL [node-catalog-ti]: 1Ti must render as bytes"; fail=1; }
}
assert_render_fails "node-catalog-limit-milli" "the milli suffix m is not a byte count" \
  "${NC_ON[@]}" --set nodeCatalog.worker.resources.limits.memory=1000000000000m

# Supplychain node SBOM source: follows nodeCatalog.enabled unless set, and
# GRYPE_NODE_GROUP_MAX_WAIT only comes with the matcher.
SC_ON=(--set broker.auth.enabled=true --set broker.auth.existingSecret=kg --set supplychain.enabled=true)
render "node-source-follows" "${SC_ON[@]}" --set nodeCatalog.enabled=true --set supplychain.grype.enabled=true && {
  sc="$(workload Deployment kguardian-supplychain)"
  grep -A1 'name: NODE_SBOM_ENABLED' <<<"$sc" | grep -q 'value: "true"' || \
    { echo "FAIL [node-source-follows]: NODE_SBOM_ENABLED must follow nodeCatalog.enabled"; fail=1; }
  grep -A1 'name: NODE_SBOM_INTERVAL' <<<"$sc" | grep -q 'value: "5m"' || \
    { echo "FAIL [node-source-follows]: NODE_SBOM_INTERVAL must default to 5m"; fail=1; }
  grep -A1 'name: GRYPE_NODE_GROUP_MAX_WAIT' <<<"$sc" | grep -q 'value: "30m"' || \
    { echo "FAIL [node-source-follows]: GRYPE_NODE_GROUP_MAX_WAIT must default to 30m"; fail=1; }
}
render "node-source-off-override" "${SC_ON[@]}" --set nodeCatalog.enabled=true \
  --set supplychain.grype.enabled=true --set supplychain.sources.node.enabled=false && \
  assert_absent "node-source-off-override" "NODE_SBOM_ENABLED"
render "node-source-on-no-matcher" "${SC_ON[@]}" --set supplychain.sources.node.enabled=true && {
  assert_has    "node-source-on-no-matcher" "name: NODE_SBOM_ENABLED"
  assert_absent "node-source-on-no-matcher" "GRYPE_NODE_GROUP_MAX_WAIT"
}
if notes="$(helm install compat "$CHART" --dry-run=client "${SC_ON[@]}" --set supplychain.sources.node.enabled=true 2>&1)"; then
  grep -q 'Node SBOM source: ON but idle' <<<"$notes" || \
    { echo "FAIL [node-source-notes]: NOTES must say the node source needs the matcher"; fail=1; }
else
  echo "FAIL [node-source-notes]: dry-run install failed"; fail=1
fi
assert_render_fails "node-source-schema-interval" "supplychain/sources/node/interval" \
  "${SC_ON[@]}" --set-string supplychain.sources.node.interval=5
# Durations the component refuses at startup (a crash loop would also stop
# Trivy ingest) are refused at template time instead.
assert_render_fails "node-source-interval-zero" "supplychain.sources.node.interval must be a positive duration" \
  "${SC_ON[@]}" --set supplychain.sources.node.enabled=true --set supplychain.sources.node.interval=0s
assert_render_fails "node-source-max-wait-short" "supplychain.grype.nodeGroupMaxWait must be at least 1m" \
  "${SC_ON[@]}" --set supplychain.sources.node.enabled=true --set supplychain.grype.enabled=true \
  --set supplychain.grype.nodeGroupMaxWait=59s
render "node-source-durations-ok" "${SC_ON[@]}" --set supplychain.sources.node.enabled=true \
  --set supplychain.grype.enabled=true --set supplychain.sources.node.interval=1h30m \
  --set supplychain.grype.nodeGroupMaxWait=90000ms && {
  grep -A1 'name: GRYPE_NODE_GROUP_MAX_WAIT' <<<"$OUT" | grep -q 'value: "90000ms"' || \
    { echo "FAIL [node-source-durations-ok]: 90000ms is 1m30s and must render"; fail=1; }
}
# A name already in supplychain.env wins: the chart does not add its own
# (a duplicate env name is rejected by server-side apply).
render "node-source-env-override" "${SC_ON[@]}" --set supplychain.sources.node.enabled=true \
  --set supplychain.grype.enabled=true \
  --set 'supplychain.env[0].name=NODE_SBOM_INTERVAL' --set 'supplychain.env[0].value=10m' \
  --set 'supplychain.env[1].name=GRYPE_NODE_GROUP_MAX_WAIT' --set 'supplychain.env[1].value=45m' \
  --set 'supplychain.env[2].name=NODE_SBOM_ENABLED' --set-string 'supplychain.env[2].value=true' && {
  sc="$(workload Deployment kguardian-supplychain)"
  for v in NODE_SBOM_ENABLED NODE_SBOM_INTERVAL GRYPE_NODE_GROUP_MAX_WAIT; do
    [ "$(grep -c "name: $v\$" <<<"$sc")" = "1" ] || \
      { echo "FAIL [node-source-env-override]: $v must appear once (from supplychain.env)"; fail=1; }
  done
  grep -A1 'name: NODE_SBOM_INTERVAL' <<<"$sc" | grep -q 'value: 10m' || \
    { echo "FAIL [node-source-env-override]: supplychain.env's NODE_SBOM_INTERVAL must win"; fail=1; }
}

# Guards, at template time and in values.schema.json.
assert_render_fails "node-catalog-needs-auth" "nodeCatalog.enabled=true requires broker.auth.enabled=true" --set broker.auth.enabled=false \
  --set nodeCatalog.enabled=true
assert_render_fails "node-catalog-needs-scoped" "requires broker.auth.mode=scoped" \
  "${NC_ON[@]}" --set broker.auth.mode=shared
assert_render_fails "node-catalog-epoch-above-max" "nodeCatalog.epoch must be between 1 and" \
  "${NC_ON[@]}" --set nodeCatalog.epoch=11 --set nodeCatalog.maxEpoch=10
assert_render_fails "node-catalog-hold-below-timeout" "nodeCatalog.maxHoldSeconds must be" \
  "${NC_ON[@]}" --set nodeCatalog.scanTimeoutSeconds=1800 --set nodeCatalog.maxHoldSeconds=1200
assert_render_fails "node-catalog-memory" "must hold memoryLimit" \
  "${NC_ON[@]}" --set nodeCatalog.worker.resources.limits.memory=768Mi
assert_render_fails "node-catalog-schema-epoch" "nodeCatalog/epoch" \
  "${NC_ON[@]}" --set nodeCatalog.epoch=0
assert_render_fails "node-catalog-schema-quantity" "nodeCatalog/worker/memoryLimit" \
  "${NC_ON[@]}" --set nodeCatalog.worker.memoryLimit=1G
assert_render_fails "node-catalog-schema-selinux" "nodeCatalog/worker/seLinuxOptions/type" \
  "${NC_ON[@]}" --set nodeCatalog.worker.seLinuxOptions.type=spc_t
assert_render_fails "node-catalog-schema-unknown-key" "nodeCatalog" \
  --set nodeCatalog.enable=true

# 18. llm-bridge ingress NetworkPolicy (llmBridge.networkPolicy). Off by
# default, so an install that never sets it renders no policy for llm-bridge,
# with the assistant on or off.
render "llm-netpol-default-off" --set ai.enabled=true && {
  [ -z "$(workload NetworkPolicy kguardian-llm-bridge)" ] || \
    { echo "FAIL [llm-netpol-default-off]: no llm-bridge NetworkPolicy unless llmBridge.networkPolicy.enabled"; fail=1; }
  assert_absent "llm-netpol-default-off" "^kind: NetworkPolicy"
}
# 18a. On: the spec is compared whole, comments aside, so a peer, port or
# policy type nobody meant to add cannot ride along unnoticed (an extra
# `- podSelector: {}` beside the frontend would open llm-bridge to every pod
# in the namespace). It selects the llm-bridge pods, is ingress-only, and its
# one rule admits the frontend, the one in-cluster caller, on the http port.
# netpol_spec <doc>: the policy's spec with comment lines dropped.
netpol_spec() { sed -n '/^spec:/,$p' <<<"$1" | grep -v '^ *#'; }
# assert_netpol_spec <label> <doc> <expected spec>
assert_netpol_spec() {
  [ "$(netpol_spec "$2")" = "$3" ] || {
    echo "FAIL [$1]: the llm-bridge NetworkPolicy spec is not exactly the expected one:"
    # `|| true`: diff exits 1 on a difference, which under `set -e` would end
    # the run here, before the remaining checks and the summary.
    diff <(echo "$3") <(netpol_spec "$2") | head -20 || true; fail=1; }
}
LLM_NP_ON=(--set ai.enabled=true --set llmBridge.networkPolicy.enabled=true)
LLM_NP_FRONTEND_ONLY='spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: kguardian-llm-bridge
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: kguardian-frontend
      ports:
        - port: http
          protocol: TCP'
render "llm-netpol-on" "${LLM_NP_ON[@]}" && {
  np="$(workload NetworkPolicy kguardian-llm-bridge)"
  [ -n "$np" ] || { echo "FAIL [llm-netpol-on]: llm-bridge NetworkPolicy did not render"; fail=1; }
  assert_netpol_spec "llm-netpol-on" "$np" "$LLM_NP_FRONTEND_ONLY"
  # The policy must land where the Deployment does: both carry the same
  # namespace, the one kguardian.namespace resolves to.
  np_ns="$(grep -m1 '^  namespace:' <<<"$np")"
  dep_ns="$(workload Deployment kguardian-llm-bridge | grep -m1 '^  namespace:')"
  if [ -z "$np_ns" ] || [ "$np_ns" != "$dep_ns" ]; then
    echo "FAIL [llm-netpol-on]: the policy and the llm-bridge Deployment must share the release namespace"; fail=1
  fi
}
# 18b. allowFrom peers (an ingress controller, a scraper) are a second rule on
# the same port, passed through as written, and the only addition.
render "llm-netpol-allow-from" "${LLM_NP_ON[@]}" --set-json \
  'llmBridge.networkPolicy.allowFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"ingress-nginx"}},"podSelector":{"matchLabels":{"app.kubernetes.io/name":"ingress-nginx"}}}]' && {
  assert_netpol_spec "llm-netpol-allow-from" "$(workload NetworkPolicy kguardian-llm-bridge)" "$LLM_NP_FRONTEND_ONLY
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ingress-nginx
          podSelector:
            matchLabels:
              app.kubernetes.io/name: ingress-nginx
      ports:
        - port: http
          protocol: TCP"
}
# 18c. Inert while the assistant is off (no llm-bridge to protect), and it
# leaves the broker's own policy alone when both are on.
render "llm-netpol-without-assistant" --set llmBridge.networkPolicy.enabled=true && {
  assert_deploys "llm-netpol-without-assistant" 4
  assert_absent  "llm-netpol-without-assistant" "^kind: NetworkPolicy"
}
render "llm-netpol-with-broker-netpol" "${LLM_NP_ON[@]}" --set broker.networkPolicy.enabled=true \
  --set 'broker.networkPolicy.allowedNodeCIDRs={10.0.0.0/16}' && {
  [ "$(grep -c '^kind: NetworkPolicy' <<<"$OUT")" = "2" ] || \
    { echo "FAIL [llm-netpol-with-broker-netpol]: expected the broker and llm-bridge policies"; fail=1; }
  workload NetworkPolicy kguardian-broker | grep -q 'app.kubernetes.io/name: kguardian-llm-bridge' || \
    { echo "FAIL [llm-netpol-with-broker-netpol]: the broker policy must still admit llm-bridge"; fail=1; }
}
# 18d. `helm upgrade --reuse-values` from a release before
# llmBridge.networkPolicy existed renders the new templates over values with
# no such block. Simulated, as for nodeCatalog above, with a copy of the chart
# whose values.yaml has it removed: the assistant must render as it does from
# the full chart, NOTES must render, and the policy can still be turned on.
mkdir -p "$PRE/llm-netpol"
cp -R "$CHART" "$PRE/llm-netpol/kguardian"
awk '/^llmBridge:/ { lb = 1 }
     lb && /^[a-zA-Z]/ && !/^llmBridge:/ { lb = 0 }
     lb && /^  networkPolicy:$/ { skip = 1; next }
     skip && /^  [a-zA-Z]/ { skip = 0 }
     !skip' "$CHART/values.yaml" > "$PRE/llm-netpol/kguardian/values.yaml"
if awk '/^llmBridge:/ { lb = 1; next } lb && /^[a-zA-Z]/ { lb = 0 } lb' "$PRE/llm-netpol/kguardian/values.yaml" \
  | grep -qE '^  networkPolicy:|^    allowFrom:'; then
  echo "FAIL [llm-netpol-reuse-values]: could not strip the llmBridge.networkPolicy defaults"; fail=1
fi
want="$(helm template compat "$CHART" --set ai.enabled=true --set database.password=cmp 2>&1)"
got="$(helm template compat "$PRE/llm-netpol/kguardian" --set ai.enabled=true --set database.password=cmp 2>&1)" || \
  { echo "FAIL [llm-netpol-reuse-values]: render failed: ${got:0:300}"; fail=1; }
[ "$got" = "$want" ] || {
  echo "FAIL [llm-netpol-reuse-values]: output differs from a full install:"
  # `|| true`, as in assert_netpol_spec: without it diff's exit status (or
  # 141 when head closes the pipe) ends the run before the summary.
  diff <(echo "$want") <(echo "$got") | head -20 || true; fail=1; }
if notes="$(helm install compat "$PRE/llm-netpol/kguardian" --dry-run=client --set ai.enabled=true 2>&1)"; then
  grep -q "Ingress: no chart NetworkPolicy" <<<"$notes" || \
    { echo "FAIL [llm-netpol-reuse-values]: NOTES must say llm-bridge has no chart NetworkPolicy"; fail=1; }
else
  echo "FAIL [llm-netpol-reuse-values]: dry-run install failed: ${notes:0:300}"; fail=1
fi
if OUT="$(helm template compat "$PRE/llm-netpol/kguardian" "${LLM_NP_ON[@]}" 2>&1)"; then
  assert_netpol_spec "llm-netpol-reuse-values" "$(workload NetworkPolicy kguardian-llm-bridge)" "$LLM_NP_FRONTEND_ONLY"
else
  echo "FAIL [llm-netpol-reuse-values]: render with the policy on failed: ${OUT:0:300}"; fail=1
fi
# 18e. NOTES names the policy when it is on and says it is not airtight (the
# pod's own node is always admitted), and how to get it when it is off.
if notes="$(helm install compat "$CHART" --dry-run=client "${LLM_NP_ON[@]}" 2>/dev/null)"; then
  grep -q 'Ingress: NetworkPolicy "kguardian-llm-bridge" admits the UI pods\.$' <<<"$notes" || \
    { echo "FAIL [llm-netpol-notes-on]: NOTES must name the llm-bridge NetworkPolicy and its peers"; fail=1; }
  grep -q "It is not airtight" <<<"$notes" || \
    { echo "FAIL [llm-netpol-notes-on]: NOTES must say the policy is not airtight"; fail=1; }
  if grep -q "admits only" <<<"$notes"; then
    echo "FAIL [llm-netpol-notes-on]: NOTES must not claim the policy admits only the UI pods"; fail=1
  fi
else
  echo "FAIL [llm-netpol-notes-on]: dry-run install failed"; fail=1
fi
if notes="$(helm install compat "$CHART" --dry-run=client --set ai.enabled=true 2>/dev/null)"; then
  grep -q "llmBridge.networkPolicy.enabled=true" <<<"$notes" || \
    { echo "FAIL [llm-netpol-notes-off]: NOTES must say how to restrict llm-bridge ingress"; fail=1; }
  if grep -q "admit only" <<<"$notes"; then
    echo "FAIL [llm-netpol-notes-off]: NOTES must not promise the policy admits only the UI pods"; fail=1
  fi
else
  echo "FAIL [llm-netpol-notes-off]: dry-run install failed"; fail=1
fi

# A listed peer can be an ipBlock, which is not a pod at all: the line counts
# the peers and says nothing about where they sit.
if notes="$(helm install compat "$CHART" --dry-run=client "${LLM_NP_ON[@]}" --set-json \
  'llmBridge.networkPolicy.allowFrom=[{"ipBlock":{"cidr":"192.0.2.0/24"}}]' 2>/dev/null)"; then
  grep -q 'admits the UI pods and the 1 peer(s) listed in llmBridge.networkPolicy.allowFrom\.$' <<<"$notes" || \
    { echo "FAIL [llm-netpol-notes-ipblock]: NOTES must count the allowFrom peers"; fail=1; }
  if grep -q "from the pod network" <<<"$notes"; then
    echo "FAIL [llm-netpol-notes-ipblock]: NOTES must not describe an ipBlock peer as on the pod network"; fail=1
  fi
else
  echo "FAIL [llm-netpol-notes-ipblock]: dry-run install failed"; fail=1
fi

# 18f. An unauthenticated MCP endpoint: NOTES must not tell the operator to put
# a NetworkPolicy in front of llm-bridge when the chart's is already on (it
# says who can still read /mcp instead), and with it off must name the value.
MCP_OPEN=(--set ai.enabled=true --set ai.mcp.enabled=true --set ai.mcp.auth.allowUnauthenticated=true)
if notes="$(helm install compat "$CHART" --dry-run=client "${MCP_OPEN[@]}" --set llmBridge.networkPolicy.enabled=true 2>/dev/null)"; then
  if grep -q "NetworkPolicy in front of llm-bridge" <<<"$notes"; then
    echo "FAIL [llm-netpol-notes-mcp-on]: NOTES asks for a NetworkPolicy that is already on"; fail=1
  fi
  grep -q "Every peer the llm-bridge NetworkPolicy admits" <<<"$notes" && grep -q "from /mcp without a token" <<<"$notes" || \
    { echo "FAIL [llm-netpol-notes-mcp-on]: NOTES must say who can still read /mcp without a token"; fail=1; }
else
  echo "FAIL [llm-netpol-notes-mcp-on]: dry-run install failed"; fail=1
fi
if notes="$(helm install compat "$CHART" --dry-run=client "${MCP_OPEN[@]}" 2>/dev/null)"; then
  grep -q "NetworkPolicy in front of llm-bridge (llmBridge.networkPolicy.enabled=true)" <<<"$notes" || \
    { echo "FAIL [llm-netpol-notes-mcp-off]: NOTES must name llmBridge.networkPolicy.enabled for an open /mcp"; fail=1; }
else
  echo "FAIL [llm-netpol-notes-mcp-off]: dry-run install failed"; fail=1
fi

# 19. NOTES says so when the broker API is unauthenticated, where the chart's
# tokens are when it is not, and nothing about a Secret of the user's.
auth_notes() { # <label> <what NOTES must say> [set args...]
  local notes label="$1" want="$2"; shift 2
  notes="$(helm install compat "$CHART" --dry-run=client "$@" 2>/dev/null)" || \
    { echo "FAIL [$label]: dry-run install failed"; fail=1; return; }
  if [ -z "$want" ]; then
    ! grep -q "Broker API auth:" <<<"$notes" || { echo "FAIL [$label]: NOTES must not mention broker auth"; fail=1; }
  else
    grep -q -- "$want" <<<"$notes" || { echo "FAIL [$label]: NOTES must say: $want"; fail=1; }
  fi
}
auth_notes broker-auth-notes-off "--set broker.auth.enabled=true" --set broker.auth.enabled=false
auth_notes broker-auth-notes-no-cluster "create secret generic kguardian-broker-auth"
auth_notes broker-auth-notes-own-secret "" --set broker.auth.existingSecret=kg-broker-token

# 20. `helm upgrade --reuse-values` from the last release: the new templates get
# the whole values.yaml of the old chart and none of the new one's. A setting
# that is read without a fallback then comes out as "<no value>". The cases
# above take out one block each and missed that.
REUSE="$(mktemp -d)"
cp -r "$CHART" "$REUSE/chart"
cp "$CHART/../../test/fixtures/values-1.29.2.yaml" "$REUSE/chart/values.yaml"
reuse() {
  local name="$1"; shift
  if ! OUT="$(helm template compat "$REUSE/chart" "$@" 2>&1)"; then
    echo "FAIL [reuse-$name]: the values of 1.29.2 did not render: $(grep '^Error' <<<"$OUT" | head -c 300)"
    fail=1
    return 1
  fi
  assert_absent "reuse-$name" '<no value>'
  assert_absent "reuse-$name" '<nil>'
}
SCOPED="broker.auth.enabled=true,broker.auth.mode=scoped,broker.auth.existingSecret=a"
reuse defaults && assert_deploys reuse-defaults 4
reuse auth --set "$SCOPED"
reuse ai --set ai.enabled=true,ai.provider=openai,ai.secret=k
reuse sso --set frontend.sso.enabled=true,frontend.sso.httpRouteName=ui,frontend.sso.oauth2Proxy.existingSecret=s --set 'frontend.sso.hostnames={ui.example.com}'
reuse everything --set "$SCOPED,supplychain.enabled=true,nodeCatalog.enabled=true,ai.enabled=true,ai.provider=openai,ai.secret=k,broker.networkPolicy.enabled=true,broker.replicaCount=3,database.persistence.enabled=true"
reuse external-db --set database.enabled=false,database.external.host=db.example.com
# Its images know none of the new settings, and say nothing about them.
for on in controller.execGuard.mode=block controller.connectionGuard.mode=block controller.fileChanges.enabled=true \
  controller.dnsNames.enabled=true controller.nodeChecks.enabled=true evaluator.rbacInventory.enabled=true \
  broker.accessLog.enabled=true broker.ciScans.enabled=true broker.alerts.enabled=true,broker.alerts.existingSecret=a; do
  if err="$(helm template compat "$REUSE/chart" --set "$SCOPED,$on" 2>&1)" || ! grep -q "do nothing with it" <<<"$err"; then
    echo "FAIL [reuse-old-images]: $on must be refused with the images of 1.29.2"
    fail=1
  fi
done
rm -r "$REUSE"

# 21. The bundled database. Its version check must run as the user that owns the
# data directory (mode 0700): as anyone else it takes an existing database for a
# new install. And a POSTGRES_PASSWORD that an upgrade left on the Deployment
# must not keep the image from starting.
render db-start --set database.persistence.enabled=true -s templates/database/deployment.yaml && {
  uids="$(grep -oE 'runAsUser: .*' <<<"$OUT" | sort -u | wc -l)"
  [ "$uids" = 1 ] || { echo "FAIL [db-start]: the version check and PostgreSQL run as different users"; fail=1; }
  assert_has db-start 'unset POSTGRES_PASSWORD'
}

# Admission policies: nothing by default, and a value that cannot work is
# refused. test/admission-policies.sh judges workloads with them.
AP=(--kube-version 1.34 --set admissionPolicies.enabled=true)
render admission-off --kube-version 1.34 && assert_absent admission-off "ValidatingAdmissionPolicy"
if render admission-on "${AP[@]}"; then
  [ "$(grep -c '^kind: ValidatingAdmissionPolicy$' <<<"$OUT")" = 4 ] || { echo "FAIL [admission-on]: expected 4 policies"; fail=1; }
  assert_has admission-on 'validationActions: \["Warn","Audit"\]'
  assert_has admission-on 'kguardian privileged:'
  assert_absent admission-on 'kguardian runAsNonRoot:'
  # The release namespace is always excluded.
  render admission-ns "${AP[@]}" -n sec --set-json 'admissionPolicies.excludedNamespaces=[]' && assert_has admission-ns '^ *- sec$'
fi
render admission-deny "${AP[@]}" --set admissionPolicies.action=Deny --set 'admissionPolicies.checks={runAsNonRoot}' && {
  assert_has admission-deny 'validationActions: \["Deny","Audit"\]'; assert_absent admission-deny 'kguardian privileged:'; }
# No check can judge a debug container: no policy with nothing in it.
render admission-pod-only "${AP[@]}" --set 'admissionPolicies.checks={hostPID,memoryLimit}' && assert_absent admission-pod-only 'ephemeralcontainers'
assert_render_fails admission-old-kubernetes "Kubernetes 1.30" --kube-version 1.29 --set admissionPolicies.enabled=true
assert_render_fails admission-unknown-check "unknown check" "${AP[@]}" --set 'admissionPolicies.checks={nope}'
assert_render_fails admission-action "action" "${AP[@]}" --set admissionPolicies.action=Block
# Images: its own switch, a list only the evaluator may change, and nothing
# that could hold up a deployment when the list is missing.
AI=(--kube-version 1.34 --set admissionPolicies.images.enabled=true)
render admission-images-off --kube-version 1.34 && assert_absent admission-images-off "admission-images"
if render admission-images-on "${AI[@]}"; then
  [ "$(grep -c '^kind: ValidatingAdmissionPolicy$' <<<"$OUT")" = 4 ] || { echo "FAIL [admission-images-on]: expected 4 policies"; fail=1; }
  [ "$(grep -c 'parameterNotFoundAction: Allow' <<<"$OUT")" = 4 ] || { echo "FAIL [admission-images-on]: a missing list must be allowed"; fail=1; }
  assert_has admission-images-on 'validationActions: \["Warn","Audit"\]'
  assert_has admission-images-on 'kguardian exploitedVulnerabilities:'
  assert_absent admission-images-on 'kguardian u'
  assert_has admission-images-on 'name: ADMISSION_IMAGES_CONFIGMAP'
  assert_has admission-images-on 'resourceNames: \["kguardian-admission-images"\]'
  assert_absent admission-images-on 'ADMISSION_IMAGES_CI_SCANS'
fi
render admission-images-ci "${AI[@]}" --set admissionPolicies.images.ciScans=true && assert_has admission-images-ci 'ADMISSION_IMAGES_CI_SCANS'
assert_render_fails admission-images-old-kubernetes "Kubernetes 1.30" --kube-version 1.29 --set admissionPolicies.images.enabled=true
assert_render_fails admission-images-evaluator "requires evaluator.enabled" "${AI[@]}" --set evaluator.enabled=false
assert_render_fails admission-images-check "unknown check" "${AI[@]}" --set 'admissionPolicies.images.checks={nope}'
assert_render_fails admission-images-action "action" "${AI[@]}" --set admissionPolicies.images.action=Block

# Alert routes: one Secret each, matched to the list by position.
AR=(--set broker.image.tag=99.0.0,broker.alerts.enabled=true)
AR_ONE=("${AR[@]}" --set 'broker.alerts.routes[0].name=on call,broker.alerts.routes[0].existingSecret=pd,broker.alerts.routes[0].format=pagerduty')
render alerts-plain "${AR[@]}" --set broker.alerts.existingSecret=main && {
  assert_has alerts-plain 'name: ALERT_WEBHOOK_URL'
  assert_absent alerts-plain 'ALERT_ROUTE'
  assert_absent alerts-plain 'ALERT_SEND_RESOLVED'
}
render alerts-route-only "${AR_ONE[@]}" && {
  assert_absent alerts-route-only 'ALERT_WEBHOOK_URL'
  assert_has alerts-route-only 'name: ALERT_ROUTE_0_TOKEN'
  assert_has alerts-route-only 'value: "\[{\\"format\\":\\"pagerduty\\",\\"name\\":\\"on call\\"}\]"'
}
render alerts-resolved "${AR_ONE[@]}" --set 'broker.alerts.existingSecret=main,broker.alerts.sendResolved=false,broker.alerts.routes[0].sendResolved=false' && {
  assert_has alerts-resolved 'name: ALERT_SEND_RESOLVED'
  assert_has alerts-resolved 'sendResolved\\":false'
}
assert_render_fails alerts-old-broker-resolved "broker.alerts" "${AR[@]}" --set broker.image.tag=1.20.1,broker.alerts.existingSecret=main,broker.alerts.sendResolved=true
render alerts-null-routes "${AR[@]}" --set broker.alerts.existingSecret=main,broker.alerts.routes=null
assert_render_fails alerts-shared-secret "shares the key" "${AR_ONE[@]}" --set broker.alerts.existingSecret=pd
render alerts-shared-keys "${AR_ONE[@]}" --set 'broker.alerts.existingSecret=pd,broker.alerts.routes[0].urlKey=pd-url,broker.alerts.routes[0].tokenKey=pd-key' && assert_has alerts-shared-keys 'key: pd-key'
assert_render_fails alerts-shared-token "shares the key" "${AR_ONE[@]}" --set 'broker.alerts.existingSecret=pd,broker.alerts.routes[0].urlKey=pd-url,broker.alerts.routes[0].tokenKey=token'
render alerts-dimensions "${AR_ONE[@]}" --set 'broker.alerts.routes[0].dimensions={runtime,images}' && assert_has alerts-dimensions 'dimensions\\":\[\\"runtime\\",\\"images'
assert_render_fails alerts-dimension-unknown "dimensions" "${AR_ONE[@]}" --set 'broker.alerts.routes[0].dimensions={cost}'
assert_render_fails alerts-route-pattern "namespaces" "${AR_ONE[@]}" --set 'broker.alerts.routes[0].namespaces={team-*}'
assert_render_fails alerts-no-secret "existingSecret is required" "${AR[@]}"
assert_render_fails alerts-old-broker "broker.alerts" "${AR_ONE[@]}" --set broker.image.tag=1.20.1
assert_render_fails alerts-old-broker-teams "broker.alerts" "${AR[@]}" --set broker.image.tag=1.20.1,broker.alerts.existingSecret=main,broker.alerts.format=teams
assert_render_fails alerts-route-default "routes" "${AR_ONE[@]}" --set 'broker.alerts.routes[0].name=default'
assert_render_fails alerts-route-no-secret "existingSecret" "${AR[@]}" --set 'broker.alerts.routes[0].name=a'

if [ "$fail" -ne 0 ]; then
  echo "G4 values-compatibility check FAILED"
  exit 1
fi
echo "G4 values-compatibility check passed"
