#!/usr/bin/env bash
# Tests the chart's admissionPolicies against a real API server (kubectl's
# current context, Kubernetes 1.30 or later): each check must catch its own
# mistake, on a Pod, a Deployment and a CronJob, and must leave a good
# workload alone. Creates cluster-wide policies: use a throwaway cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
LAST=$WORK/last
VERSION=$(kubectl version -o json | jq -r '.serverVersion.gitVersion')
fail=0
bad() { echo "FAIL $*"; fail=1; }

render() { # <action> [helm args]
  local action=$1; shift
  helm template kg charts/kguardian -n kguardian --kube-version "$VERSION" \
    --set admissionPolicies.enabled=true --set admissionPolicies.action="$action" "$@" \
    -s templates/admission-policies.yaml
}
ids() { grep -oE '^[a-zA-Z]+:' charts/kguardian/files/admission-checks.yaml | tr -d ':'; }
ALL=$(ids | paste -sd,)

kubectl create namespace kg-admission >/dev/null 2>&1 || true
kubectl create namespace kg-admission-off >/dev/null 2>&1 || true
kubectl create serviceaccount app -n kg-admission >/dev/null 2>&1 || true
kubectl create serviceaccount app -n kg-admission-off >/dev/null 2>&1 || true
render Warn --set "admissionPolicies.checks={$ALL}" \
  --set 'admissionPolicies.excludedNamespaces={kg-admission-off}' >"$WORK/warn.yaml"
kubectl apply -f "$WORK/warn.yaml" >/dev/null

# What every check accepts.
GOOD='{"serviceAccountName":"app","automountServiceAccountToken":false,
  "securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},
  "volumes":[{"name":"t","emptyDir":{}},{"name":"s","secret":{"secretName":"x"}}],
  "initContainers":[{"name":"init","image":"a","securityContext":{"allowPrivilegeEscalation":false,
    "readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}}}],
  "containers":[{"name":"web","image":"a","ports":[{"containerPort":80}],
    "env":[{"name":"A","value":"b"}],"livenessProbe":{"httpGet":{"port":80}},
    "resources":{"limits":{"memory":"64Mi"}},
    "securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,
      "capabilities":{"drop":["ALL"],"add":["NET_BIND_SERVICE"]}}}]}'

# object <kind> <pod spec> [annotations] [namespace]
object() {
  jq -n --arg kind "$1" --argjson spec "$2" --argjson ann "${3:-{\}}" --arg ns "${4:-kg-admission}" '
    {metadata: {labels: {app: "t"}, annotations: $ann}, spec: $spec} as $t
    | {metadata: {name: "t", namespace: $ns}} as $m
    | if $kind == "Pod" then {apiVersion: "v1", kind: "Pod", metadata: ($m.metadata + $t.metadata), spec: $spec}
      elif $kind == "Deployment" then $m + {apiVersion: "apps/v1", kind: $kind,
        spec: {selector: {matchLabels: {app: "t"}}, template: $t}}
      else $m + {apiVersion: "batch/v1", kind: $kind, spec: {schedule: "0 0 * * *",
        jobTemplate: {spec: {template: ($t | .spec.restartPolicy = "Never")}}}} end'
}
# The checks an object fails.
judge() {
  kubectl create --dry-run=server -f - >"$LAST" 2>&1 || true
  { grep -oE 'kguardian [a-zA-Z]+:' "$LAST" || true; } | awk '{print $2}' | tr -d ':' | sort | paste -sd' '
}

# Policies take a moment to be in force.
for _ in $(seq 60); do
  [ -n "$(object Pod "$(jq '.hostPID = true' <<<"$GOOD")" | judge)" ] && break; sleep .5
done

for kind in Pod Deployment CronJob; do
  got=$(object $kind "$GOOD" | judge)
  [ -z "$got" ] && grep -q created "$WORK/last" || bad "a good $kind: got '$got' $(head -c 300 "$WORK/last")"
done

# <the checks that must fail, sorted> | <jq change to the good pod>
CASES=$(cat <<'CASES_EOF'
hostNamespaces hostNetwork hostPorts hostProcess | .hostNetwork = true | .securityContext.windowsOptions.hostProcess = true
hostNamespaces hostNetwork hostPorts hostProcess | .hostNetwork = true | .containers[].securityContext.windowsOptions.hostProcess = true | .initContainers[].securityContext.windowsOptions.hostProcess = true
hostNamespaces hostNetwork hostPorts | .hostNetwork = true
hostNamespaces hostPID | .hostPID = true
hostIPC hostNamespaces | .hostIPC = true
netRaw privilegeEscalation privileged | .containers[0].securityContext |= (.privileged = true | .allowPrivilegeEscalation = true)
capabilitiesBaseline capabilitiesRestricted | .initContainers[0].securityContext.capabilities.add = ["SYS_ADMIN"]
capabilitiesRestricted | .containers[0].securityContext.capabilities.add = ["CHOWN"]
capabilitiesBaseline capabilitiesRestricted netRaw | .containers[0].securityContext.capabilities.add = ["NET_RAW"]
capabilitiesRestricted | .containers[0].securityContext.capabilities.drop = ["NET_RAW"]
capabilitiesRestricted netRaw | del(.containers[0].securityContext.capabilities)
hostPathVolumes volumeTypes | .volumes[0] = {"name":"t","hostPath":{"path":"/"}}
volumeTypes | .volumes[0] = {"name":"t","nfs":{"server":"a","path":"/"}}
hostPorts | .containers[0].ports[0].hostPort = 80
hostProbesLifecycle | .containers[0].livenessProbe.httpGet.host = "10.0.0.1"
hostProbesLifecycle | .containers[0].lifecycle.preStop.tcpSocket = {"host":"10.0.0.1","port":1}
appArmor | .securityContext.appArmorProfile.type = "Unconfined"
appArmor | .containers[0].securityContext.appArmorProfile.type = "Unconfined"
seLinux | .securityContext.seLinuxOptions.type = "spc_t"
seLinux | .containers[0].securityContext.seLinuxOptions.user = "root"
seccompBaseline seccompRestricted | .containers[0].securityContext.seccompProfile.type = "Unconfined"
seccompRestricted | del(.securityContext.seccompProfile)
sysctls | .securityContext.sysctls = [{"name":"kernel.msgmax","value":"1"}]
privilegeEscalation | del(.containers[0].securityContext.allowPrivilegeEscalation)
runAsNonRoot | del(.securityContext.runAsNonRoot)
runAsNonRoot | .containers[0].securityContext.runAsNonRoot = false
runAsNonRoot | .securityContext.runAsNonRoot = false | .containers[].securityContext.runAsNonRoot = true | .initContainers[].securityContext.runAsNonRoot = true
runAsUser | .containers[0].securityContext.runAsUser = 0
readOnlyRootFilesystem | del(.containers[0].securityContext.readOnlyRootFilesystem)
secretsInEnv | .containers[0].env[0] = {"name":"A","valueFrom":{"secretKeyRef":{"name":"s","key":"k"}}}
secretsInEnv | .containers[0].envFrom = [{"secretRef":{"name":"s"}}]
tokenAutomount | del(.automountServiceAccountToken)
defaultServiceAccount | del(.serviceAccountName)
memoryLimit | del(.containers[0].resources)
CASES_EOF
)
minor=$(sed -E 's/^v1\.([0-9]+).*/\1/' <<<"$VERSION")
# Older API servers drop the field.
[ "$minor" -ge 33 ] && CASES+=$'\nprocMount | .hostUsers = false | .containers[0].securityContext.procMount = "Unmasked"'

# judge_case <number> <case>: one line per kind that is not judged as wanted.
judge_case() {
  local want=${2%% | *} change=${2#* | } spec got kind
  want=$(tr ' ' '\n' <<<"$want" | sort | paste -sd' ')
  spec=$(jq -c "$change" <<<"$GOOD")
  LAST="$WORK/last$1"
  for kind in Pod Deployment CronJob; do
    got=$(object $kind "$spec" | judge)
    [ "$got" = "$want" ] || echo "$kind, $change: want '$want', got '$got' ($(head -c 300 "$LAST"))"
  done
}
n=0
while read -r line; do
  n=$((n + 1)); judge_case $n "$line" >"$WORK/case$n" 2>&1 &
  [ $((n % 6)) -ne 0 ] || wait
done <<<"$CASES"
wait
for i in $(seq $n); do while read -r l; do bad "$l"; done <"$WORK/case$i"; done
seen=$(sed 's/ | .*//' <<<"$CASES" | tr ' ' '\n' | sort -u)
for id in $(ids); do
  case $id in defaultNamespace) continue ;; procMount) [ "$minor" -ge 33 ] || continue ;; esac
  grep -qx "$id" <<<"$seen" || bad "$id has no case"
done

BAD=$(jq -c '.hostPID = true' <<<"$GOOD")
OLD='{"container.apparmor.security.beta.kubernetes.io/web":"unconfined"}'
got=$(object Deployment "$GOOD" "$OLD" | judge)
[ "$got" = appArmor ] || bad "the old AppArmor annotation: got '$got'"
object Pod "$(jq -c '.containers[0].securityContext.runAsUser = 0' <<<"$GOOD")" | judge >/dev/null
grep -q 'runAsUser must not be 0 (container web)' "$WORK/last" || bad "the container is not named: $(cat "$WORK/last")"
got=$(object Deployment "$BAD" '{}' kg-admission-off | judge)
[ -z "$got" ] || bad "an excluded namespace: got '$got'"
got=$(object Deployment "$GOOD" '{}' default | judge)
[ "$got" = defaultNamespace ] || bad "the default namespace: got '$got'"

# kubectl debug: the added container is judged, the pod it is added to is not.
object Pod "$BAD" | kubectl create -f - >/dev/null 2>&1 || bad "no pod to debug"
debug() { # <securityContext>
  kubectl patch pod t -n kg-admission --subresource=ephemeralcontainers --dry-run=server -p \
    "{\"spec\":{\"ephemeralContainers\":[{\"name\":\"shell\",\"image\":\"a\",\"securityContext\":$1}]}}" >"$LAST" 2>&1 || true
}
SAFE='"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}'
debug "{$SAFE}"
grep -q kguardian "$LAST" && bad "a good debug container: $(cat "$LAST")"
grep -q patched "$LAST" || bad "a good debug container: $(cat "$LAST")"
debug "{\"runAsUser\":0,$SAFE}"
grep -q 'kguardian runAsUser: .*(container shell)' "$LAST" || bad "a bad debug container: $(cat "$LAST")"
kubectl delete pod t -n kg-admission --wait=false --grace-period=0 --force >/dev/null 2>&1 || true

# The API server's own opinion of the expressions, where it has a controller
# manager to form one.
kubectl get validatingadmissionpolicy -o json |
  jq -r '.items[] | select(.metadata.name | startswith("kguardian-")) | .metadata.name as $n
    | .status.typeChecking.expressionWarnings[]? | "\($n) \(.fieldRef): \(.warning)"' >"$WORK/types"
[ -s "$WORK/types" ] && bad "type warnings: $(head -c 1000 "$WORK/types")"

# Warn lets a bad workload in; Deny refuses new ones and changes to the pods,
# but not a change that leaves them as they are.
object Deployment "$BAD" | kubectl apply -f - >/dev/null 2>&1 || bad "Warn blocked a Deployment"
render Deny --set 'admissionPolicies.checks={hostPID}' | kubectl apply -f - >/dev/null
# Each kind has a binding of its own, and they do not change at the same moment.
for kind in Pod Deployment; do
  for _ in $(seq 60); do
    object $kind "$BAD" | jq '.metadata.name = "u"' | kubectl create --dry-run=server -f - >/dev/null 2>&1 || break; sleep .5
  done
done
object Pod "$BAD" | kubectl create --dry-run=server -f - >"$WORK/last" 2>&1 && bad "Deny let a bad Pod in"
grep -q 'kguardian hostPID' "$WORK/last" || bad "Deny does not say why: $(cat "$WORK/last")"
object Pod "$GOOD" | kubectl create --dry-run=server -f - >/dev/null 2>&1 || bad "Deny refused a good Pod"
kubectl annotate -n kg-admission deployment t a=b >/dev/null 2>&1 || bad "Deny blocked a new annotation"
kubectl scale -n kg-admission deployment t --replicas=2 >/dev/null 2>&1 || bad "Deny blocked scaling"
kubectl patch -n kg-admission deployment t --type=json \
  -p '[{"op":"replace","path":"/spec/replicas","value":3}]' >/dev/null 2>&1 || bad "Deny blocked a replica change"
kubectl set image -n kg-admission deployment t web=b >/dev/null 2>&1 && bad "Deny let a change to bad pods in"

kubectl delete -f "$WORK/warn.yaml" >/dev/null
kubectl delete namespace kg-admission kg-admission-off --wait=false >/dev/null
[ "$fail" = 0 ] || { echo "admission policies FAILED on $VERSION"; exit 1; }
echo "admission policies: $n mistakes caught on Pods, Deployments and CronJobs on $VERSION"
