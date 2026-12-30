#!/usr/bin/env bash
# Tests the chart's admissionPolicies.images against a real API server
# (kubectl's current context, Kubernetes 1.30 or later). Creates cluster-wide
# policies: use a throwaway cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
LAST=$WORK/last
VERSION=$(kubectl version -o json | jq -r '.serverVersion.gitVersion')
NS=kg-images
LIST=(-n kguardian configmap kguardian-admission-images)
KEYS=test/fixtures/contracts/admission-image-keys.json
fail=0
bad() { echo "FAIL $*"; fail=1; }

render() { # <action>
  helm template kg charts/kguardian -n kguardian --kube-version "$VERSION" \
    --set evaluator.image.tag=99.0.0,broker.image.tag=99.0.0 \
    --set admissionPolicies.images.enabled=true --set admissionPolicies.images.action="$1" \
    --set 'admissionPolicies.images.checks={exploitedVulnerabilities,urgentVulnerabilities,imageSecrets,unscanned}' \
    --set 'admissionPolicies.excludedNamespaces={kg-images-off}' -s templates/admission-images.yaml
}
for n in $NS kg-images-off kguardian; do kubectl create namespace $n >/dev/null 2>&1 || true; done
for n in $NS kg-images-off; do kubectl create serviceaccount default -n $n >/dev/null 2>&1 || true; done
render Warn >"$WORK/warn.yaml"
kubectl apply -f "$WORK/warn.yaml" >/dev/null

# object <kind> <image> [namespace] [init image]
object() {
  jq -n --arg kind "$1" --arg image "$2" --arg ns "${3:-$NS}" --arg init "${4:-}" '
    {containers: [{name: "web", image: $image}]} as $s
    | (if $init == "" then $s else $s + {initContainers: [{name: "init", image: $init}]} end) as $s
    | {metadata: {labels: {app: "t"}}, spec: $s} as $t
    | {metadata: {name: "t", namespace: $ns}} as $m
    | if $kind == "Pod" then $m + {apiVersion: "v1", kind: $kind, spec: $s}
      elif $kind == "Deployment" then $m + {apiVersion: "apps/v1", kind: $kind,
        spec: {selector: {matchLabels: {app: "t"}}, template: $t}}
      else $m + {apiVersion: "batch/v1", kind: $kind, spec: {schedule: "0 0 * * *",
        jobTemplate: {spec: {template: ($t | .spec.restartPolicy = "Never")}}}} end'
}
found() { { grep -oE 'kguardian [a-zA-Z]+: ' "$LAST" || true; } | awk '{print $2}' | tr -d ':' | sort | paste -sd' '; }
judge() { kubectl create --dry-run=server -f - >"$LAST" 2>&1 || true; found; }
# The warning of one kind about one image.
says() { grep -q "$1" "$LAST" || bad "expected '$1': $(head -c 600 "$LAST")"; }

# Before the evaluator has written the list, nothing is known to be missing.
got=$(object Pod nginx | judge)
[ -z "$got" ] && grep -q created "$LAST" || bad "an empty list: got '$got' $(head -c 600 "$LAST")"

jq '{data: (reduce .[] as $k ({complete: "true"}; .[$k.key] = "imageSecrets: private key")
  + {"docker.io..library..hot_.1": "exploitedVulnerabilities: 4, such as CVE-1, CVE-2\nurgentVulnerabilities: 9, such as CVE-1",
     "docker.io..library..good_.1": "ok", "docker.io..library..new_.1": "unscanned"}
  # As many as a large cluster has.
  + ([range(3000) | {key: "reg.example..team..app\(.)_.1", value: "urgentVulnerabilities: 12, such as CVE-2026-10001, CVE-2026-10002"}]
     | from_entries))}' "$KEYS" >"$WORK/data.json"
kubectl patch "${LIST[@]}" --type merge --patch-file "$WORK/data.json" >/dev/null
# Each kind has a policy of its own, and they do not start at the same moment.
for kind in Pod Deployment CronJob; do
  for _ in $(seq 60); do [ -n "$(object $kind hot:1 | judge)" ] && break; sleep .5; done
done

for kind in Pod Deployment CronJob; do
  got=$(object $kind good:1 | judge)
  [ -z "$got" ] && grep -q created "$LAST" || bad "a good $kind: got '$got' $(head -c 600 "$LAST")"
  got=$(object $kind hot:1 | judge)
  [ "$got" = "exploitedVulnerabilities urgentVulnerabilities" ] || bad "a bad $kind: got '$got' $(head -c 600 "$LAST")"
  got=$(object $kind good:1 $NS hot:1 | judge)
  [ "$got" = "exploitedVulnerabilities urgentVulnerabilities" ] || bad "a bad init container of a $kind: got '$got'"
done
says 'image hot:1 (container init): 4, such as CVE-1, CVE-2'
for image in new:1 never-seen:1 "x@sha256:$(printf '0%.0s' $(seq 64))"; do
  got=$(object Pod "$image" | judge)
  [ "$got" = unscanned ] || bad "$image: got '$got' $(head -c 600 "$LAST")"
done
got=$(object Pod hot:1 kg-images-off | judge)
[ -z "$got" ] || bad "an excluded namespace: got '$got'"

# Every way to write a name finds its entry.
while read -r image; do
  got=$(object Pod "$image" | judge)
  [ "$got" = imageSecrets ] || bad "$image: got '$got' $(head -c 600 "$LAST")"
done < <(jq -r '.[].written' "$KEYS")

# Without `complete`, an image the list lacks may be one that did not fit.
kubectl patch "${LIST[@]}" --type merge -p '{"data":{"complete":null}}' >/dev/null
for _ in $(seq 60); do [ -z "$(object Pod never-seen:1 | judge)" ] && break; sleep .5; done
got=$(object Pod never-seen:1 | judge)
[ -z "$got" ] || bad "an incomplete list: got '$got'"

# Deny refuses a new bad image, and leaves alone what runs already.
object Deployment hot:1 | kubectl apply -f - >/dev/null 2>&1 || bad "Warn blocked a Deployment"
object Pod hot:1 | kubectl apply -f - >/dev/null 2>&1 || bad "Warn blocked a Pod"
render Deny | kubectl apply -f - >/dev/null
# Each kind has a binding of its own, and they do not change at the same moment.
for kind in Pod ReplicaSet Deployment; do
  for _ in $(seq 60); do
    object "${kind/ReplicaSet/Deployment}" hot:1 | jq --arg k $kind '.metadata.name = "u" | .kind = $k' |
      kubectl create --dry-run=server -f - >"$LAST" 2>&1 || break
    sleep .5
  done
done
says 'denied request: kguardian exploitedVulnerabilities'
object Deployment good:1 | jq '.metadata.name = "u"' | kubectl create --dry-run=server -f - >/dev/null 2>&1 || bad "Deny refused a good Deployment"
allowed() { local what=$1; shift; kubectl "$@" --dry-run=server >"$LAST" 2>&1 || bad "Deny blocked $what: $(head -c 600 "$LAST")"; }
refused() { local what=$1; shift; kubectl "$@" --dry-run=server >"$LAST" 2>&1 && bad "Deny allowed $what"; says kguardian; }
allowed "a new variable" set env -n $NS deployment/t A=b
allowed "a better image" set image -n $NS deployment/t web=good:1
allowed "a label on a Pod" label -n $NS pod t a=b
refused "another bad image" set image -n $NS deployment/t web=nginx:1.27
refused "a bad image in a Pod" set image -n $NS pod/t web=nginx:1.27
refused "a bad debug container" patch pod t -n $NS --subresource=ephemeralcontainers \
  -p '{"spec":{"ephemeralContainers":[{"name":"shell","image":"nginx:1.27"}]}}'
allowed "a good debug container" patch pod t -n $NS --subresource=ephemeralcontainers \
  -p '{"spec":{"ephemeralContainers":[{"name":"shell","image":"good:1"}]}}'
# A Pod that a controller creates, as when a node is drained, and the same from
# someone who only says so.
owned() {
  object Pod hot:1 | jq --arg n "$1" '.metadata.name = $n | .metadata.ownerReferences = [{apiVersion: "apps/v1",
    kind: "ReplicaSet", name: "t-1", uid: "1", controller: true}]'
}
SA=system:serviceaccount:kube-system:replicaset-controller
owned u | kubectl create --as $SA --as-group system:masters -f - >"$LAST" 2>&1 || bad "Deny blocked a controller's Pod: $(head -c 600 "$LAST")"
owned v | kubectl create --as alice --as-group system:masters --dry-run=server -f - >"$LAST" 2>&1 && bad "Deny allowed a made-up owner"
says kguardian
refused "a bad debug container in a controller's Pod" patch pod u -n $NS --subresource=ephemeralcontainers \
  -p '{"spec":{"ephemeralContainers":[{"name":"shell","image":"nginx:1.27"}]}}'
object Deployment hot:1 | jq '.metadata.name = "u" | .kind = "ReplicaSet"' | kubectl create --dry-run=server -f - >"$LAST" 2>&1 &&
  bad "Deny allowed a ReplicaSet of its own"
says kguardian

# The list gone, with Deny: deployments go on.
kubectl delete "${LIST[@]}" >/dev/null
ok=
for _ in $(seq 60); do
  object Deployment hot:1 | jq '.metadata.name = "u"' | kubectl create --dry-run=server -f - >"$LAST" 2>&1 && { ok=1; break; }; sleep .5
done
[ -n "$ok" ] || bad "no list blocks deployments: $(head -c 600 "$LAST")"

kubectl get validatingadmissionpolicy -o json |
  jq -r '.items[] | select(.metadata.name | startswith("kguardian-")) | .metadata.name as $n
    | .status.typeChecking.expressionWarnings[]? | "\($n) \(.fieldRef): \(.warning)"' >"$WORK/types"
[ -s "$WORK/types" ] && bad "type warnings: $(head -c 1000 "$WORK/types")"

kubectl delete pod t u -n $NS --wait=false --grace-period=0 --force >/dev/null 2>&1 || true
kubectl delete -f "$WORK/warn.yaml" --ignore-not-found >/dev/null
kubectl delete namespace $NS kg-images-off --wait=false >/dev/null
[ "$fail" = 0 ] || { echo "image admission policies FAILED on $VERSION"; exit 1; }
echo "image admission policies: ok on $VERSION"
