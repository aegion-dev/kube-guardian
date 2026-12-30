#!/usr/bin/env bash
# The Secret with the Broker's tokens (templates/broker/auth-secret.yaml), against
# the current cluster, in a namespace of its own. Only that namespace is changed.
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)/charts/kguardian"
# That template alone: the whole chart has objects a cluster may have already.
CHART="$(mktemp -d)"
mkdir -p "$CHART/templates/broker"
cp "$SRC"/{Chart.yaml,values.yaml} "$CHART/"
cp "$SRC/templates/_helpers.tpl" "$CHART/templates/"
cp "$SRC/templates/broker/auth-secret.yaml" "$CHART/templates/broker/"
NS="kg-auth-test-$$"
NAME=kguardian-broker-auth
deploy() { helm upgrade --install kg "$CHART" -n "$NS" "$@" >/dev/null; }
# A line per key, with a hash of its token.
tokens() {
  kubectl -n "$NS" get secret "$NAME" --ignore-not-found \
    -o go-template='{{range $k, $v := .data}}{{$k}} {{$v}}{{"\n"}}{{end}}' |
    while read -r k v; do echo "$k $(sha256sum <<<"$v" | cut -c1-16)"; done
}
fail() { echo "FAIL: $1"; exit 1; }

kubectl create namespace "$NS" >/dev/null
trap 'kubectl delete namespace "$NS" --wait=false >/dev/null; rm -r "$CHART"' EXIT

deploy
first="$(tokens)"
[ "$(wc -l <<<"$first")" = 11 ] || fail "want 11 tokens, got: $first"
[ "$(cut -d' ' -f2 <<<"$first" | sort -u | wc -l)" = 11 ] || fail "two scopes have the same token"

deploy
[ "$(tokens)" = "$first" ] || fail "an upgrade changed the tokens"

kubectl -n "$NS" patch secret "$NAME" --type=json -p '[{"op":"remove","path":"/data/scim"}]' >/dev/null
deploy
second="$(tokens)"
[ "$(grep -v scim <<<"$second")" = "$(grep -v scim <<<"$first")" ] || fail "adding a token changed the others"
[ "$(wc -l <<<"$second")" = 11 ] || fail "the missing token was not added"

kubectl -n "$NS" patch secret "$NAME" -p '{"stringData":{"admin":"mine"}}' >/dev/null
deploy
[ "$(tokens | grep -v admin)" = "$second" ] && [ "$(tokens | grep -c admin)" = 1 ] || fail "an upgrade took the added admin token away"

deploy --set broker.auth.existingSecret="$NAME"
[ "$(tokens | grep -v admin)" = "$second" ] || fail "naming the chart's own Secret changed or removed it"

deploy --set broker.auth.existingSecret=mine
[ -z "$(tokens)" ] || fail "made tokens though a Secret is named"
deploy --set broker.auth.enabled=false
[ -z "$(tokens)" ] || fail "made tokens though auth is off"

deploy --set broker.auth.existingSecret="$NAME"
[ -z "$(tokens)" ] || fail "made a Secret the user said they have"
kubectl -n "$NS" create secret generic "$NAME" --from-literal=read=a --from-literal=ingest=b >/dev/null
own="$(tokens)"
deploy
[ "$(tokens)" = "$own" ] || fail "changed a Secret somebody else made"
echo "Broker tokens: OK"
