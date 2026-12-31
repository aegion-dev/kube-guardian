{{/*
Expand the name of the chart.
*/}}
{{- define "kguardian.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "kguardian.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
This gets around an problem within helm discussed here
https://github.com/helm/helm/issues/5358
*/}}
{{- define "kguardian.namespace" -}}
    {{ .Values.namespace.name | default .Release.Namespace }}
{{- end -}}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "kguardian.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "kguardian.labels" -}}
{{ include "kguardian.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- if .Values.global.labels}}
{{ toYaml .Values.global.labels }}
{{- end }}
{{- end }}

{{/*
Common Annotations
*/}}
{{- define "kguardian.annotations" -}}
{{- if .Values.global.annotations -}}
  {{- toYaml .Values.global.annotations | nindent 2 }}
{{- end }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "kguardian.selectorLabels" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Resolve an image tag, prepending "v" for bare semver versions.
release-please writes bare versions (e.g. "1.8.0"); GHCR tags use "v" prefix.
Passes through non-semver values like "latest" or "sha-abc123" unchanged.
Usage: include "kguardian.imageTag" .Values.<component>.image.tag
*/}}
{{- define "kguardian.imageTag" -}}
{{- if regexMatch "^[0-9]+\\.[0-9]+\\.[0-9]+" . -}}v{{ . }}{{- else -}}{{ . }}{{- end -}}
{{- end -}}

{{/*
Resolve a pod's priorityClassName: the component's own value first, falling
back to global.priorityClassName. Both default to "" so nothing renders
unless an operator asks for one.
Usage: {{- with include "kguardian.priorityClassName" (dict "component" .Values.broker "global" .Values.global) }}
*/}}
{{- define "kguardian.priorityClassName" -}}
{{- .component.priorityClassName | default .global.priorityClassName -}}
{{- end -}}

{{/*
Name of the Secret holding the database password.
Returns `database.existingSecret` if set, otherwise the chart-managed default.
Usage: include "kguardian.dbSecretName" .
*/}}
{{- define "kguardian.dbSecretName" -}}
{{- .Values.database.existingSecret | default "kguardian-db-credentials" -}}
{{- end -}}

{{/*
Hostname for the broker's DATABASE_URL.
- database.enabled=true  -> in-cluster service FQDN
- database.enabled=false -> database.external.host (required)
Usage: include "kguardian.dbHost" .
*/}}
{{- define "kguardian.dbHost" -}}
{{- if .Values.database.enabled -}}
{{- printf "%s.%s.svc.cluster.local" .Values.database.service.name (include "kguardian.namespace" . | trim) -}}
{{- else -}}
{{- required "database.external.host is required when database.enabled=false" .Values.database.external.host -}}
{{- end -}}
{{- end -}}

{{/*
Port for the broker's DATABASE_URL.
*/}}
{{- define "kguardian.dbPort" -}}
{{- if .Values.database.enabled -}}
{{- .Values.database.container.port -}}
{{- else -}}
{{- .Values.database.external.port -}}
{{- end -}}
{{- end -}}

{{/*
Full broker DATABASE_URL value, with $(DB_PASSWORD) interpolated by the
container at runtime via secretKeyRef. sslmode is appended only for the
external case so the in-cluster URL stays identical to prior releases.
*/}}
{{- define "kguardian.dbUrl" -}}
{{- $base := printf "postgres://%s:$(DB_PASSWORD)@%s:%v/%s" .Values.database.user (include "kguardian.dbHost" .) (include "kguardian.dbPort" .) .Values.database.databaseName -}}
{{- if and (not .Values.database.enabled) .Values.database.external.sslMode -}}
{{- printf "%s?sslmode=%s" $base .Values.database.external.sslMode -}}
{{- else -}}
{{- $base -}}
{{- end -}}
{{- end -}}

{{/*
Broker auth mode, validated. "scoped" (default): one Secret with a key per
scope (broker.auth.keys.*), each client mounts only the key it needs.
"shared": the pre-scopes single token (broker.auth.secretKey) that every
component presents and that grants read + ingest.
*/}}
{{- define "kguardian.brokerAuthMode" -}}
{{- $mode := .Values.broker.auth.mode | default "scoped" -}}
{{- if not (has $mode (list "scoped" "shared")) -}}
{{- fail (printf "broker.auth.mode must be \"scoped\" or \"shared\", got %q" $mode) -}}
{{- end -}}
{{- $mode -}}
{{- end -}}

{{/*
The Secret with the tokens: yours, or the one the chart makes
(templates/broker/auth-secret.yaml).
*/}}
{{- define "kguardian.brokerAuthSecret" -}}
{{- if and (not .Values.broker.auth.existingSecret) (eq (include "kguardian.brokerAuthMode" .) "shared") -}}
{{- fail "broker.auth.mode=shared requires broker.auth.existingSecret, the Secret with your single token. Without it, use mode=scoped: the chart then makes a token per scope." -}}
{{- end -}}
{{- .Values.broker.auth.existingSecret | default "kguardian-broker-auth" -}}
{{- end -}}

{{/*
True when some component that WRITES supply-chain data (vulnerability
reports, attestations) is enabled. Keyed on .Values.supplychain.enabled,
which may not exist yet; a missing block reads as false.
*/}}
{{- define "kguardian.supplychainEnabled" -}}
{{- $sc := .Values.supplychain | default dict -}}
{{- if and (kindIs "map" $sc) $sc.enabled -}}true{{- end -}}
{{- end -}}

{{/*
Guard: supply-chain components must never run against an open broker. A
vulnerability inventory is a target list, and an unauthenticated broker
would let any pod post a forged "clean" scan result. Fails at template time.
*/}}
{{- define "kguardian.supplychainAuthGuard" -}}
{{- if and (include "kguardian.supplychainEnabled" .) (not .Values.broker.auth.enabled) -}}
{{- fail "supplychain.enabled=true requires broker.auth.enabled=true: the supply-chain endpoints expose every known vulnerability in the cluster and accept scan results, so they are never served without authentication. See docs: Broker authentication." -}}
{{- end -}}
{{- if and (include "kguardian.supplychainEnabled" .) (eq (include "kguardian.brokerAuthMode" .) "shared") -}}
{{- fail "supplychain.enabled=true requires broker.auth.mode=scoped: in shared mode every component holds the same token, so any of them could post supply-chain results. Add a supplychain key to the auth Secret and use scoped mode." -}}
{{- end -}}
{{- end -}}

{{/*
Broker-side token env. Emits nothing unless broker.auth.enabled.
scoped: BROKER_TOKEN_<SCOPE> per key. read and ingest are required keys
(the pod will not start without them, which is the point: a typo must not
silently leave a scope open). supplychain is required only when a
supply-chain component is enabled; admin is always optional; catalog renders
only with nodeCatalog.enabled, and is optional; so does rbac with
evaluator.rbacInventory.enabled. ci renders only with broker.ciScans.enabled,
and is then required.
shared: BROKER_AUTH_TOKEN from broker.auth.secretKey.
Usage: {{- include "kguardian.brokerAuthServerEnv" . | nindent 12 }}
*/}}
{{- define "kguardian.brokerAuthServerEnv" -}}
{{- if .Values.broker.auth.enabled -}}
{{- $secret := include "kguardian.brokerAuthSecret" . -}}
{{- if eq (include "kguardian.brokerAuthMode" .) "shared" -}}
- name: BROKER_AUTH_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ .Values.broker.auth.secretKey }}
{{- else -}}
{{- $keys := .Values.broker.auth.keys -}}
{{- $scEnabled := include "kguardian.supplychainEnabled" . -}}
- name: BROKER_TOKEN_READ
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $keys.read }}
- name: BROKER_TOKEN_INGEST
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $keys.ingest }}
- name: BROKER_TOKEN_SUPPLYCHAIN
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $keys.supplychain }}
      {{- if not $scEnabled }}
      optional: true
      {{- end }}
- name: BROKER_TOKEN_ADMIN
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $keys.admin }}
      optional: true
{{- if include "kguardian.nodeCatalogEnabled" . }}
{{- include "kguardian.catalogTokenEnv" . | nindent 0 }}
{{- end }}
{{- if or (include "kguardian.rbacInventoryEnabled" .) (include "kguardian.netpolInventoryEnabled" .) (include "kguardian.outsideAccessEnabled" .) (include "kguardian.configMapSecretsEnabled" .) (include "kguardian.nodeIdentityEnabled" .) (include "kguardian.managedClusterProvider" .) }}
{{- include "kguardian.rbacTokenEnv" (dict "root" . "name" "BROKER_TOKEN_RBAC") | nindent 0 }}
{{- end }}
{{- if include "kguardian.accessLogInUi" . }}
- name: BROKER_TOKEN_AUDIT
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $keys.audit | default "audit" }}
{{- end }}
{{- if include "kguardian.apiKeysInUi" . }}
- name: BROKER_TOKEN_APIKEYS
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $keys.apikeys | default "apikeys" }}
{{- end }}
{{- if include "kguardian.followUpsInUi" . }}
- name: BROKER_TOKEN_FOLLOWUPS
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $keys.followups | default "followups" }}
{{- end }}
{{- if include "kguardian.approvalsInUi" . }}
- name: BROKER_TOKEN_EXCEPTIONS
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $keys.exceptions | default "exceptions" }}
{{- end }}
{{- if include "kguardian.scimOn" . }}
- name: BROKER_TOKEN_SCIM
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $keys.scim | default "scim" }}
{{- end }}
{{- if include "kguardian.editRolesInUi" . }}
- name: BROKER_TOKEN_ROLES
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $keys.roles | default "roles" }}
{{- end }}
{{- if (.Values.broker.ciScans | default dict).enabled }}
- name: BROKER_TOKEN_CI
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $keys.ci | default "ci" }}
{{- end }}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Guard for a role setting that has a token of its own (a dict of root and what):
without tokens per scope the Broker never gets it, and would refuse the UI.
*/}}
{{- define "kguardian.scopedForRole" -}}
{{- if or (not .root.Values.broker.auth.enabled) (eq (include "kguardian.brokerAuthMode" .root) "shared") -}}
{{- fail (printf "%s in frontend.roles.rules requires broker.auth.enabled=true with broker.auth.mode=scoped: it has a token of its own" .what) -}}
{{- end -}}
{{- end -}}

{{/*
"true" when a role in the UI includes the access log, else "". The Broker and
the UI server then both get the token that reads it and nothing else.
*/}}
{{- define "kguardian.accessLogInUi" -}}
{{- $r := .Values.frontend.roles | default dict -}}
{{- $asked := false -}}
{{- if and (eq (toString $r.enabled) "true") (kindIs "slice" $r.rules) -}}
{{- range $r.rules -}}{{- if and (kindIs "map" .) (eq (toString .accessLog) "true") -}}{{- $asked = true -}}{{- end -}}{{- end -}}
{{- end -}}
{{- if $asked -}}
{{- include "kguardian.scopedForRole" (dict "root" . "what" "accessLog") -}}
{{- if not (.Values.broker.accessLog | default dict).enabled -}}
{{- fail "frontend.roles.rules has a role with accessLog, which needs broker.accessLog.enabled=true: there is no log otherwise" -}}
{{- end -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.frontend.image "key" "frontend.image" "name" "frontend" "max" "1.21.1" "value" "accessLog in frontend.roles.rules" "effect" "do not know this setting and would not start") -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.broker.image "key" "broker.image" "name" "broker" "max" "1.20.1" "value" "accessLog in frontend.roles.rules" "effect" "do not know the audit token, so the page would stay empty") -}}
true
{{- end -}}
{{- end -}}

{{/*
"true" when the Broker takes API keys, else "". They come from outside, so what
is done with them has to be in the access log.
*/}}
{{- define "kguardian.apiKeysEnabled" -}}
{{- $on := toString (.Values.broker.apiKeys | default dict).enabled -}}
{{- if eq $on "true" -}}
{{- if not (.Values.broker.accessLog | default dict).enabled -}}
{{- fail "broker.apiKeys.enabled=true requires broker.accessLog.enabled=true: everything done with a key is in the log under its name" -}}
{{- end -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.broker.image "key" "broker.image" "name" "broker" "max" "1.20.1" "value" "broker.apiKeys.enabled" "effect" "have no API keys") -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.frontend.image "key" "frontend.image" "name" "frontend" "max" "1.21.1" "value" "broker.apiKeys.enabled" "effect" "have no /v1 for them") -}}
true
{{- end -}}
{{- end -}}

{{/*
"true" when a role in the UI may manage API keys, else "". The Broker and the UI
server then both get the token that does it and nothing else.
*/}}
{{- define "kguardian.apiKeysInUi" -}}
{{- $r := .Values.frontend.roles | default dict -}}
{{- $asked := false -}}
{{- if and (eq (toString $r.enabled) "true") (kindIs "slice" $r.rules) -}}
{{- range $r.rules -}}{{- if and (kindIs "map" .) (eq (toString .apiKeys) "true") -}}{{- $asked = true -}}{{- end -}}{{- end -}}
{{- end -}}
{{- if $asked -}}
{{- include "kguardian.scopedForRole" (dict "root" . "what" "apiKeys") -}}
{{- if not (include "kguardian.apiKeysEnabled" .) -}}
{{- fail "frontend.roles.rules has a role with apiKeys, which needs broker.apiKeys.enabled=true: the Broker takes no keys otherwise" -}}
{{- end -}}
true
{{- end -}}
{{- end -}}

{{/*
"true" when a role in the UI may set owners and due dates and comment on
findings, else "". The Broker and the UI server then both get the token that
does it and nothing else.
*/}}
{{- define "kguardian.followUpsInUi" -}}
{{- $r := .Values.frontend.roles | default dict -}}
{{- $asked := false -}}
{{- if and (eq (toString $r.enabled) "true") (kindIs "slice" $r.rules) -}}
{{- range $r.rules -}}{{- if and (kindIs "map" .) (eq (toString .followUps) "true") -}}{{- $asked = true -}}{{- end -}}{{- end -}}
{{- end -}}
{{- if $asked -}}
{{- include "kguardian.scopedForRole" (dict "root" . "what" "followUps") -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.broker.image "key" "broker.image" "name" "broker" "max" "1.20.1" "value" "followUps in frontend.roles.rules" "effect" "have no follow-ups") -}}
true
{{- end -}}
{{- end -}}

{{/*
"true" when a role in the UI may decide on exceptions of the compliance
report, else "". The Broker and the UI server then both get the token that does
it and nothing else.
*/}}
{{- define "kguardian.approvalsInUi" -}}
{{- $r := .Values.frontend.roles | default dict -}}
{{- $asked := false -}}
{{- if and (eq (toString $r.enabled) "true") (kindIs "slice" $r.rules) -}}
{{- range $r.rules -}}{{- if and (kindIs "map" .) (eq (toString .approveExceptions) "true") -}}{{- $asked = true -}}{{- end -}}{{- end -}}
{{- end -}}
{{- if $asked -}}
{{- include "kguardian.scopedForRole" (dict "root" . "what" "approveExceptions") -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.frontend.image "key" "frontend.image" "name" "frontend" "max" "1.21.1" "value" "approveExceptions in frontend.roles.rules" "effect" "do not know this setting and would not start") -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.broker.image "key" "broker.image" "name" "broker" "max" "1.20.1" "value" "approveExceptions in frontend.roles.rules" "effect" "have nothing to approve") -}}
{{- if not (include "kguardian.followUpsInUi" .) -}}
{{- fail "frontend.roles.rules has a role with approveExceptions, but none with followUps, so nobody could ask for an exception" -}}
{{- end -}}
true
{{- end -}}
{{- end -}}

{{/*
"true" when a role in the UI may make other roles there, else "". The Broker
and the UI server then both get the token that does it and nothing else.
*/}}
{{- define "kguardian.editRolesInUi" -}}
{{- $r := .Values.frontend.roles | default dict -}}
{{- $asked := false -}}
{{- if and (eq (toString $r.enabled) "true") (kindIs "slice" $r.rules) -}}
{{- range $r.rules -}}{{- if and (kindIs "map" .) (eq (toString .editRoles) "true") -}}{{- $asked = true -}}{{- end -}}{{- end -}}
{{- end -}}
{{- if $asked -}}
{{- include "kguardian.scopedForRole" (dict "root" . "what" "editRoles") -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.frontend.image "key" "frontend.image" "name" "frontend" "max" "1.21.1" "value" "editRoles in frontend.roles.rules" "effect" "do not know this setting and would not start") -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.broker.image "key" "broker.image" "name" "broker" "max" "1.20.1" "value" "editRoles in frontend.roles.rules" "effect" "cannot keep roles") -}}
true
{{- end -}}
{{- end -}}

{{/*
"true" when the identity provider sends people and groups by SCIM, else "".
*/}}
{{- define "kguardian.scimOn" -}}
{{- $r := .Values.frontend.roles | default dict -}}
{{- $on := ($r.scim | default dict).enabled -}}
{{- if and (not (kindIs "invalid" $on)) (not (kindIs "bool" $on)) -}}
{{- fail "frontend.roles.scim.enabled must be true or false" -}}
{{- end -}}
{{- if $on -}}
{{- if ne (toString $r.enabled) "true" -}}
{{- fail "frontend.roles.scim.enabled=true requires frontend.roles.enabled=true: people and groups are for the roles and nothing else" -}}
{{- end -}}
{{- if or (not .Values.broker.auth.enabled) (eq (include "kguardian.brokerAuthMode" .) "shared") -}}
{{- fail "frontend.roles.scim.enabled=true requires broker.auth.enabled=true with broker.auth.mode=scoped: your identity provider gets a token that does this and nothing else" -}}
{{- end -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.frontend.image "key" "frontend.image" "name" "frontend" "max" "1.21.1" "value" "frontend.roles.scim.enabled" "effect" "do not know SCIM, so whoever was deactivated would keep access") -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.broker.image "key" "broker.image" "name" "broker" "max" "1.20.1" "value" "frontend.roles.scim.enabled" "effect" "do not know SCIM, so nobody would get in") -}}
true
{{- end -}}
{{- end -}}

{{/*
Jira, for the Broker. Empty without an address.
*/}}
{{- define "kguardian.jiraEnv" -}}
{{- $j := .Values.broker.jira | default dict -}}
{{- if $j.url -}}
{{- if not $j.project -}}{{- fail "broker.jira.project is required with broker.jira.url" -}}{{- end -}}
{{- if not $j.existingSecret -}}{{- fail "broker.jira.existingSecret is required with broker.jira.url: a Secret with the token" -}}{{- end -}}
{{- if not (include "kguardian.followUpsInUi" .) -}}
{{- fail "broker.jira.url is set, but no role in frontend.roles.rules has followUps: true, so nobody could create a ticket" -}}
{{- end -}}
- name: JIRA_URL
  value: {{ $j.url | quote }}
- name: JIRA_PROJECT
  value: {{ $j.project | quote }}
- name: JIRA_ISSUE_TYPE
  value: {{ $j.issueType | default "Task" | quote }}
- name: JIRA_LABELS
  value: {{ $j.labels | default list | join "," | quote }}
- name: JIRA_USER
  valueFrom:
    secretKeyRef:
      name: {{ $j.existingSecret }}
      key: {{ $j.userKey | default "user" }}
      optional: true
- name: JIRA_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ $j.existingSecret }}
      key: {{ $j.tokenKey | default "token" }}
      optional: true
{{- end -}}
{{- end -}}

{{/*
The mail server and the reports, for the Broker. Empty without a mail server.
*/}}
{{- define "kguardian.mailEnv" -}}
{{- $e := .Values.broker.email | default dict -}}
{{- $a := .Values.broker.alerts | default dict -}}
{{- $uses := list -}}
{{- if .Values.broker.reports -}}{{- $uses = append $uses "broker.reports" -}}{{- end -}}
{{- if $a.enabled -}}{{- range ($a.routes | default list) -}}{{- if eq (toString .format) "email" -}}{{- $uses = append $uses (printf "the alert route %q" .name) -}}{{- end -}}{{- end -}}{{- end -}}
{{- if and $uses (not $e.host) -}}
{{- fail (printf "%s sends mail: set broker.email.host and broker.email.from" (join " and " $uses)) -}}
{{- end -}}
{{- if and $e.host (not $e.from) -}}{{- fail "broker.email.from is required with broker.email.host" -}}{{- end -}}
{{- if and (eq (toString $e.tls) "none") $e.existingSecret -}}
{{- fail "broker.email.tls=none would send the password in broker.email.existingSecret unencrypted" -}}
{{- end -}}
{{- if and $uses $e.host -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.broker.image "key" "broker.image" "name" "broker" "max" "1.20.1" "value" "broker.email" "effect" "send no mail") -}}
- name: SMTP_HOST
  value: {{ $e.host | quote }}
- name: SMTP_PORT
  value: {{ $e.port | default 587 | quote }}
- name: SMTP_TLS
  value: {{ $e.tls | default "starttls" | quote }}
- name: SMTP_FROM
  value: {{ $e.from | quote }}
{{- if $e.existingSecret }}
- name: SMTP_LOGIN
  value: "true"
- name: SMTP_USERNAME
  valueFrom:
    secretKeyRef:
      name: {{ $e.existingSecret }}
      key: {{ $e.usernameKey | default "username" }}
      optional: true
- name: SMTP_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ $e.existingSecret }}
      key: {{ $e.passwordKey | default "password" }}
      optional: true
{{- end }}
{{- if .Values.broker.reports }}
- name: REPORTS
  value: {{ .Values.broker.reports | toJson | quote }}
{{- end }}
{{- end -}}
{{- end -}}

{{/*
Parts that send the Broker data, for its GET /setup (broker/src/setup.rs).
*/}}
{{- define "kguardian.setupParts" -}}
{{- $on := list -}}
{{- $sc := .Values.supplychain | default dict -}}
{{- if and (include "kguardian.supplychainEnabled" .) ($sc.brokerIngest | default dict).enabled -}}
{{- if or ($sc.grype | default dict).enabled (dig "sources" "trivyOperator" "enabled" false $sc) -}}{{- $on = append $on "vulnerabilities" -}}{{- end -}}
{{- if ($sc.signatureDiscovery | default dict).enabled -}}{{- $on = append $on "signatures" -}}{{- end -}}
{{- end -}}
{{- if include "kguardian.nodeCatalogEnabled" . -}}{{- $on = append $on "nodeCatalog" -}}{{- end -}}
{{- if include "kguardian.malwareEnabled" . -}}{{- $on = append $on "malware" -}}{{- end -}}
{{- if (.Values.controller.nodeChecks | default dict).enabled -}}{{- $on = append $on "nodeChecks" -}}{{- end -}}
{{- if include "kguardian.rbacInventoryEnabled" . -}}{{- $on = append $on "rbac" -}}{{- end -}}
{{- if include "kguardian.netpolInventoryEnabled" . -}}{{- $on = append $on "networkPolicies" -}}{{- end -}}
{{- if include "kguardian.outsideAccessEnabled" . -}}{{- $on = append $on "outsideAccess" -}}{{- end -}}
{{- if include "kguardian.configMapSecretsEnabled" . -}}{{- $on = append $on "configMapSecrets" -}}{{- end -}}
{{- if (.Values.database.backup | default dict).enabled -}}{{- $on = append $on "backup" -}}{{- end -}}
{{- if include "kguardian.scimOn" . -}}{{- $on = append $on "people" -}}{{- end -}}
{{- join "," $on -}}
{{- end -}}

{{/*
RBAC inventory in the evaluator: "true" or "". Used by the evaluator
Deployment, its ClusterRole, the broker's tokens and the broker
NetworkPolicy, so they cannot disagree. Missing values (--reuse-values from
an older release) read as off.
*/}}
{{- define "kguardian.rbacInventoryEnabled" -}}
{{- if and .Values.evaluator.enabled (.Values.evaluator.rbacInventory | default dict).enabled -}}true{{- end -}}
{{- end -}}

{{/*
Network policy inventory in the evaluator: "true" or "". Same uses.
*/}}
{{- define "kguardian.netpolInventoryEnabled" -}}
{{- if and .Values.evaluator.enabled (.Values.evaluator.networkPolicyInventory | default dict).enabled -}}true{{- end -}}
{{- end -}}

{{/*
Outside access inventory in the evaluator: "true" or "". Same uses.
*/}}
{{- define "kguardian.outsideAccessEnabled" -}}
{{- if and .Values.evaluator.enabled (.Values.evaluator.outsideAccess | default dict).enabled -}}true{{- end -}}
{{- end -}}

{{/*
Image admission policies, whose list the evaluator keeps: "true" or "".
*/}}
{{- define "kguardian.admissionImagesEnabled" -}}
{{- if ((.Values.admissionPolicies | default dict).images | default dict).enabled -}}true{{- end -}}
{{- end -}}

{{/*
The ConfigMap the evaluator keeps for the image admission policies.
*/}}
{{- define "kguardian.admissionImagesConfigMap" -}}
{{- printf "%s-admission-images" (include "kguardian.name" .) -}}
{{- end -}}

{{/*
Counting agent writes by the node they come from: "true" or "". Used by the
broker, the controller and the evaluator, so they cannot disagree.
*/}}
{{- define "kguardian.nodeIdentityEnabled" -}}
{{- if (.Values.broker.auth.nodeIdentity | default dict).enabled -}}true{{- end -}}
{{- end -}}

{{/*
Guard: the evaluator says where pods run, and on an open broker any pod could.
*/}}
{{- define "kguardian.nodeIdentityGuard" -}}
{{- $ni := .Values.broker.auth.nodeIdentity | default dict -}}
{{- if and $ni.refuse (not $ni.enabled) -}}
{{- fail "broker.auth.nodeIdentity.refuse=true requires broker.auth.nodeIdentity.enabled=true" -}}
{{- end -}}
{{- if include "kguardian.nodeIdentityEnabled" . -}}
{{- if or (not .Values.broker.auth.enabled) (eq (include "kguardian.brokerAuthMode" .) "shared") -}}
{{- fail "broker.auth.nodeIdentity.enabled=true requires broker.auth.enabled=true with broker.auth.mode=scoped: otherwise any pod could tell the broker where pods run. Add an rbac key to the auth Secret." -}}
{{- end -}}
{{- if not .Values.evaluator.enabled -}}
{{- fail "broker.auth.nodeIdentity.enabled=true requires evaluator.enabled=true: the evaluator tells the broker which node each pod runs on." -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Search for secrets in ConfigMaps by the evaluator: "true" or "". Same uses.
*/}}
{{- define "kguardian.configMapSecretsEnabled" -}}
{{- if and .Values.evaluator.enabled (.Values.evaluator.configMapSecrets | default dict).enabled -}}true{{- end -}}
{{- end -}}

{{/*
The provider the evaluator asks about this cluster: eks, gke, aks or "".
*/}}
{{- define "kguardian.managedClusterProvider" -}}
{{- if .Values.evaluator.enabled -}}{{- (.Values.evaluator.managedCluster | default dict).provider | default "" -}}{{- end -}}
{{- end -}}

{{/*
Guard: each provider needs its own settings, and on an open broker any pod
could report the cluster as safe.
*/}}
{{- define "kguardian.managedClusterGuard" -}}
{{- with include "kguardian.managedClusterProvider" . -}}
{{- $m := $.Values.evaluator.managedCluster -}}
{{- $needs := dict "eks" (list "region" "name") "gke" (list "project" "region" "name") "aks" (list "resourceID") -}}
{{- if not (hasKey $needs .) -}}
{{- fail (printf "evaluator.managedCluster.provider=%q must be eks, gke or aks" .) -}}
{{- end -}}
{{- $provider := . -}}
{{- range get $needs $provider -}}
{{- if not (get $m .) -}}
{{- fail (printf "evaluator.managedCluster.provider=%s requires evaluator.managedCluster.%s" $provider .) -}}
{{- end -}}
{{- end -}}
{{- if or (not $.Values.broker.auth.enabled) (eq (include "kguardian.brokerAuthMode" $) "shared") -}}
{{- fail "evaluator.managedCluster requires broker.auth.enabled=true with broker.auth.mode=scoped: the results say where the cluster is weak, and any pod could report it as safe. Add an rbac key to the auth Secret." -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Guard: the findings say where passwords are, and on an open broker any pod
could read them or report itself clean.
*/}}
{{- define "kguardian.configMapSecretsAuthGuard" -}}
{{- if include "kguardian.configMapSecretsEnabled" . -}}
{{- if or (not .Values.broker.auth.enabled) (eq (include "kguardian.brokerAuthMode" .) "shared") -}}
{{- fail "evaluator.configMapSecrets.enabled=true requires broker.auth.enabled=true with broker.auth.mode=scoped: the findings say where passwords are, and any pod could report a workload as clean. Add an rbac key to the auth Secret." -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Guard: on an open broker any pod could report itself out of reach.
*/}}
{{- define "kguardian.outsideAccessGuard" -}}
{{- if include "kguardian.outsideAccessEnabled" . -}}
{{- if or (not .Values.broker.auth.enabled) (eq (include "kguardian.brokerAuthMode" .) "shared") -}}
{{- fail "evaluator.outsideAccess.enabled=true requires broker.auth.enabled=true with broker.auth.mode=scoped: otherwise any component, or any pod, could report a workload as out of reach. Add an rbac key to the auth Secret." -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Guard: on an open broker any pod could report itself protected.
*/}}
{{- define "kguardian.netpolInventoryAuthGuard" -}}
{{- if include "kguardian.netpolInventoryEnabled" . -}}
{{- if or (not .Values.broker.auth.enabled) (eq (include "kguardian.brokerAuthMode" .) "shared") -}}
{{- fail "evaluator.networkPolicyInventory.enabled=true requires broker.auth.enabled=true with broker.auth.mode=scoped: otherwise any component, or any pod, could report a workload as protected. Add an rbac key to the auth Secret." -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Guard: the inventory says which workloads can take over the cluster, and an
unauthenticated broker would let any pod post a clean one over it.
*/}}
{{- define "kguardian.rbacInventoryAuthGuard" -}}
{{- if include "kguardian.rbacInventoryEnabled" . -}}
{{- if not .Values.broker.auth.enabled -}}
{{- fail "evaluator.rbacInventory.enabled=true requires broker.auth.enabled=true: the RBAC inventory shows which workloads could take over the cluster and accepts reports, so it is never served without authentication." -}}
{{- end -}}
{{- if eq (include "kguardian.brokerAuthMode" .) "shared" -}}
{{- fail "evaluator.rbacInventory.enabled=true requires broker.auth.mode=scoped: in shared mode every component holds the same token, so any of them could post RBAC reports. Add an rbac key to the auth Secret and use scoped mode." -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Guard: scans come from outside the cluster with a token of their own, which
only scoped auth has.
*/}}
{{- define "kguardian.ciScansAuthGuard" -}}
{{- if (.Values.broker.ciScans | default dict).enabled -}}
{{- if or (not .Values.broker.auth.enabled) (eq (include "kguardian.brokerAuthMode" .) "shared") -}}
{{- fail "broker.ciScans.enabled=true requires broker.auth.enabled=true with broker.auth.mode=scoped: CI posts scans with a token that can do nothing else. Add a ci key to the auth Secret." -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Guard: the access log tells callers apart by their token.
*/}}
{{- define "kguardian.accessLogGuard" -}}
{{- $log := .Values.broker.accessLog | default dict -}}
{{- if $log.enabled -}}
{{- if or (not .Values.broker.auth.enabled) (eq (include "kguardian.brokerAuthMode" .) "shared") -}}
{{- fail "broker.accessLog.enabled=true requires broker.auth.enabled=true with broker.auth.mode=scoped: the log tells callers apart by their token, and only the admin and audit tokens read it." -}}
{{- end -}}
{{- if and (hasKey $log "retentionDays") (lt ($log.retentionDays | int) 1) -}}
{{- fail "broker.accessLog.retentionDays must be at least 1. To stop logging set broker.accessLog.enabled=false." -}}
{{- end -}}
{{- end -}}
{{- $forward := $log.forward | default dict -}}
{{- if eq ($forward.enabled | toString) "true" -}}
{{- if not $log.enabled -}}
{{- fail "broker.accessLog.forward.enabled=true requires broker.accessLog.enabled=true: there is nothing to send otherwise" -}}
{{- end -}}
{{- if not $forward.existingSecret -}}
{{- fail "broker.accessLog.forward.existingSecret is required when broker.accessLog.forward.enabled=true: a Secret with the receiver's address under `url` and its token under `token`" -}}
{{- end -}}
{{- if not (has ($forward.format | default "json") (list "json" "ndjson" "splunk")) -}}
{{- fail "broker.accessLog.forward.format must be json, ndjson or splunk" -}}
{{- end -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.broker.image "key" "broker.image" "name" "broker" "max" "1.20.1" "value" "broker.accessLog.forward.enabled" "effect" "send nothing on") -}}
{{- end -}}
{{- end -}}

{{/*
The rbac token as env var .name, for the Broker and the evaluator alike.
optional: with the key missing both still start, the Broker refuses the
posts and the evaluator logs it. The guard above has required scoped auth.
*/}}
{{- define "kguardian.rbacTokenEnv" -}}
- name: {{ .name }}
  valueFrom:
    secretKeyRef:
      name: {{ include "kguardian.brokerAuthSecret" .root }}
      key: {{ (.root.Values.broker.auth.keys | default dict).rbac | default "rbac" }}
      optional: true
{{- end -}}

{{/*
True when node SBOM cataloging is on. A values file without the
nodeCatalog block (or with it set to null) reads as off.
*/}}
{{- define "kguardian.nodeCatalogEnabled" -}}
{{- $nc := .Values.nodeCatalog | default dict -}}
{{- if and (kindIs "map" $nc) $nc.enabled -}}true{{- end -}}
{{- end -}}

{{/*
The Secret key holding the catalog token. Defaults to "catalog" when the
key is unset, which is what `helm upgrade --reuse-values` from a release
before nodeCatalog existed leaves behind.
*/}}
{{- define "kguardian.catalogKey" -}}
{{- ((.Values.broker.auth.keys | default dict).catalog | default "catalog") -}}
{{- end -}}

{{/*
BROKER_TOKEN_CATALOG from the auth Secret's catalog key, for the Broker
and the Controller alike. optional: a missing key makes the Broker answer
the catalog routes 503 and the Controller idle, instead of a pod that
never starts. Only rendered when nodeCatalog.enabled (the guard below has
already required scoped auth).
*/}}
{{- define "kguardian.catalogTokenEnv" -}}
- name: BROKER_TOKEN_CATALOG
  valueFrom:
    secretKeyRef:
      name: {{ include "kguardian.brokerAuthSecret" . }}
      key: {{ include "kguardian.catalogKey" . }}
      optional: true
{{- end -}}

{{/*
kguardian.quantityBytes: a Kubernetes memory quantity in bytes, from a
string ("640Mi", "1Gi", "512M", "268435456") or a number (YAML reads
671088640 as a float). Binary (Ki..Ei) and decimal (k..E) suffixes are
accepted; "m" (milli) and anything else fail, naming the value.
Usage: include "kguardian.quantityBytes" (dict "q" "640Mi" "name" "nodeCatalog.worker.resources.limits.memory")
*/}}
{{- define "kguardian.quantityBytes" -}}
{{- $q := .q -}}
{{- if or (kindIs "float64" $q) (kindIs "int" $q) (kindIs "int64" $q) -}}
{{- $q = $q | int64 | toString -}}
{{- end -}}
{{- $q = toString $q | trim -}}
{{- $re := "^([0-9]+(\\.[0-9]+)?)(Ki|Mi|Gi|Ti|Pi|Ei|k|K|M|G|T|P|E)?$" -}}
{{- if not (regexMatch $re $q) -}}
{{- fail (printf "%s: %q is not a memory quantity in bytes (for example 671088640, 640Mi or 1Gi; the milli suffix m is not a byte count)" .name $q) -}}
{{- end -}}
{{- $units := dict "" 1.0 "Ki" 1024.0 "Mi" 1048576.0 "Gi" 1073741824.0 "Ti" 1099511627776.0 "Pi" 1125899906842624.0 "Ei" 1152921504606846976.0 "k" 1000.0 "K" 1000.0 "M" 1000000.0 "G" 1000000000.0 "T" 1000000000000.0 "P" 1000000000000000.0 "E" 1000000000000000000.0 -}}
{{- $num := regexReplaceAll $re $q "${1}" | float64 -}}
{{- $unit := regexReplaceAll $re $q "${3}" -}}
{{- printf "%d" (mulf $num (get $units $unit) | floor | int64) -}}
{{- end -}}

{{/*
kguardian.workerBytes: a cataloger size (memoryLimit, tmpLimit) in bytes.
Whole bytes (a number or a string) or Ki/Mi/Gi/Ti. The chart hands the
worker plain bytes, so it never parses a suffix itself.
Usage: include "kguardian.workerBytes" (dict "q" "640Mi" "name" "nodeCatalog.worker.memoryLimit")
*/}}
{{- define "kguardian.workerBytes" -}}
{{- $q := .q -}}
{{- if or (kindIs "float64" $q) (kindIs "int" $q) (kindIs "int64" $q) -}}
{{- $q = $q | int64 | toString -}}
{{- end -}}
{{- $q = toString $q | trim -}}
{{- if not (regexMatch "^[1-9][0-9]*(Ki|Mi|Gi|Ti)?$" $q) -}}
{{- fail (printf "%s must be a whole number of bytes or a whole number of Ki, Mi, Gi or Ti (Pi, Ei, decimal suffixes, fractions and m are not accepted), got %q" .name $q) -}}
{{- end -}}
{{- include "kguardian.quantityBytes" (dict "q" $q "name" .name) -}}
{{- end -}}

{{/*
"true" when the supplychain node SBOM source is on:
supplychain.sources.node.enabled when set to true or false, otherwise
(null, "", or absent, as after `helm upgrade --reuse-values` from an older
release) nodeCatalog.enabled.
*/}}
{{- define "kguardian.supplychainNodeSource" -}}
{{- $v := dig "sources" "node" "enabled" nil (.Values.supplychain | default dict) -}}
{{- if or (kindIs "invalid" $v) (eq (toString $v) "") -}}
{{- include "kguardian.nodeCatalogEnabled" . -}}
{{- else if eq (toString $v) "true" -}}true
{{- end -}}
{{- end -}}

{{/*
kguardian.durationSeconds: a Go duration ("5m", "1h30m", "90s", "250ms")
in seconds, as Go's time.ParseDuration reads it (ns, us, µs, ms, s, m, h;
fractions allowed; plain "0" is zero). Fails naming the value otherwise.
Usage: include "kguardian.durationSeconds" (dict "d" "5m" "name" "supplychain.sources.node.interval") | float64
*/}}
{{- define "kguardian.durationSeconds" -}}
{{- $d := toString .d | trim -}}
{{- if eq $d "0" -}}
0
{{- else -}}
{{- $re := "([0-9]+(\\.[0-9]*)?|\\.[0-9]+)(ns|us|µs|ms|s|m|h)" -}}
{{- $parts := regexFindAll $re $d -1 -}}
{{- if or (not $parts) (ne (join "" $parts) $d) -}}
{{- fail (printf "%s: %q is not a duration (for example 5m, 1h30m or 90s)" .name $d) -}}
{{- end -}}
{{- $units := dict "ns" 0.000000001 "us" 0.000001 "µs" 0.000001 "ms" 0.001 "s" 1.0 "m" 60.0 "h" 3600.0 -}}
{{- $total := 0.0 -}}
{{- range $parts -}}
{{- $total = addf $total (mulf (regexReplaceAll $re . "${1}" | float64) (get $units (regexReplaceAll $re . "${3}"))) -}}
{{- end -}}
{{- $total -}}
{{- end -}}
{{- end -}}

{{/*
The image that has freshclam.
*/}}
{{- define "kguardian.freshclamImage" -}}
{{- $i := .Values.nodeCatalog.malware.freshclam.image -}}
{{- if $i.sha -}}{{ $i.repository }}@{{ $i.sha }}{{- else -}}{{ $i.repository }}:{{ $i.tag }}{{- end -}}
{{- end -}}

{{/*
"true" when container files are compared with malware signatures.
*/}}
{{- define "kguardian.malwareEnabled" -}}
{{- $m := dig "malware" dict (.Values.nodeCatalog | default dict) | default dict -}}
{{- if eq (toString $m.enabled) "true" -}}
{{- if ne (include "kguardian.nodeCatalogEnabled" .) "true" -}}
{{- fail "nodeCatalog.malware.enabled=true requires nodeCatalog.enabled=true: the node cataloger is what reads the containers' files." -}}
{{- end -}}
{{- if not (and .Values.supplychain.enabled .Values.supplychain.brokerIngest.enabled) -}}
{{- fail "nodeCatalog.malware.enabled=true requires supplychain.enabled=true and supplychain.brokerIngest.enabled=true: supplychain downloads the signatures and gives them to the Broker." -}}
{{- end -}}
true
{{- end -}}
{{- end -}}

{{/*
kguardian.nodeCatalog: the nodeCatalog values, resolved and validated, as
JSON (callers use `include "kguardian.nodeCatalog" . | fromJson`). Every
key falls back to the same default as values.yaml, so a partial block
renders: `helm upgrade --reuse-values` from a release before nodeCatalog
existed keeps that release's values, and `--set nodeCatalog.enabled=true`
then leaves every other key unset. Numbers come back as decimal strings
ready to render; sizes in bytes. When enabled, a configuration that could
not work or is unsafe fails here, at template time.

Keep the defaults below in step with values.yaml `nodeCatalog`
(test/helm-values-compat.sh section 17 renders both and compares). The
cataloger tag is bumped by Renovate together with values.yaml's (the
customManager in .github/renovate.json5 matches this exact line).
*/}}
{{- define "kguardian.nodeCatalog" -}}
{{- $u := .Values.nodeCatalog | default dict -}}
{{- if not (kindIs "map" $u) -}}{{- $u = dict -}}{{- end -}}
{{- $uw := $u.worker | default dict -}}
{{- $ui := $uw.image | default dict -}}
{{- $d := dict "enabled" false "epoch" 2 "grants" true "retentionDays" 14 "maxEpoch" 1000 "maxHoldSeconds" 7200 "scanTimeoutSeconds" 600 "maxFiles" 2000000 "maxComponents" 50000 "minScanIntervalSeconds" 30 "pressureThreshold" 40 "maxPressureDeferSeconds" 1800 "readOnlyClone" false "nodePackages" false -}}
{{- $dw := dict "memoryLimit" "640Mi" "tmpLimit" "192Mi" "logLevel" "info" "resources" (dict "requests" (dict "cpu" "50m" "memory" "512Mi") "limits" (dict "cpu" "500m" "memory" "1Gi")) "seLinuxOptions" (dict "type" "container_t" "level" "s0-s0:c0.c1023") "appArmorProfile" (dict) -}}
{{- $di := dict "repository" "ghcr.io/kguardian-dev/kguardian/cataloger" "pullPolicy" "IfNotPresent" "tag" "v0.2.0" "sha" "" -}}
{{- $v := dict -}}
{{- range $k, $def := $d -}}
{{- $_ := set $v $k (ternary (get $u $k) $def (and (hasKey $u $k) (not (kindIs "invalid" (get $u $k))))) -}}
{{- end -}}
{{- $w := dict -}}
{{- range $k, $def := $dw -}}
{{- $_ := set $w $k (ternary (get $uw $k) $def (and (hasKey $uw $k) (not (kindIs "invalid" (get $uw $k))))) -}}
{{- end -}}
{{- $img := dict -}}
{{- range $k, $def := $di -}}
{{- $_ := set $img $k (ternary (get $ui $k) $def (and (hasKey $ui $k) (not (kindIs "invalid" (get $ui $k)))) | toString) -}}
{{- end -}}
{{- $out := dict "enabled" (eq (include "kguardian.nodeCatalogEnabled" .) "true") -}}
{{- range $k := list "epoch" "retentionDays" "maxEpoch" "maxHoldSeconds" "scanTimeoutSeconds" "maxFiles" "maxComponents" "minScanIntervalSeconds" "pressureThreshold" "maxPressureDeferSeconds" -}}
{{- $_ := set $out $k (get $v $k | int64 | toString) -}}
{{- end -}}
{{- $_ := set $out "grants" (ne (toString $v.grants) "false") -}}
{{- $_ := set $out "readOnlyClone" (eq (toString $v.readOnlyClone) "true") -}}
{{- $_ := set $out "nodePackages" (eq (toString $v.nodePackages) "true") -}}
{{- $_ := set $out "catalogKey" (include "kguardian.catalogKey" .) -}}
{{- $mem := "" -}}
{{- $tmp := "" -}}
{{- if $out.enabled -}}
{{- $mem = include "kguardian.workerBytes" (dict "q" $w.memoryLimit "name" "nodeCatalog.worker.memoryLimit") -}}
{{- $tmp = include "kguardian.workerBytes" (dict "q" $w.tmpLimit "name" "nodeCatalog.worker.tmpLimit") -}}
{{- end -}}
{{- $_ := set $out "worker" (dict "image" $img "memoryLimitBytes" $mem "tmpLimitBytes" $tmp "logLevel" (toString $w.logLevel) "resources" $w.resources "seLinuxOptions" $w.seLinuxOptions "appArmorProfile" $w.appArmorProfile) -}}
{{- if $out.enabled -}}
{{- if not .Values.broker.auth.enabled -}}
{{- fail "nodeCatalog.enabled=true requires broker.auth.enabled=true: the catalog routes accept SBOM uploads and are never served without authentication. See docs: Node catalog." -}}
{{- end -}}
{{- if eq (include "kguardian.brokerAuthMode" .) "shared" -}}
{{- fail "nodeCatalog.enabled=true requires broker.auth.mode=scoped: the catalog token must be its own scope, held by the Controller only. Add a catalog key to the auth Secret and use scoped mode." -}}
{{- end -}}
{{- $maxEpoch := $out.maxEpoch | int64 -}}
{{- $epoch := $out.epoch | int64 -}}
{{- if lt $maxEpoch 1 -}}
{{- fail (printf "nodeCatalog.maxEpoch must be at least 1 (got %v)" $v.maxEpoch) -}}
{{- end -}}
{{- if or (lt $epoch 1) (gt $epoch $maxEpoch) -}}
{{- fail (printf "nodeCatalog.epoch must be between 1 and nodeCatalog.maxEpoch (%d), got %v: the Broker refuses claims above its NODE_CATALOG_MAX_EPOCH with 422 and the Controller stops cataloging. Raise nodeCatalog.maxEpoch first." $maxEpoch $v.epoch) -}}
{{- end -}}
{{- $timeout := $out.scanTimeoutSeconds | int64 -}}
{{- if or (lt $timeout 10) (gt $timeout 1800) -}}
{{- fail (printf "nodeCatalog.scanTimeoutSeconds must be between 10 and 1800, got %v" $v.scanTimeoutSeconds) -}}
{{- end -}}
{{- $hold := $out.maxHoldSeconds | int64 -}}
{{- if or (lt $hold 900) (le $hold $timeout) -}}
{{- fail (printf "nodeCatalog.maxHoldSeconds must be at least 900 (the claim lease) and above nodeCatalog.scanTimeoutSeconds (%d), got %v: a claim that cannot be renewed through one scan is lost every time." $timeout $v.maxHoldSeconds) -}}
{{- end -}}
{{- with (($w.resources | default dict).limits | default dict).memory -}}
{{- $limit := include "kguardian.quantityBytes" (dict "q" . "name" "nodeCatalog.worker.resources.limits.memory") | int64 -}}
{{- $need := add ($mem | int64) ($tmp | int64) 134217728 -}}
{{- if lt $limit $need -}}
{{- fail (printf "nodeCatalog.worker.resources.limits.memory (%d bytes) must hold memoryLimit (%s bytes) + tmpLimit (%s bytes) + 128Mi, %d bytes in all: the memory-backed /tmp counts against the limit, and a cgroup OOM kill takes the whole worker (memory.oom.group) instead of failing one scan. Raise the limit or lower memoryLimit/tmpLimit." $limit $mem $tmp $need) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{/*
Client-side token env: BROKER_AUTH_TOKEN holding the one token this
component presents. Emits nothing unless broker.auth.enabled.
scope is one of read | ingest | supplychain.
  controller  → ingest (also grants read: /pod/list, seccomp profiles)
  frontend    → read   (injected server-side by the /api proxy)
  llm-bridge  → read
  supplychain → supplychain
Usage: {{- include "kguardian.brokerAuthClientEnv" (dict "root" $ "scope" "read") | nindent 12 }}
*/}}
{{- define "kguardian.brokerAuthClientEnv" -}}
{{- $root := .root -}}
{{- if $root.Values.broker.auth.enabled -}}
{{- if not (has .scope (list "read" "ingest" "supplychain")) -}}
{{- fail (printf "kguardian.brokerAuthClientEnv: unknown scope %q" .scope) -}}
{{- end -}}
{{- $key := $root.Values.broker.auth.secretKey -}}
{{- if eq (include "kguardian.brokerAuthMode" $root) "scoped" -}}
{{- $key = index $root.Values.broker.auth.keys .scope -}}
{{- end -}}
- name: BROKER_AUTH_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "kguardian.brokerAuthSecret" $root }}
      key: {{ $key }}
{{- end -}}
{{- end -}}

{{/*
Deprecated alias kept so an out-of-tree template that still includes it
renders; it now emits the least-privilege (read) client token.
*/}}
{{- define "kguardian.brokerAuthEnv" -}}
{{- include "kguardian.brokerAuthClientEnv" (dict "root" . "scope" "read") -}}
{{- end -}}

{{/*
AI-path component gate. ai.enabled=true turns
on the assistant with one value. The assistant is a single
workload — llm-bridge runs the tools and policy/seccomp generation in-process,
so the retired mcp-server and advisor-serve components no longer render. The
per-component `llmBridge.enabled` flag still works and remains the way to
switch the component on; this helper ORs the two so existing values files
render identically. Truthy = non-empty string.
Usage: {{- if include "kguardian.llmBridgeEnabled" . }}
*/}}
{{- define "kguardian.llmBridgeEnabled" -}}
{{- if or .Values.ai.enabled .Values.llmBridge.enabled }}true{{- end -}}
{{- end -}}

{{/*
AI provider env. The one-line provider path:
ai.provider + ai.secret inject the correct env var for the chosen LLM provider
from a single operator-supplied Secret. Emits nothing unless ai.provider is set.
The per-provider llmBridge.secrets.* blocks remain and are additive, so an
existing values file keeps working unchanged.
Usage: {{- include "kguardian.aiProviderEnv" . | nindent 12 }}
*/}}
{{- define "kguardian.aiProviderEnv" -}}
{{- $provider := .Values.ai.provider | default "" -}}
{{- if $provider -}}
{{- $envByProvider := dict "openai" "OPENAI_API_KEY" "anthropic" "ANTHROPIC_API_KEY" "gemini" "GOOGLE_API_KEY" "copilot" "GITHUB_TOKEN" -}}
{{- $envName := index $envByProvider $provider -}}
{{- if not $envName -}}
{{- fail (printf "ai.provider must be one of openai|anthropic|gemini|copilot, got %q" $provider) -}}
{{- end -}}
- name: {{ $envName }}
  valueFrom:
    secretKeyRef:
      name: {{ required "ai.secret is required when ai.provider is set" .Values.ai.secret }}
      key: {{ .Values.llmBridge.secrets.keyName }}
      optional: true
{{- end -}}
{{- end -}}

{{/*
AI endpoint env: base URL and default model for the provider named by
ai.provider. Keyed identically to `kguardian.aiProviderEnv` above so one
`ai.provider` value drives the key, the endpoint, and the model together.

These are plain values, not secrets — which is why they live on ai.* and NOT
under llmBridge.secrets.*. Each is emitted only when non-empty (whitespace
counts as empty), so a default install renders exactly the env block it
rendered before these keys existed.

The bridge appends its request path to the base URL verbatim and never
adjusts a /v1 segment; see llm-bridge/src/providers/baseUrl.ts for why.
Usage: {{- include "kguardian.aiEndpointEnv" . | nindent 12 }}
*/}}
{{- define "kguardian.aiEndpointEnv" -}}
{{- $provider := .Values.ai.provider | default "" -}}
{{- $baseUrl := .Values.ai.baseUrl | default "" | toString | trim -}}
{{- $model := .Values.ai.model | default "" | toString | trim -}}
{{- if and (not $provider) (or $baseUrl $model) -}}
{{- fail "ai.baseUrl and ai.model require ai.provider to be set — without it the chart cannot know which provider's env var to write, and the value would be silently ignored. Set ai.provider (openai|anthropic|gemini|copilot), or use llmBridge.env to set the provider env var directly." -}}
{{- end -}}
{{- if $provider -}}
{{- /* Note the deliberate asymmetry for gemini: the API key env var is
       GOOGLE_API_KEY (see aiProviderEnv) while the base and model are
       GEMINI_*. The bridge reads exactly these names — do not "fix" it. */ -}}
{{- $baseUrlByProvider := dict "openai" "OPENAI_BASE_URL" "anthropic" "ANTHROPIC_BASE_URL" "gemini" "GEMINI_BASE_URL" "copilot" "COPILOT_BASE_URL" -}}
{{- $modelByProvider := dict "openai" "OPENAI_MODEL" "anthropic" "ANTHROPIC_MODEL" "gemini" "GEMINI_MODEL" "copilot" "COPILOT_MODEL" -}}
{{- if $baseUrl }}
- name: {{ index $baseUrlByProvider $provider }}
  value: {{ $baseUrl | quote }}
{{- end }}
{{- if $model }}
- name: {{ index $modelByProvider $provider }}
  value: {{ $model | quote }}
{{- end }}
{{- end -}}
{{- end -}}

{{/*
Whether an image is one the chart can tell the version of, and whether that
version is at or below a given release. Used to refuse a value that the image
about to be deployed would ignore.

The image is resolved the way the Deployments resolve it: `image.sha` wins and
pins a digest, otherwise `image.tag` is used (there is no chart-wide default
and no appVersion fallback in this chart). A digest, and a tag that is not a
version (latest, main, a PR or sha build), say nothing about what the image
contains, so they are "unknown" and the caller lets them through. A version
is compared on its three numbers, so 1.13.2-rc.1 counts as 1.13.2.

Prints "unknown", "old" (at or below `max`) or "new".
Usage: include "kguardian.imageAge" (dict "image" .Values.llmBridge.image "max" "1.13.2")
*/}}
{{- define "kguardian.imageAge" -}}
{{- $image := .image | default dict -}}
{{- $re := "^v?([0-9]+)\\.([0-9]+)\\.([0-9]+)([-+].*)?$" -}}
{{- $tag := $image.tag | default "" | toString | trim -}}
{{- if or $image.sha (not (regexMatch $re $tag)) -}}
unknown
{{- else -}}
{{- $have := list (regexReplaceAll $re $tag "${1}" | int64) (regexReplaceAll $re $tag "${2}" | int64) (regexReplaceAll $re $tag "${3}" | int64) -}}
{{- $max := list (regexReplaceAll $re .max "${1}" | int64) (regexReplaceAll $re .max "${2}" | int64) (regexReplaceAll $re .max "${3}" | int64) -}}
{{- $older := or (lt (index $have 0) (index $max 0)) (and (eq (index $have 0) (index $max 0)) (or (lt (index $have 1) (index $max 1)) (and (eq (index $have 1) (index $max 1)) (le (index $have 2) (index $max 2))))) -}}
{{- if $older -}}old{{- else -}}new{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Refuses the render when a value is set and the image that has to honour it is
a release that ignores it. Without this the chart would deploy the setting
onto an image that never reads it: the values file says the route takes a
token, or the list is enforced, and nothing does. An image the chart cannot
tell the version of (see kguardian.imageAge) renders: NOTES then say it was
not checked.
Usage: include "kguardian.requireImageNewerThan" (dict "image" .Values.llmBridge.image "key" "llmBridge.image" "name" "llm-bridge" "max" "1.13.2" "value" "ai.allowedModels" "effect" "ignore ALLOWED_MODELS, so the list would not be enforced")
*/}}
{{- define "kguardian.requireImageNewerThan" -}}
{{- if eq (include "kguardian.imageAge" (dict "image" .image "max" .max)) "old" -}}
{{- fail (printf "%s is set, but %s.tag is %s, and %s v%s and older %s. Needed: %s image newer than v%s. Set %s.tag to a newer release, or unset %s. (A tag that is not a version, and an image pinned with %s.sha, are not checked.)" .value .key (toString .image.tag) .name .max .effect .name .max .key .value .key) -}}
{{- end -}}
{{- end -}}

{{/*
Guard: features that came after broker 1.20.1, controller 1.17.2, frontend
1.21.1, evaluator 0.5.2, supplychain 0.2.2 and cataloger 0.1.4. Older images do
not know their settings and say nothing: with an old Controller, a guard in
`block` would refuse nothing. That happens after an upgrade that keeps the old
tags (--reuse-values, a copied values file, pinned tags).
Features with a guard of their own above are not repeated here.
*/}}
{{- define "kguardian.oldImagesGuard" -}}
{{- $v := .Values -}}
{{- $c := $v.controller -}}
{{- $nc := $v.nodeCatalog | default dict -}}
{{- $images := dict
  "broker" (dict "image" $v.broker.image "key" "broker.image" "max" "1.20.1")
  "controller" (dict "image" $c.image "key" "controller.image" "max" "1.17.2")
  "frontend" (dict "image" $v.frontend.image "key" "frontend.image" "max" "1.21.1")
  "evaluator" (dict "image" $v.evaluator.image "key" "evaluator.image" "max" "0.5.2")
  "supplychain" (dict "image" $v.supplychain.image "key" "supplychain.image" "max" "0.2.2")
  "cataloger" (dict "image" (($nc.worker | default dict).image | default dict) "key" "nodeCatalog.worker.image" "max" "0.1.4")
-}}
{{- $needs := list
  (list "controller.execGuard.mode" (ne (($c.execGuard | default dict).mode | default "off" | toString) "off") (list "controller" "broker"))
  (list "controller.connectionGuard.mode" (ne (include "kguardian.connectionGuardMode" .) "off") (list "controller" "evaluator" "broker"))
  (list "controller.dnsNames.enabled" ($c.dnsNames | default dict).enabled (list "controller" "broker"))
  (list "controller.fileChanges.enabled" ($c.fileChanges | default dict).enabled (list "controller" "broker"))
  (list "controller.nodeChecks.enabled" ($c.nodeChecks | default dict).enabled (list "controller" "broker"))
  (list "nodeCatalog.nodePackages" (and $nc.enabled $nc.nodePackages) (list "controller" "cataloger" "supplychain" "broker"))
  (list "nodeCatalog.malware.enabled" (include "kguardian.malwareEnabled" .) (list "controller" "cataloger" "supplychain" "broker"))
  (list "broker.alerts.enabled" ($v.broker.alerts | default dict).enabled (list "broker"))
  (list "broker.ciScans.enabled" ($v.broker.ciScans | default dict).enabled (list "broker"))
  (list "broker.accessLog.enabled" ($v.broker.accessLog | default dict).enabled (list "broker"))
  (list "broker.auth.nodeIdentity.enabled" (include "kguardian.nodeIdentityEnabled" .) (list "broker" "controller"))
  (list "frontend.clusters" $v.frontend.clusters (list "frontend"))
  (list "evaluator.rbacInventory.enabled" (include "kguardian.rbacInventoryEnabled" .) (list "evaluator" "broker"))
  (list "evaluator.networkPolicyInventory.enabled" (include "kguardian.netpolInventoryEnabled" .) (list "evaluator" "broker"))
  (list "evaluator.outsideAccess.enabled" (include "kguardian.outsideAccessEnabled" .) (list "evaluator" "broker"))
  (list "evaluator.configMapSecrets.enabled" (include "kguardian.configMapSecretsEnabled" .) (list "evaluator" "broker"))
  (list "evaluator.managedCluster.provider" (include "kguardian.managedClusterProvider" .) (list "evaluator" "broker"))
  (list "admissionPolicies.images.enabled" (include "kguardian.admissionImagesEnabled" .) (list "evaluator" "broker"))
-}}
{{- range $needs -}}
{{- $value := index . 0 -}}
{{- if index . 1 -}}
{{- range index . 2 -}}
{{- $i := get $images . -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" $i.image "key" $i.key "name" . "max" $i.max "value" $value "effect" "do nothing with it") -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
The model allowlist: ai.allowedModels checked and joined with commas, or
nothing when no id is listed. These are the ids a chat request may name; the
llm-bridge reads them as ALLOWED_MODELS. Used by the env helper below and by
NOTES, so both report the list the bridge is given.

The bridge must be new enough to read the variable: llm-bridge v1.13.2 and
older ignore it and pass every model through. With a list set, the render is
refused when llmBridge.image.tag is such a version (kguardian.imageAge says
what the chart can and cannot tell). A bridge that enforces the list prints
it at startup, as "Models a request may name: ...".

Accepts a list of non-empty strings, or one string split on commas and line
breaks (a `--set` value, a comma-separated string, a YAML block scalar), with
blank pieces dropped. Anything else fails the render. A number, a boolean, a
null or a map would otherwise be written out as "123", "true", "<nil>" or
"map[a:1]", an id no request can name: the list would allow less than was
written, or nothing, without a word. An entry holding a comma or whitespace
is the same mistake, since the bridge splits ALLOWED_MODELS on commas.

Each id must also be one the bridge accepts in a request: at most 200
characters of letters, digits and . _ : / @ + -, with no "..". That is the
bridge's own rule (ModelSchema in llm-bridge/src/types/index.ts); keep the
two in step. An entry outside it would render and then match nothing.

llmBridge.env must not set ALLOWED_MODELS as well: it renders after this
entry, so its list would be the one the bridge enforces while NOTES report
this one. Refused rather than rendered.
Usage: {{- with include "kguardian.allowedModels" . }}
*/}}
{{- define "kguardian.allowedModels" -}}
{{- $raw := .Values.ai.allowedModels -}}
{{- $want := "ai.allowedModels must be a list of model ids, each a non-empty string, or one string of ids separated by commas or line breaks" -}}
{{- $rule := "is not a model id the llm-bridge accepts in a request: at most 200 characters of letters, digits and . _ : / @ + -, with no \"..\"" -}}
{{- $id := "^[A-Za-z0-9._:/@+-]{1,200}$" -}}
{{- $models := list -}}
{{- if kindIs "invalid" $raw -}}
{{- /* unset: `helm upgrade --reuse-values` from a release without the key */ -}}
{{- else if kindIs "string" $raw -}}
{{- range regexSplit "[,\\r\\n]" $raw -1 -}}
{{- $model := trim . -}}
{{- if regexMatch "\\s" $model -}}
{{- fail (printf "%s; %q has whitespace inside it. Separate ids with commas or line breaks." $want $model) -}}
{{- end -}}
{{- if $model -}}
{{- if or (not (regexMatch $id $model)) (contains ".." $model) -}}
{{- fail (printf "ai.allowedModels: %q %s." (trunc 60 $model) $rule) -}}
{{- end -}}
{{- $models = append $models $model -}}
{{- end -}}
{{- end -}}
{{- else if kindIs "slice" $raw -}}
{{- range $i, $entry := $raw -}}
{{- if not (kindIs "string" $entry) -}}
{{- fail (printf "%s; entry %d is not a string (%v). If it is a model id, quote it." $want (add $i 1) $entry) -}}
{{- end -}}
{{- $model := trim $entry -}}
{{- if not $model -}}
{{- fail (printf "%s; entry %d is empty." $want (add $i 1)) -}}
{{- end -}}
{{- if regexMatch "[,\\s]" $model -}}
{{- fail (printf "%s; entry %d (%q) holds a comma or whitespace. Give each id its own entry." $want (add $i 1) $model) -}}
{{- end -}}
{{- if or (not (regexMatch $id $model)) (contains ".." $model) -}}
{{- fail (printf "ai.allowedModels: entry %d (%q) %s." (add $i 1) (trunc 60 $model) $rule) -}}
{{- end -}}
{{- $models = append $models $model -}}
{{- end -}}
{{- else -}}
{{- fail (printf "%s; got %v. If it is a model id, quote it (--set-string with helm --set)." $want $raw) -}}
{{- end -}}
{{- if $models -}}
{{- range (.Values.llmBridge.env | default list) -}}
{{- if kindIs "map" . -}}
{{- if eq (toString .name) "ALLOWED_MODELS" -}}
{{- fail "ai.allowedModels is set and llmBridge.env also sets ALLOWED_MODELS. The chart sets that variable itself from ai.allowedModels, and the llmBridge.env entry renders after it, so the llm-bridge would enforce that list instead while NOTES report the chart's. Remove ALLOWED_MODELS from llmBridge.env, or leave ai.allowedModels empty and keep setting it by hand." -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.llmBridge.image "key" "llmBridge.image" "name" "llm-bridge" "max" "1.13.2" "value" "ai.allowedModels" "effect" "ignore ALLOWED_MODELS, so the list would not be enforced") -}}
{{- end -}}
{{- join "," $models -}}
{{- end -}}

{{/*
Model allowlist env: ALLOWED_MODELS from the list above. With nothing listed
it emits nothing, so a default install renders the env block it rendered
before and the bridge keeps passing any model through. Not tied to
ai.provider: the bridge checks the list whichever provider serves the request.
Usage: {{- with include "kguardian.allowedModelsEnv" . }}{{ . | nindent 12 }}{{- end }}
*/}}
{{- define "kguardian.allowedModelsEnv" -}}
{{- with include "kguardian.allowedModels" . -}}
- name: ALLOWED_MODELS
  value: {{ . | quote }}
{{- end -}}
{{- end -}}

{{/*
MCP endpoint env. Emits nothing unless ai.mcp.enabled, so /mcp is not routed
at all on a default install and the path 404s.

SECURITY: the endpoint serves cluster telemetry with no LLM in the path. Be
precise about what that changes. A workload already in the cluster can read
the same data straight from the Broker when broker.auth.enabled is false, so
/mcp does not newly expose it in-cluster there. What /mcp adds is a
route OUT: it is built to be consumed from a workstation over port-forward, by
a client whose config may be shared or committed.

So the chart FAILS TO RENDER when the endpoint is enabled with neither a token
nor an explicit opt-out, rather than quietly serving it open. This is a new
endpoint with no existing users, which makes the strict default free now and
impossible to add later without breaking people. The opt-out exists because a
default-deny NetworkPolicy or a mesh with mTLS makes the token genuinely
redundant, and refusing outright would be the chart overruling the operator
about their own cluster — but it has to be *stated*, so it shows up in a
values diff.

MCP_AUTH_TOKEN is deliberately NOT `optional: true`, unlike the provider API
keys above. An optional secretKeyRef whose Secret is missing leaves the env
var unset, and the bridge reads unset as "no auth" — a typo in the Secret name
would silently serve the endpoint wide open. Without `optional` the pod fails
to start instead, which is the correct direction to fail.
Usage: {{- include "kguardian.mcpEnv" . | nindent 12 }}
*/}}
{{- define "kguardian.mcpEnv" -}}
{{- if .Values.ai.mcp.enabled -}}
{{- $secret := .Values.ai.mcp.auth.existingSecret | default "" | toString | trim -}}
{{- $limit := .Values.ai.mcp.rateLimitPerMin | default "" | toString | trim -}}
- name: MCP_ENABLED
  value: "true"
{{- if $secret }}
- name: MCP_AUTH_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ .Values.ai.mcp.auth.secretKey }}
{{- else if not .Values.ai.mcp.auth.allowUnauthenticated -}}
{{- fail "ai.mcp.enabled=true requires ai.mcp.auth.existingSecret — /mcp serves cluster telemetry (pod traffic, syscalls, audit verdicts) to any caller that reaches it, and it exists to be consumed from OUTSIDE the cluster over kubectl port-forward, by a client whose config may be shared or committed. Create a token Secret:\n  kubectl create secret generic kguardian-mcp-token --from-literal=token=\"$(openssl rand -hex 32)\"\nand set ai.mcp.auth.existingSecret=kguardian-mcp-token.\nIf llm-bridge is already fronted by a default-deny NetworkPolicy or a mesh with mTLS, set ai.mcp.auth.allowUnauthenticated=true to serve it without a token deliberately." -}}
{{- end }}
{{- if $limit }}
- name: MCP_RATE_LIMIT_PER_MIN
  value: {{ $limit | quote }}
{{- end }}
{{- end -}}
{{- end -}}

{{/*
Chat route token env: CHAT_AUTH_TOKEN from the Secret named by
ai.chat.auth.existingSecret. Emits nothing unless that is set (whitespace
counts as empty), so the chat route stays open on an existing install and
both env blocks render exactly as they did before the key existed.

Included by the llm-bridge Deployment, which then requires the token on
/api/chat/stream, and by the frontend Deployment, whose /llm-api proxy sends
it. One helper for both, so the two ends cannot be pointed at different
Secrets or keys.

Both images must read the variable. llm-bridge v1.13.2 and older ignore it,
which leaves the route open with the Secret mounted; frontend v1.21.1 and
older never send it, so the assistant gets 401s. With the Secret named, the
render is refused when either tag is such a version (kguardian.imageAge says
what the chart can and cannot tell).

Not `optional: true`, for the reason given for MCP_AUTH_TOKEN above: the
bridge reads an unset variable as "no auth", so a typo in the Secret name
would leave the route open. Without `optional` a new pod fails to start.

That does not cover a Secret that exists and holds an empty value: the pod
starts and the bridge again reads "no auth". With `required` (the llm-bridge)
the helper adds CHAT_AUTH_REQUIRED=true, and the bridge then refuses to start
without a usable token. The frontend does not get it: with no token it sends
none and the bridge answers 401, which is closed already.

llmBridge.env must not set either variable as well. Kubernetes keeps the last
entry of a duplicated name, and llmBridge.env renders last: its
CHAT_AUTH_TOKEN would replace the Secret's on the llm-bridge alone, leaving
the frontend sending a token the bridge no longer accepts, and its
CHAT_AUTH_REQUIRED would switch the flag off. Refused rather than rendered.

ai.chat is read through `default dict` because `helm upgrade --reuse-values`
from a release that predates the key passes no ai.chat at all.
Usage: {{- with include "kguardian.chatAuthEnv" (dict "root" $ "required" true) }}{{ . | nindent 12 }}{{- end }}
*/}}
{{- define "kguardian.chatAuthEnv" -}}
{{- $root := .root -}}
{{- $auth := ($root.Values.ai.chat | default dict).auth | default dict -}}
{{- $secret := $auth.existingSecret | default "" | toString | trim -}}
{{- if $secret -}}
{{- range ($root.Values.llmBridge.env | default list) -}}
{{- if kindIs "map" . -}}
{{- if has (toString .name) (list "CHAT_AUTH_TOKEN" "CHAT_AUTH_REQUIRED") -}}
{{- fail (printf "ai.chat.auth.existingSecret is set and llmBridge.env also sets %s. The chart sets that variable itself when the Secret is named: the token on the llm-bridge and the frontend, the flag on the llm-bridge. An entry in llmBridge.env would override it on the llm-bridge alone, leaving the frontend sending a token the bridge no longer accepts, or the bridge open on an empty Secret value. Remove %s from llmBridge.env." .name .name) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" $root.Values.llmBridge.image "key" "llmBridge.image" "name" "llm-bridge" "max" "1.13.2" "value" "ai.chat.auth.existingSecret" "effect" "ignore CHAT_AUTH_TOKEN, so the chat route would stay open") -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" $root.Values.frontend.image "key" "frontend.image" "name" "frontend" "max" "1.21.1" "value" "ai.chat.auth.existingSecret" "effect" "do not send CHAT_AUTH_TOKEN, so the assistant would get 401s") -}}
- name: CHAT_AUTH_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ $secret | quote }}
      key: {{ $auth.secretKey | default "token" | toString | quote }}
{{- if .required }}
- name: CHAT_AUTH_REQUIRED
  value: "true"
{{- end }}
{{- end -}}
{{- end -}}

{{/*
ImageTrustPolicy evaluation in the evaluator (#1533 P2-2): "true" or "".
evaluator.imageTrust.enabled wins when set; unset (null) follows
supplychain.signatureDiscovery.enabled. Used by the evaluator Deployment,
its ClusterRole and the broker NetworkPolicy, so they cannot disagree.
*/}}
{{- define "kguardian.imageTrustEnabled" -}}
{{- $it := .Values.evaluator.imageTrust | default dict -}}
{{- $on := and .Values.evaluator.enabled .Values.supplychain.enabled (.Values.supplychain.signatureDiscovery | default dict).enabled -}}
{{- if not (kindIs "invalid" $it.enabled) -}}
{{- $on = and .Values.evaluator.enabled $it.enabled -}}
{{- end -}}
{{- if $on -}}true{{- end -}}
{{- end -}}

{{/*
kguardian.goMemLimit: 80% of a Kubernetes memory quantity ("256Mi",
"1Gi", "512M", "268435456", "1.5Gi"), in bytes, for GOMEMLIMIT. The Go
runtime then collects harder as the heap nears the container limit
instead of letting it reach ~2x the live heap (GOGC=100) and be
OOMKilled. Empty input renders nothing; an unparseable one fails.
*/}}
{{- define "kguardian.goMemLimit" -}}
{{- $q := toString . | trim -}}
{{- if $q -}}
{{- $re := "^([0-9]+(\\.[0-9]+)?)(Ki|Mi|Gi|Ti|k|K|M|G|T)?$" -}}
{{- if not (regexMatch $re $q) -}}
{{- fail (printf "cannot derive GOMEMLIMIT from memory limit %q; set supplychain.goMemLimit" $q) -}}
{{- end -}}
{{- $units := dict "" 1.0 "Ki" 1024.0 "Mi" 1048576.0 "Gi" 1073741824.0 "Ti" 1099511627776.0 "k" 1000.0 "K" 1000.0 "M" 1000000.0 "G" 1000000000.0 "T" 1000000000000.0 -}}
{{- $num := regexReplaceAll $re $q "${1}" | float64 -}}
{{- $unit := regexReplaceAll $re $q "${3}" -}}
{{- printf "%d" (mulf $num (get $units $unit) 0.8 | floor | int64) -}}
{{- end -}}
{{- end -}}

{{/*
Name of the broker's leader election Lease: one per release, so two
releases in one namespace never share a leader. Used by the broker
Deployment (LEADER_ELECTION_LEASE_NAME) and its Role's resourceNames, so
they cannot disagree.
*/}}
{{- define "kguardian.brokerLeaseName" -}}
{{- printf "%s-broker-leader" (include "kguardian.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Database connections the broker can hold at once, worst case: every broker
pod of a rolling update (replicaCount plus the Deployment's default 25%
maxSurge, rounded up) with a full pool, plus a margin for everything else
(the leader's minute-index build, the pre-upgrade pg_dump, an operator's
psql, and Postgres's 3 superuser_reserved_connections). The pool size is
what the broker actually uses: dbPoolMaxSize raised to
audit.inflightPermits + 8 (main.rs pool_size_with_headroom).

The surge term assumes the Deployment's default RollingUpdate strategy
(maxSurge 25%): the broker Deployment sets no strategy and the chart
refuses autoscaling. If a strategy value is ever added, derive the surge
from it here.
*/}}
{{- define "kguardian.brokerPoolSize" -}}
{{- $pool := int (.Values.broker.dbPoolMaxSize | default 32) -}}
{{- $permits := int ((.Values.broker.audit | default dict).inflightPermits | default 16) -}}
{{- max $pool (add $permits 8) -}}
{{- end -}}

{{- define "kguardian.dbConnectionsRequired" -}}
{{- $replicas := int .Values.broker.replicaCount -}}
{{- $surge := max 1 (div (add (mul $replicas 25) 99) 100) -}}
{{- add (mul (add $replicas $surge) (int (include "kguardian.brokerPoolSize" .))) 13 -}}
{{- end -}}

{{/*
max_connections for the bundled PostgreSQL, or "" to leave the image
default (100) alone. An explicit database.maxConnections below the
requirement refuses to render; unset, it is raised to the requirement
(rounded up to a multiple of 10) only when 100 is not enough, so a
single-replica install's database spec never changes.
*/}}
{{- define "kguardian.dbMaxConnections" -}}
{{- $required := int (include "kguardian.dbConnectionsRequired" .) -}}
{{- $set := toString (.Values.database.maxConnections | default "") -}}
{{- if ne $set "" -}}
{{- if lt (int $set) $required -}}
{{- fail (printf "database.maxConnections=%s is below what the broker can open: (broker.replicaCount %d + rolling-update surge) x pool %s + 13 = %d. Raise database.maxConnections, or lower broker.replicaCount / broker.dbPoolMaxSize." $set (int .Values.broker.replicaCount) (include "kguardian.brokerPoolSize" .) $required) -}}
{{- end -}}
{{- int $set -}}
{{- else if gt $required 100 -}}
{{- mul (div (add $required 9) 10) 10 -}}
{{- end -}}
{{- end -}}

{{/*
Refuses broker settings under which the background jobs would run more than
once, or under which the broker would ignore the configured lease timings.

- Leader election off with more than one replica: every replica runs every
  background job (retention, compute downsample, profile snapshotter,
  sweeps), duplicating work and rows.
- Timings out of order: the broker requires lease > renew deadline >
  1.2 x retry period, all whole seconds and retry above 0 (leader.rs
  Timings::from_secs), and otherwise silently uses 15/10/2. Checked here in
  integers: renew > 1.2 x retry is 5 x renew > 6 x retry.
*/}}
{{- define "kguardian.brokerLeaderElectionGuard" -}}
{{- $le := .Values.broker.leaderElection | default dict -}}
{{- $replicas := int .Values.broker.replicaCount -}}
{{- if not $le.enabled -}}
{{- if gt $replicas 1 -}}
{{- fail (printf "broker.leaderElection.enabled=false with broker.replicaCount=%d: every broker replica would run every background job (retention, compute downsample, profile snapshotter, sweeps), duplicating work and rows. Set broker.leaderElection.enabled=true, or broker.replicaCount=1." $replicas) -}}
{{- end -}}
{{- else -}}
{{- range $k := list "leaseDurationSeconds" "renewDeadlineSeconds" "retryPeriodSeconds" -}}
{{- $v := toString (index $le $k) -}}
{{- if not (regexMatch "^[0-9]+$" $v) -}}
{{- fail (printf "broker.leaderElection.%s must be a whole number of seconds, got %q" $k $v) -}}
{{- end -}}
{{- end -}}
{{- $lease := int (toString $le.leaseDurationSeconds) -}}
{{- $renew := int (toString $le.renewDeadlineSeconds) -}}
{{- $retry := int (toString $le.retryPeriodSeconds) -}}
{{- if or (lt $retry 1) (le $lease $renew) (le (mul $renew 5) (mul $retry 6)) -}}
{{- fail (printf "broker.leaderElection timings must satisfy leaseDurationSeconds > renewDeadlineSeconds > 1.2 x retryPeriodSeconds, with retryPeriodSeconds at least 1 (got lease %d, renew %d, retry %d); the broker would ignore them and use 15/10/2. Example: 15/10/2, or 30/20/4." $lease $renew $retry) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Host names the UI server answers (vite allowedHosts), comma-separated, or ""
when it answers any host. Used for the frontend's ALLOWED_HOSTS and by NOTES,
so the two cannot drift.

Set only when the chart knows every external name, so that a page that
rebinds its own name to the UI cannot use the /api proxy. An ingress rule or
SSO hostname left empty is a catch-all: the operator accepts any name, so
those values alone do not restrict the server. frontend.allowedHosts always
does. The frontend Service's in-cluster names are added whenever the list
is set.
*/}}
{{- define "kguardian.frontendAllowedHosts" -}}
{{- $extra := .Values.frontend.allowedHosts | default list -}}
{{- if kindIs "string" $extra -}}
{{- $extra = splitList "," $extra -}}
{{- end -}}
{{- if not (kindIs "slice" $extra) -}}
{{- fail "frontend.allowedHosts must be a list of host names, or one comma-separated string" -}}
{{- end -}}
{{- $known := list -}}
{{- $catchAll := false -}}
{{- if .Values.frontend.ingress.enabled -}}
{{- range .Values.frontend.ingress.hosts -}}
{{- if .host -}}
{{- $known = append $known .host -}}
{{- else -}}
{{- $catchAll = true -}}
{{- end -}}
{{- end -}}
{{- range .Values.frontend.ingress.tls -}}
{{- $known = concat $known (.hosts | default list) -}}
{{- end -}}
{{- end -}}
{{- if .Values.frontend.sso.enabled -}}
{{- $ssoHosts := .Values.frontend.sso.hostnames | default list -}}
{{- if not (kindIs "slice" $ssoHosts) -}}
{{- fail "frontend.sso.hostnames must be a list of host names" -}}
{{- end -}}
{{- range $ssoHosts -}}
{{- if . -}}
{{- $known = append $known . -}}
{{- else -}}
{{- $catchAll = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $explicit := list -}}
{{- range $extra -}}
{{- $explicit = append $explicit (trim .) -}}
{{- end -}}
{{- $explicit = compact $explicit -}}
{{- $hosts := list -}}
{{- if or $explicit (not $catchAll) -}}
{{- $hosts = compact (concat $known $explicit) -}}
{{- end -}}
{{- if $hosts -}}
{{- $svc := .Values.frontend.service.name -}}
{{- $ns := include "kguardian.namespace" . | trim -}}
{{- $domain := .Values.global.clusterDomain | default "cluster.local" -}}
{{- $hosts = concat $hosts (list $svc (printf "%s.%s" $svc $ns) (printf "%s.%s.svc" $svc $ns) (printf "%s.%s.svc.%s" $svc $ns $domain)) -}}
{{- $hosts | uniq | join "," -}}
{{- end -}}
{{- end -}}

{{/*
Other clusters the UI shows (frontend.clusters): CLUSTERS lists them, and entry
N's token and CA are in CLUSTER_N_TOKEN and CLUSTER_N_CA. The server checks the
list again and does not start with a wrong one; failing here is earlier.
*/}}
{{- define "kguardian.frontendClustersEnv" -}}
{{- $seen := list "primary" -}}
{{- $out := list -}}
{{- range $n, $c := .Values.frontend.clusters | default list -}}
{{- $id := toString ($c.id | default "") -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $id) -}}
{{- fail (printf "frontend.clusters[%d].id %q must be lower-case letters, digits and dashes, at most 63" $n $id) -}}
{{- end -}}
{{- if has $id $seen -}}
{{- fail (printf "frontend.clusters[%d].id %q is taken (\"primary\" is the cluster the UI runs in)" $n $id) -}}
{{- end -}}
{{- $seen = append $seen $id -}}
{{- $url := toString ($c.url | default "") -}}
{{- $http := eq (toString $c.allowHttp) "true" -}}
{{- if not (or (hasPrefix "https://" $url) (and $http (hasPrefix "http://" $url))) -}}
{{- fail (printf "frontend.clusters[%d].url must start with https:// (or http:// with allowHttp: true, which sends the token unencrypted)" $n) -}}
{{- end -}}
{{- if and $c.caKey (not $c.existingSecret) -}}
{{- fail (printf "frontend.clusters[%d].caKey is a key in existingSecret, which is not set" $n) -}}
{{- end -}}
{{- $out = append $out (dict "id" $id "name" (toString ($c.name | default $id)) "url" $url "allowHttp" $http) -}}
{{- end -}}
{{- if $out }}
- name: CLUSTERS
  value: {{ $out | toJson | quote }}
{{- range $n, $c := .Values.frontend.clusters }}
{{- if $c.existingSecret }}
- name: CLUSTER_{{ $n }}_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ $c.existingSecret | quote }}
      key: {{ $c.tokenKey | default "token" | quote }}
{{- if $c.caKey }}
- name: CLUSTER_{{ $n }}_CA
  valueFrom:
    secretKeyRef:
      name: {{ $c.existingSecret | quote }}
      key: {{ $c.caKey | quote }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
Roles for the UI server (frontend.roles). The server checks them again and does
not start on a mistake; failing here keeps the running UI up.
*/}}
{{- define "kguardian.frontendRolesEnv" -}}
{{- $r := .Values.frontend.roles | default dict -}}
{{- $on := toString $r.enabled -}}
{{- if and (not (kindIs "invalid" $r.enabled)) (not (has $on (list "true" "false"))) -}}
{{- fail (printf "frontend.roles.enabled is %q; it must be true or false" $on) -}}
{{- end -}}
{{- if eq $on "true" -}}
{{- include "kguardian.requireImageNewerThan" (dict "image" .Values.frontend.image "key" "frontend.image" "name" "frontend" "max" "1.21.1" "value" "frontend.roles.enabled" "effect" "know no roles, so everyone would see everything") -}}
{{- $sso := .Values.frontend.sso | default dict -}}
{{- $url := toString ($r.userinfoUrl | default "") -}}
{{- if and (not $url) (ne (toString $sso.enabled) "true") -}}
{{- fail "frontend.roles needs to know who is signed in: set frontend.sso.enabled, or frontend.roles.userinfoUrl to the /oauth2/userinfo of your own oauth2-proxy" -}}
{{- end -}}
{{- if not $url -}}
{{- $p := $sso.oauth2Proxy -}}
{{- $url = printf "http://%s.%s.svc.cluster.local:%v/oauth2/userinfo" $p.name $p.namespace $p.port -}}
{{- end -}}
{{- if not (regexMatch "^https?://" $url) -}}
{{- fail "frontend.roles.userinfoUrl must start with http:// or https://" -}}
{{- end -}}
{{- $in := .Values.frontend.ingress | default dict -}}
{{- if and $in.enabled $in.apiPath -}}
{{- fail "frontend.ingress.apiPath sends /api straight to the Broker, past the roles: set it to false with frontend.roles.enabled (the UI serves /api itself)" -}}
{{- end -}}
{{- if not $r.rules -}}
{{- fail "frontend.roles.rules is empty, so nobody could see anything" -}}
{{- end -}}
{{- if not (kindIs "slice" $r.rules) -}}
{{- fail "frontend.roles.rules must be a list" -}}
{{- end -}}
{{- $known := list "primary" "*" -}}
{{- range .Values.frontend.clusters | default list -}}{{- $known = append $known (toString .id) -}}{{- end -}}
{{- $seen := list -}}
{{- range $n, $rule := $r.rules -}}
{{- if not (kindIs "map" $rule) -}}{{- fail (printf "frontend.roles.rules[%d] must have a name and settings" $n) -}}{{- end -}}
{{- $name := $rule.name -}}
{{- if not (and (kindIs "string" $name) (trim (toString $name))) -}}{{- fail (printf "frontend.roles.rules[%d] needs a name, as text" $n) -}}{{- end -}}
{{- if has $name $seen -}}{{- fail (printf "frontend.roles.rules[%d].name %q is taken" $n $name) -}}{{- end -}}
{{- $seen = append $seen $name -}}
{{- range $k, $v := $rule -}}
{{- if not (has $k (list "name" "groups" "users" "everyone" "clusters" "namespaces" "assistant" "accessLog" "apiKeys" "followUps" "approveExceptions" "editRoles")) -}}
{{- fail (printf "frontend.roles.rules[%d] (%s): unknown setting %q" $n $name $k) -}}
{{- end -}}
{{- if and (has $k (list "groups" "users" "clusters" "namespaces")) (not (kindIs "invalid" $v)) -}}
{{- if not (kindIs "slice" $v) -}}
{{- fail (printf "frontend.roles.rules[%d].%s (%s) must be a list" $n $k $name) -}}
{{- end -}}
{{- range $v -}}
{{- if not (and (kindIs "string" .) (trim (toString .))) -}}
{{- fail (printf "frontend.roles.rules[%d].%s (%s): each entry must be text; put quotes around a number" $n $k $name) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and (has $k (list "everyone" "assistant" "accessLog" "apiKeys" "followUps" "approveExceptions" "editRoles")) (not (kindIs "invalid" $v)) (not (kindIs "bool" $v)) -}}
{{- fail (printf "frontend.roles.rules[%d].%s (%s) must be true or false" $n $k $name) -}}
{{- end -}}
{{- end -}}
{{- if hasKey $rule "namespaces" -}}
{{- if not $rule.namespaces -}}
{{- fail (printf "frontend.roles.rules[%d].namespaces (%s) is empty: leave it out for all namespaces" $n $name) -}}
{{- end -}}
{{- range $rule.namespaces -}}
{{- if not (regexMatch "^[a-z0-9-]{1,63}$" .) -}}
{{- fail (printf "frontend.roles.rules[%d].namespaces (%s): %q is not the name of a namespace; patterns are not supported" $n $name .) -}}
{{- end -}}
{{- end -}}
{{- if $rule.assistant -}}
{{- fail (printf "frontend.roles.rules[%d] (%s): the assistant reads the whole cluster, so a role with namespaces cannot have it" $n $name) -}}
{{- end -}}
{{- if $rule.accessLog -}}
{{- fail (printf "frontend.roles.rules[%d] (%s): the access log is about the whole cluster, so a role with namespaces cannot have it" $n $name) -}}
{{- end -}}
{{- if $rule.apiKeys -}}
{{- fail (printf "frontend.roles.rules[%d] (%s): a key can read the whole cluster, so a role with namespaces cannot make them" $n $name) -}}
{{- end -}}
{{- if $rule.editRoles -}}
{{- fail (printf "frontend.roles.rules[%d] (%s): whoever edits roles decides about everything, so a role with namespaces cannot have it" $n $name) -}}
{{- end -}}
{{- end -}}
{{- if not (or $rule.groups $rule.users $rule.everyone) -}}
{{- fail (printf "frontend.roles.rules[%d] (%s) is for nobody: set groups, users or everyone" $n $name) -}}
{{- end -}}
{{- if and $rule.accessLog $rule.clusters (not (has "primary" $rule.clusters)) (not (has "*" $rule.clusters)) -}}
{{- fail (printf "frontend.roles.rules[%d] (%s): accessLog is the log of the cluster \"primary\", which this role does not include" $n $name) -}}
{{- end -}}
{{- if and $rule.apiKeys $rule.clusters (not (has "primary" $rule.clusters)) (not (has "*" $rule.clusters)) -}}
{{- fail (printf "frontend.roles.rules[%d] (%s): apiKeys are those of the cluster \"primary\", which this role does not include" $n $name) -}}
{{- end -}}
{{- if and $rule.editRoles $rule.clusters (not (has "primary" $rule.clusters)) (not (has "*" $rule.clusters)) -}}
{{- fail (printf "frontend.roles.rules[%d] (%s): editRoles is about the UI in the cluster \"primary\", which this role does not include" $n $name) -}}
{{- end -}}
{{- if and $rule.followUps $rule.clusters (not (has "primary" $rule.clusters)) (not (has "*" $rule.clusters)) -}}
{{- fail (printf "frontend.roles.rules[%d] (%s): followUps are set in the cluster \"primary\", which this role does not include" $n $name) -}}
{{- end -}}
{{- if and $rule.approveExceptions $rule.clusters (not (has "primary" $rule.clusters)) (not (has "*" $rule.clusters)) -}}
{{- fail (printf "frontend.roles.rules[%d] (%s): approveExceptions is about the cluster \"primary\", which this role does not include" $n $name) -}}
{{- end -}}
{{- range $c := $rule.clusters | default list -}}
{{- if not (has (toString $c) $known) -}}
{{- fail (printf "frontend.roles.rules[%d] (%s): there is no cluster %q in frontend.clusters" $n $name (toString $c)) -}}
{{- end -}}
{{- end -}}
{{- end }}
{{- if include "kguardian.accessLogInUi" . }}
- name: BROKER_AUDIT_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "kguardian.brokerAuthSecret" . }}
      key: {{ .Values.broker.auth.keys.audit | default "audit" }}
{{- end }}
{{- if include "kguardian.apiKeysInUi" . }}
- name: BROKER_APIKEYS_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "kguardian.brokerAuthSecret" . }}
      key: {{ .Values.broker.auth.keys.apikeys | default "apikeys" }}
{{- end }}
{{- if include "kguardian.followUpsInUi" . }}
- name: BROKER_FOLLOWUPS_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "kguardian.brokerAuthSecret" . }}
      key: {{ .Values.broker.auth.keys.followups | default "followups" }}
{{- end }}
{{- if include "kguardian.approvalsInUi" . }}
- name: BROKER_EXCEPTIONS_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "kguardian.brokerAuthSecret" . }}
      key: {{ .Values.broker.auth.keys.exceptions | default "exceptions" }}
{{- end }}
{{- if include "kguardian.scimOn" . }}
- name: SCIM
  value: "true"
- name: BROKER_SCIM_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "kguardian.brokerAuthSecret" . }}
      key: {{ .Values.broker.auth.keys.scim | default "scim" }}
{{- end }}
{{- if include "kguardian.editRolesInUi" . }}
- name: BROKER_ROLES_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "kguardian.brokerAuthSecret" . }}
      key: {{ .Values.broker.auth.keys.roles | default "roles" }}
{{- end }}
- name: SSO_USERINFO_URL
  value: {{ $url | quote }}
- name: ROLES
  value: {{ $r.rules | toJson | quote }}
{{- end -}}
{{- end -}}

{{/*
controller.connectionGuard.mode, checked: off, audit or block.
*/}}
{{- define "kguardian.connectionGuardMode" -}}
{{- $mode := (.Values.controller.connectionGuard | default dict).mode | default "off" | toString | lower }}
{{- if not (has $mode (list "off" "audit" "block")) }}
{{- fail (printf "controller.connectionGuard.mode must be one of off, audit, block (got %q)" $mode) }}
{{- end }}
{{- if and (ne $mode "off") (not .Values.evaluator.enabled) }}
{{- fail "controller.connectionGuard needs evaluator.enabled=true: the evaluator works out the rules" }}
{{- end }}
{{- $mode }}
{{- end }}

{{/*
Where an alert destination's address and token come from. All optional: with
one missing the Broker says so, leaves that destination out and still starts.
*/}}
{{- define "kguardian.alertSecretEnv" -}}
- name: {{ .prefix }}_URL
  valueFrom:
    secretKeyRef:
      name: {{ .secret }}
      key: {{ .to.urlKey | default "url" }}
      optional: true
- name: {{ .prefix }}_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ .secret }}
      key: {{ .to.tokenKey | default "token" }}
      optional: true
{{- end -}}

{{/*
LICENSE_KEY for the Broker and the UI server, from license.existingSecret.
Empty when no Secret is named: the components then run free, with the
enterprise features off. Optional so a missing key degrades to free rather
than crash-looping the pod.
*/}}
{{- define "kguardian.licenseEnv" -}}
{{- $l := .Values.license | default dict -}}
{{- if $l.existingSecret -}}
- name: LICENSE_KEY
  valueFrom:
    secretKeyRef:
      name: {{ $l.existingSecret | quote }}
      key: {{ $l.secretKey | default "license-key" | quote }}
      optional: true
{{- end -}}
{{- end -}}

{{/*
Fail at render with a clear message when an enterprise feature is switched
on but no license Secret is named. The runtime refuses these features
anyway (returning a clear 402), but failing the install is friendlier than
a feature that silently does nothing. The access log's own recording and
API keys stay free and are not listed here; only the paid features are.
*/}}
{{- define "kguardian.requireLicense" -}}
{{- $l := .Values.license | default dict -}}
{{- if not $l.existingSecret -}}
{{- $on := list -}}
{{- if eq (include "kguardian.scimOn" .) "true" -}}{{- $on = append $on "frontend.roles.scim.enabled" -}}{{- end -}}
{{- if (.Values.broker.jira | default dict).url -}}{{- $on = append $on "broker.jira.url" -}}{{- end -}}
{{- if .Values.broker.reports -}}{{- $on = append $on "broker.reports" -}}{{- end -}}
{{- if eq ((((.Values.broker.accessLog | default dict).forward | default dict).enabled) | toString) "true" -}}{{- $on = append $on "broker.accessLog.forward.enabled (SIEM)" -}}{{- end -}}
{{- if .Values.frontend.clusters -}}{{- $on = append $on "frontend.clusters (several clusters)" -}}{{- end -}}
{{- if eq (include "kguardian.editRolesInUi" .) "true" -}}{{- $on = append $on "a role with editRoles: true (roles made in the UI)" -}}{{- end -}}
{{- range $i, $r := (((.Values.frontend.roles | default dict).rules) | default list) -}}
{{- if $r.namespaces -}}{{- $on = append $on (printf "frontend.roles.rules[%d] %q has namespaces" $i ($r.name | toString)) -}}{{- end -}}
{{- if $r.accessLog -}}{{- $on = append $on (printf "frontend.roles.rules[%d] %q has accessLog: true" $i ($r.name | toString)) -}}{{- end -}}
{{- if $r.approveExceptions -}}{{- $on = append $on (printf "frontend.roles.rules[%d] %q has approveExceptions: true" $i ($r.name | toString)) -}}{{- end -}}
{{- end -}}
{{- if $on -}}
{{- fail (printf "these enterprise features are on but license.existingSecret is empty, so they would do nothing: %s. Set license.existingSecret to a Secret holding the license key (see https://docs.kguardian.dev/license), or turn them off." (join "; " $on)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
