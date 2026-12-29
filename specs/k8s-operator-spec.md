# Certhub Kubernetes Operator Spec

## Summary

Certhub Kubernetes operator syncs certificates from the Certhub backend API into Kubernetes TLS Secrets. It gives Kubernetes workloads a native way to consume company-managed Let's Encrypt certificates without embedding ACME, DNS provider credentials, or private keys in application code.

The operator is a Certhub API client. It does not talk to Let's Encrypt, Cloudflare, or ArvanCloud directly.

The operator authenticates to Certhub as a Certhub Application using an Application token. Human Users interact with Kubernetes by creating or updating `CerthubCertificate` resources, while Certhub audit events record the Certhub Application as the backend authenticated identity.

## Technology Choices

- Implementation language: Go.
- Runtime: Kubernetes controller/operator.
- Persistence: Kubernetes custom resources and Secrets only; Certhub remains the certificate source of truth.

## Goals

- Allow Kubernetes users to create Certhub certificates through Kubernetes custom resources.
- Sync ready certificate material into Kubernetes TLS Secrets.
- Keep Secrets updated across renewal and key rotation.
- Expose clear status conditions for pending, ready, failed, and unauthorized states.
- Avoid storing DNS provider credentials in Kubernetes clusters.

## Non-Goals

- The operator does not implement ACME.
- The operator does not manage DNS challenge records.
- The operator does not replace cert-manager for non-Certhub issuers.
- The operator does not issue self-signed certificates.

## Custom Resource

Primary CRD:

```text
CerthubCertificate
```

Example:

```yaml
apiVersion: certs.torob.dev/v1alpha1
kind: CerthubCertificate
metadata:
  name: gateway-tls
  namespace: gateway
spec:
  domains:
    - api.torob.dev
    - "*.torob.dev"
  secretName: gateway-tls
  keyType: ecdsa-p384
  issuer: letsencrypt_production
  secretDeletionPolicy: Retain
```

Spec fields:

- `domains`: required list of requested certificate SANs.
- `secretName`: required immutable target Kubernetes Secret name. Moving to a
  different target requires a new `CerthubCertificate` resource.
- `keyType`: optional, default `ecdsa-p384`. The operator applies this default and always sends the key type to Certhub. The CRD has no default, so the resource does not show it.
- `issuer`: optional. When omitted, the operator omits issuer from Certhub requests and the backend selects the single active default issuer.
- `secretDeletionPolicy`: optional enum `Retain` or `Delete`, default `Retain`. Controls what happens to an operator-owned target Secret when the `CerthubCertificate` is deleted.

CRD validation:

- `domains`: non-empty list; each item must match the backend `certificate_identifier` validation after backend normalization. The operator may prevalidate but the backend remains authoritative. The CRD does not limit the length of the list, and the backend accepts at most 100 names: the operator reports a longer list as an invalid spec without a backend request.
- `secretName`: valid Kubernetes Secret name using Kubernetes DNS label validation.
- `secretName` updates are rejected by a CEL transition rule requiring
  `self == oldSelf`. Installing this rule during a CRD-first upgrade permits
  unchanged updates of existing objects while preventing an old
  managed Secret from becoming unreachable through the mutable spec.
- `keyType`: enum `rsa-2048`, `rsa-3072`, `rsa-4096`, `ecdsa-p256`, `ecdsa-p384`.
- `issuer`: backend `machine_name` validation.
- `secretDeletionPolicy`: enum `Retain` or `Delete`.
- All spec strings reject leading/trailing whitespace and control characters.

Status fields:

- `observedGeneration`: the `metadata.generation` reconciled by every persisted
  status update.
- `phase`: `Pending`, `ValidatingDNS`, `Issuing`, `Ready`, `Failed`.
- `certificateId`.
- `observedDomains`.
- `notBefore`.
- `notAfter`.
- `renewalTime`.
- `message`.
- `conditions`.

Conditions:

- `Accepted`
- `Ready`
- `SecretSynced`
- `AuthorizationFailed`
- `IssuanceFailed`
- `CertificateRevoked`

`AuthorizationFailed` is set to `True` for `domain_not_authorized`,
`application_source_ip_denied`, `application_token_required`, and
`invalid_token`. `IssuanceFailed` is set to `True` for
`certificate_issuance_failed`. `CertificateRevoked` is set to `True` for
`certificate_revoked` and `certificate_no_active_version`.

When the Certificate becomes `Ready` (backend `200 OK` with synced material or
`204 No Content`), the operator sets each of these three failure conditions
that is already present to `False`:

| Condition | Reason | Message |
| --- | --- | --- |
| `AuthorizationFailed` | `Authorized` | `Certhub Application is authorized for this certificate` |
| `IssuanceFailed` | `Issued` | `Certificate material is issued` |
| `CertificateRevoked` | `ActiveVersionAvailable` | `Certificate has an active version` |

`lastTransitionTime` changes only when the condition status changes. The
operator never removes a condition, and it never adds a failure condition that
was not set before, so a Certificate that never failed keeps only `Accepted`,
`Ready`, and `SecretSynced`. The optional `certhub_operator_condition` metric
of a failure condition that is `False` is `0`.

## Kubernetes Secret

The operator writes a standard Kubernetes TLS Secret. The `ownerReferences`
entry is present only when `secretDeletionPolicy=Delete`:

```yaml
apiVersion: v1
kind: Secret
type: kubernetes.io/tls
metadata:
  name: gateway-tls
  namespace: gateway
  ownerReferences: # secretDeletionPolicy=Delete only
    - apiVersion: certs.torob.dev/v1alpha1
      kind: CerthubCertificate
      name: gateway-tls
      uid: <certhub-certificate-uid>
  labels:
    app.kubernetes.io/managed-by: certhub-operator
    certhub.torob.dev/certhub-certificate-name: gateway-tls
  annotations:
    certhub.torob.dev/owner-uid: <certhub-certificate-uid>
data:
  tls.crt: <base64 fullchain.pem>
  tls.key: <base64 privkey.pem>
```

Annotations:

```text
certhub.torob.dev/certificate-id
certhub.torob.dev/not-after
certhub.torob.dev/fingerprint-sha256
certhub.torob.dev/material-etag
certhub.torob.dev/owner-uid
```

Required management labels:

```text
app.kubernetes.io/managed-by=certhub-operator
certhub.torob.dev/certhub-certificate-name=<cr-name>
```

The operator owns only Secrets referenced by `CerthubCertificate` resources in the same namespace.

Mutation and deletion require all ownership checks to pass:

- Secret namespace equals the CR namespace.
- Secret name equals `spec.secretName`.
- `certhub.torob.dev/owner-uid` equals the current CR UID.
- Required management labels are present and match the current CR.
- The Secret has no owner reference, or only the managed owner reference with
  API version `certs.torob.dev/v1alpha1`, kind `CerthubCertificate`, and the
  current CR name and UID. Any other owner reference, including one for a
  different CerthubCertificate, is an ownership conflict.
- Secret type is `kubernetes.io/tls`, or absent only before initial creation.

The owner-UID annotation and management labels identify every managed Secret.
The owner reference depends on `secretDeletionPolicy`:

- `Delete`: the managed Secret carries the matching owner reference, so it is a
  garbage-collection dependent of the Certificate.
- `Retain`: the managed Secret never carries an owner reference. Kubernetes
  foreground deletion (for example an Argo CD prune with
  `PrunePropagationPolicy=foreground`) deletes all dependents while the owner
  still exists, before the operator can observe the deletion. The cleanup
  finalizer cannot prevent that, so a Retain Secret must not be a dependent.

The operator converges the owner reference on every live reconcile. An
existing managed Secret gains the reference when the policy is `Delete`, and
loses it when the policy is `Retain`, through an in-place,
resource-version-guarded metadata patch. The reference is added only after the
cleanup finalizer has been persisted on the Certificate. The patch must
preserve the Secret UID, TLS data, type, labels, annotations, and all metadata
other than the expected owner-reference change.

## Authentication

The operator authenticates to Certhub using a Certhub Application token from
the `CERTHUB_TOKEN` environment variable. The Helm chart injects this variable
from a Kubernetes Secret in the operator pod's release namespace using
`secretKeyRef`; the operator does not fetch its token through the Kubernetes
API. If the Certhub Application has trusted source CIDRs configured, the
operator pod's effective source IP, after any trusted proxy processing by
Certhub, must be inside one of those CIDRs.

Transport rules:

- `CERTHUB_URL` must use `https://` by default.
- The operator must verify Certhub TLS certificates by default.
- The operator must not provide silent `insecure_skip_verify` behavior.
- If a future local-development HTTP/TLS override is added, it must be explicit deployment configuration and must not be enabled by default.
- The operator must not forward `Authorization` headers when following redirects to a different host, port, or scheme.

Operator deployment configuration:

```text
CERTHUB_URL
CERTHUB_TOKEN
WATCH_NAMESPACES
```

`CERTHUB_TOKEN` is required and must be a valid Certhub Application token.
The chart keeps only `certhub.tokenSecretName` and
`certhub.tokenSecretKey` as Secret-reference settings. The Secret must be in
the Helm release namespace, and token rotation requires an operator pod
restart.

`WATCH_NAMESPACES` is a comma-separated list of exact Kubernetes namespaces.
The operator lists and watches each configured namespace independently. An
empty list selects all namespaces for a cluster-scoped deployment. Helm
namespaced deployments expand an empty `watchNamespaces` value to the release
namespace before starting the operator.

## Command

The operator binary runs the controller with:

```bash
certhub-operator run
```

Help behavior:

- `certhub-operator --help`, `certhub-operator help`, `certhub-operator run --help`, and `certhub-operator help run` must print command-specific help to stdout and exit `0`.
- Help output must include the deployment environment variables needed to configure the operator.
- Help paths must not load Kubernetes in-cluster config, read Kubernetes Secrets, validate required environment variables, contact Certhub, or start controller loops.
- Unknown commands or unexpected positional arguments must exit with invalid-arguments code `2`.

The Certhub Application used by the operator must have domain scopes for every DNS name that Kubernetes users are allowed to create through that operator instance. The Application token has no separate Certhub roles or permissions.

Application trusted source CIDRs do not replace the Application token. The operator always sends the token and never attempts to spoof `Forwarded` or `X-Forwarded-For` headers.

Human User permissions in Certhub do not authorize the operator's backend calls. If a human User should be restricted from creating Kubernetes certificates, enforce that through Kubernetes RBAC on `CerthubCertificate` resources and through the operator Application's Certhub domain scopes.

The Kubernetes ServiceAccount used by the operator pod is only for Kubernetes API RBAC and is separate from the Certhub Application.

Permission to create or update a `CerthubCertificate` authorizes selecting any
valid same-namespace target Secret name at creation. Admission rejects later
changes to `spec.secretName`. The operator never targets another namespace and
never overwrites or deletes a Secret that fails its ownership checks.

## Reconcile Flow

1. Watch `CerthubCertificate` resources.
2. For every valid, non-deleting resource, persist the cleanup finalizer before
   creating a Secret or adding its owner reference. Stop reconciliation if the
   finalizer patch fails.
3. Normalize desired certificate criteria locally for stable comparison.
4. Read the existing target Secret, if present. After ownership validation,
   make its owner references match the current `secretDeletionPolicy` with an
   in-place, resource-version-guarded metadata patch: add the matching owner
   reference for `Delete`, remove it for `Retain`. Never attach the owner
   reference until step 2 is observable through the Kubernetes API.
5. Use `certhub.torob.dev/material-etag` as `If-None-Match`.
6. Call `POST /v1/sync/certificates/tls-material` with the Certhub Application token, CR criteria, and optional `If-None-Match`.
7. If backend returns `204 No Content`, leave certificate material unchanged and update CR status/conditions as synced; the owner-reference patch from step 4 may still update metadata.
8. If backend returns `200 OK`, create or update the target TLS Secret with `certhub.torob.dev/material-etag` and, for `secretDeletionPolicy=Delete` only, the matching owner reference, then update CR status.
9. If backend returns `404 certificate_not_found`, call `POST /v1/sync/certificates` with the same criteria, store `certificateId` when present for observability, and requeue.
10. If backend returns `409 certificate_not_ready`, do not call `POST /v1/sync/certificates`; record the returned status metadata and requeue.
11. If backend returns `409 certificate_issuance_failed`, set a failed condition with backend failure metadata and stop retrying until the backend Certificate is repaired through a User lifecycle action in Certhub or the CR criteria changes to a different certificate identity.
12. If backend returns `409 certificate_no_active_version`, set a failed condition and stop retrying until the backend Certificate is reissued through a User lifecycle action in Certhub or the CR criteria changes to a different certificate identity.
13. On each later reconcile, retry `POST /v1/sync/certificates/tls-material` with the same CR criteria and latest stored `material_etag`.
14. Persist status and conditions with `status.observedGeneration` equal to the
    `metadata.generation` that produced them.

Manual retry:

- A User may request retry by changing annotation `certhub.torob.dev/retry-id` on the `CerthubCertificate`.
- Any changed non-empty retry ID causes the operator to clear locally latched failures caused by local Secret writes, backend retryable states, or transient backend/network errors, then re-run the normal criteria-based material retrieval flow.
- Retry ID does not repair backend terminal `certificate_issuance_failed` state. That state requires a User lifecycle action in the Certhub web UI or a CR criteria change that maps to a different certificate identity.
- Retry annotation handling must not call any backend ID-based lifecycle endpoint. The operator still uses only `/v1/sync/...`.

The operator must not create duplicate Certificates for repeated reconciles. It calls `POST /v1/sync/certificates` only after `404 certificate_not_found`, relies on backend idempotency, and stores the Certificate ID in status for observability only. `409 certificate_no_active_version` is terminal until User reissue or criteria change. Backend certificate readiness checking and material retrieval are always criteria-based.

All namespaces share the issuance queue, the limit of new Certificates, and the
CA account of one backend Application, so the operator limits the new
Certificates of each namespace in 24 hours. A namespace can create half of them
at once, and gets the other half back in equal steps over the day.
`CERTHUB_MAX_NEW_CERTIFICATES_PER_NAMESPACE_PER_DAY` sets the number, and `0`
means no limit. The default is 500, half of the default limit of the backend for
one Application (`workers.max_new_certificates_per_application_per_day`). With
exactly one watched namespace the default is no limit, because there is no other
namespace to protect. So each operator needs its own Application, and the limits
of all namespaces of one tenant must together stay below the limit of the
backend. Only a `POST /v1/sync/certificates` that the backend
accepts counts. Above the limit the operator does not send this request. It sets
phase `Pending` and condition `Ready=False` with reason `CreationRateLimited`,
and requeues the `CerthubCertificate`. A restart of the operator starts the
limit again.

Each backend request should include an `X-Request-ID` correlation ID tied to the current reconcile ID.

## Renewal Behavior

The backend is responsible for renewing certificates. The operator is responsible for keeping Kubernetes Secrets current.

The operator should periodically inspect managed certificates and refresh Secrets when:

- Latest valid certificate version changes.
- Certificate fingerprint changes.
- `not_after` changes.
- Backend reports the certificate is renewing or ready with newer material.
- Backend reports `certificate_no_active_version`; the operator should keep the existing Kubernetes Secret unchanged and wait for User reissue or criteria change.
- Mutable certificate-criteria fields in the CR spec change and map to a
  different certificate identity; `secretName` remains immutable.

Default resync interval:

```text
6 hours
```

The minimum configurable resync interval is 30 seconds. Status-only watch
updates do not trigger reconciliation, and an unchanged effective status is
not written back to Kubernetes or re-emitted as an Event.

Scheduling:

- The operator keeps one queue entry per `CerthubCertificate`, keyed by
  namespace and name, with its own due time and failure count. It sleeps until
  the earliest due entry. Reconciling one Certificate never reconciles another
  one, and a watch event in one namespace never moves the due time of a
  Certificate in another namespace.
- At most five reconciles run at the same time, and at most two of them in one
  namespace. Namespaces with a due entry take turns, so one namespace cannot
  keep the other ones from being served. There is never more than one
  reconcile of the same Certificate: a change that arrives during a reconcile
  makes it due again at the end. A reconcile stops after twice
  `CERTHUB_HTTP_TIMEOUT` plus 30 seconds and counts as a transient failure.
  Watch events, lists, and shutdown do not wait for a reconcile.
- For each entry the operator keeps a digest of the reconcile input and not the
  input itself, so the size of a resource does not decide how much memory the
  queue needs.
- Before it reconciles a due entry, the operator reads that Certificate from
  the Kubernetes API. A Certificate that no longer exists leaves the queue and
  its condition metrics are cleared; it is never reconciled from a stale copy.
- A watch `ADDED` or `MODIFIED` event with a changed reconcile input (spec,
  generation, retry ID, finalizers, deletion timestamp) or a new UID makes only
  that Certificate due now and resets its failure count. A `DELETED` event
  removes it from the queue and clears its condition metrics.
- After a successful reconcile, the next due time is the requeue delay of that
  result: `Retry-After` or `error.retry_after_seconds` when the backend sent
  one, `CERTHUB_RECONCILE_BACKOFF` while issuance is pending without one, and
  the resync interval otherwise (including terminal failures). While a
  Certificate stays pending, this delay doubles with each reconcile up to one
  minute, or stays at the first delay if that is longer. A changed reconcile
  input starts it again.
- Transient failures (backend transport or retryable errors without a
  `Retry-After`, Secret read/write/delete failures, owner-reference and
  finalizer patch failures, status write failures, and Kubernetes read
  failures) requeue with per-Certificate exponential backoff:
  `CERTHUB_RECONCILE_BACKOFF` doubled for each consecutive failure, capped at
  32 times that value and at the resync interval (never below
  `CERTHUB_RECONCILE_BACKOFF`). The next successful reconcile resets it.
- Every resync interval the operator lists each watched namespace again as a
  safety net for missed watch events. It requests pages of 50 Certificates and
  processes one Certificate at a time. New or changed Certificates become due
  now, Certificates that are gone leave the queue, and unchanged Certificates
  keep their own due time, so the list itself does not call Certhub. A failed
  list is retried with the same exponential backoff.
- Watch streams do not use the whole-request HTTP timeout of normal Kubernetes
  API calls; only connect, TLS handshake, and response-header timeouts apply.
  Each watch sets a jittered `timeoutSeconds` between 300 and 599 so the API
  server ends the stream cleanly, requests bookmarks, and resumes from the last
  seen `resourceVersion`. After `410 Gone` the operator restarts the watch
  without a `resourceVersion` and lists that namespace again.

## Failure Behavior

If backend returns `domain_not_authorized`:

- Set condition `AuthorizationFailed=True`.
- Set phase `Failed`.
- Do not retry aggressively.
- Set condition `AuthorizationFailed=False` with reason `Authorized` when a
  later reconcile makes the Certificate `Ready`.
- Replay-safe Certhub and Kubernetes reads use configurable per-request retries (`CERTHUB_HTTP_RETRY_MAX_ATTEMPTS`, `CERTHUB_HTTP_RETRY_INITIAL_BACKOFF`, and `CERTHUB_HTTP_RETRY_MAX_BACKOFF`) defaulting to five attempts with 1s-to-8s jittered exponential backoff. Ambiguous mutations remain reconciliation-driven.
- A reconcile does not sleep between two attempts. It ends, and the Certificate is due again after the backoff or the `Retry-After` of the failed request, so other Certificates can use the worker. Status and Events change only when the last attempt fails; then the per-Certificate failure backoff starts.

If backend returns transient errors:

- Requeue with exponential backoff.
- Preserve last known good Secret if one exists.

If TLS material cannot be fetched:

- Set condition `SecretSynced=False`.
- Requeue with exponential backoff.

If Secret update fails:

- Set condition `SecretSynced=False`.
- Requeue with exponential backoff, so the private key is not fetched again
  at a fixed short interval.

Delete behavior:

- The cleanup finalizer is required on every valid, non-deleting Certificate so
  the operator runs the selected deletion policy before the Certificate is
  removed.
- A Retain Secret has no owner reference, so neither background nor foreground
  deletion of the Certificate makes Kubernetes garbage collection delete it.
  The finalizer alone does not protect an owner-referenced Secret from
  foreground deletion, because the garbage collector deletes dependents while
  the owner still exists.
- Default `secretDeletionPolicy=Retain` verifies Secret ownership. If a
  matching Certificate owner reference is still present (for example a Secret
  written by an older operator, or a policy change not yet reconciled), the
  operator removes it with a resource-version-guarded metadata patch. Only
  after that patch succeeds, the owned Secret is confirmed to have no matching
  reference, the target Secret is confirmed absent, or the target Secret is
  confirmed to carry no ownership marker of this Certificate (see below) may
  the operator release the finalizer. The retained Secret keeps the same UID
  and data.
- `secretDeletionPolicy=Delete` deletes only a Secret that the operator can
  prove it owns through the required labels,
  `certhub.torob.dev/owner-uid`, Secret type, and same-namespace/name checks. If
  a CerthubCertificate owner reference is present, it must match the current
  CR. Deletion uses both UID and resource-version preconditions; only confirmed
  deletion, confirmed absence, or a target Secret with no ownership marker of
  this Certificate (see below) permits finalizer release.
- An ownership marker of this Certificate is a `certhub.torob.dev/owner-uid`
  annotation equal to the Certificate UID, or an owner reference with the
  Certificate UID. Only the operator writes these markers for this Certificate.
  A target Secret with neither marker was never written for this Certificate,
  for example a foreign Secret that blocked the initial write or a Secret
  retained by an older Certificate with the same name. For both policies the
  operator leaves that Secret unchanged, emits a `SecretNotOwned` Event, and
  releases the finalizer, because this Certificate has nothing to clean up. A
  target Secret that carries a marker but fails another ownership check is an
  ownership conflict: the operator emits `SecretOwnershipConflict`, keeps the
  finalizer, and retries, because the Secret can still hold material of this
  Certificate.
- A policy transition changes the cleanup action selected when deletion begins
  but never permits finalizer release before that action completes. A live
  reconcile after the transition adds (`Retain` to `Delete`) or removes
  (`Delete` to `Retain`) the owner reference. If the Certificate is deleted
  with foreground propagation after a change to `Retain` but before that
  reconcile, Kubernetes can still delete the previously owner-referenced
  Secret.
- Owner-reference mutation, Secret deletion, Secret read, ownership conflict, or
  finalizer patch failures leave the finalizer in place and are retried.
- The operator must never delete, clear, or rewrite an unowned Secret, a Secret with an owner-reference UID mismatch, or a Secret missing the expected management labels/annotations.
- Deleting the Kubernetes CR never deletes or revokes the Certhub backend Certificate. It only affects the local Kubernetes Secret according to `secretDeletionPolicy`.

The operator must parse the backend standard error envelope and branch on `error.code`. When backend sets `retryable=true`, the operator should requeue using `Retry-After` or `error.retry_after_seconds` when present. It must not branch on free-form message text.

## Observability

The operator should expose:

- Liveness and readiness probes.
- Prometheus metrics for reconcile count, reconcile duration, backend request count by error code, Secret sync count, and current CR conditions. `certhub_operator_certificates` counts the CRs for each `condition` and `status`.
- Structured logs with namespace, resource name, Certificate ID when known, backend error code, reconcile ID, and result.

Logs and metrics must not include private keys, raw Application tokens, or full certificate material.

The metrics endpoint has no authentication, so by default it exports no namespace and no CR name. `CERTHUB_METRICS_PER_CERTIFICATE=true` adds the metric `certhub_operator_condition` with the labels `namespace`, `name`, and `condition` for each CR. The metrics server must limit the time for reading a request, for writing a response, and for an idle connection, and the size of the request headers. It must have at most 256 open connections: above that, a new connection closes the one that waits longest, so the probes still get an answer. All requests within one second get the same metrics. A client that does not read its response, or that sends many requests, must not delay a reconcile.

## Upgrades and Argo CD

The CRD must be applied explicitly before upgrading the operator because Helm
does not update files in a chart's `crds/` directory. The updated CRD adds the
optional integer `status.observedGeneration`; only after that schema is
accepted may an operator that writes the field start. After the upgrade, the
operator adds owner references in place to existing managed Secrets whose
Certificate uses `secretDeletionPolicy=Delete`, after each Certificate
finalizer is persisted, and removes owner references from managed Secrets
whose Certificate uses `Retain`.

The key type is part of the Certificate identity in Certhub. Before the default
`keyType` became `ecdsa-p384`, it was `ecdsa-p256`. After an upgrade from such
an operator, a resource without `keyType` requests a new Certificate. The
resource is `Issuing` and not `Ready` until that Certificate has material. The
operator does not change the existing Secret before that. The creation limit
applies. A resource with `keyType: ecdsa-p256` keeps its Certificate.

The chart packages, but does not install or own, an `argocd-cm` health
customization. Platform administrators merge it into their existing Argo CD
configuration. Health is mapped as follows:

- `Healthy`: `status.observedGeneration` equals `metadata.generation` and the
  current conditions include both `Ready=True` and `SecretSynced=True`.
- `Degraded`: current-generation terminal `phase: Failed`.
- `Progressing`: status is absent or stale, the Certificate is pending,
  validating, or issuing, or either readiness condition is incomplete.

For `secretDeletionPolicy=Delete`, the Secret's matching Kubernetes owner
reference makes it a child of the Certificate in the Argo CD resource tree. A
`Retain` Secret has no owner reference, so it does not appear under the
Certificate and an Argo CD prune with foreground propagation does not delete
it. Restrictive AppProjects must allow both
`certs.torob.dev/CerthubCertificate` and core-group `Secret` resources in their
`namespaceResourceWhitelist`.

## RBAC

Operator Kubernetes permissions:

- Read/list/watch `CerthubCertificate` resources, patch the main resource only
  for cleanup finalizers, and update status through the status subresource.
- Read the Kubernetes Secret containing the Certhub Application token.
- Read/write Kubernetes Secrets in watched namespaces.
- Emit Kubernetes Events.

The operator should support namespace-scoped and cluster-scoped deployment modes.

## Events

The operator should emit Kubernetes Events:

- `CertificateCreated`
- `CertificatePending`
- `CertificateReady`
- `SecretSynced`
- `AuthorizationFailed`
- `IssuanceFailed`
- `CertificateRevoked`
- `BackendUnavailable`

## API Integration

Required backend endpoints:

- `POST /v1/sync/certificates`
- `POST /v1/sync/certificates/tls-material`

The operator does not need direct access to issuer, DNS provider, User admin, Application admin, or audit APIs.

## Tests

Required operator scenarios:

- New CR creates a backend Certificate with the Certhub Application token.
- Ready backend response creates a Kubernetes TLS Secret with `certhub.torob.dev/material-etag`.
- Operator fetches certificate material by CR criteria, not by Certificate ID.
- Pending backend response updates status and requeues.
- Failed authorization sets `AuthorizationFailed` and does not create a Secret.
- Changing `certhub.torob.dev/retry-id` clears local/transient latched failed conditions and retries the normal `/v1/sync/...` flow without using backend ID-based lifecycle endpoints.
- Changing `certhub.torob.dev/retry-id` does not clear terminal backend `certificate_issuance_failed` until Certhub is repaired through a User lifecycle action or CR criteria changes.
- When a Certificate with `AuthorizationFailed=True`, `IssuanceFailed=True`, or
  `CertificateRevoked=True` becomes `Ready` through `200 OK` or
  `204 No Content`, that condition becomes `False` with its documented reason
  and message, a new `lastTransitionTime`, and, when per-CR metrics are
  enabled, a `certhub_operator_condition` metric value of `0`; later stable
  reconciles do not write status or move the transition time.
- A Certificate that never failed keeps exactly the `Accepted`, `Ready`, and
  `SecretSynced` conditions when it becomes `Ready`, and exports no failure
  condition metric.
- `403 application_source_ip_denied` sets `AuthorizationFailed` and reports that the operator source IP is outside the Certhub Application trusted source CIDRs.
- Operator rejects plain HTTP Certhub URLs by default, verifies TLS certificates, and does not forward Authorization headers across redirects to different hosts, ports, or schemes.
- The operator never logs or emits Kubernetes Events containing raw Application tokens, Authorization headers, private keys, certificate PEM, backend material JSON, or Secret data.
- Existing Secret is updated when backend certificate material changes.
- Existing Secret data and certificate metadata are left unchanged when the backend returns `204 No Content` for a matching stored `material_etag`; the policy-driven owner-reference patch may still change Kubernetes metadata.
- Existing Secret is preserved unchanged when authorization fails, backend is unavailable, material is not ready, issuance fails, or a Secret update write fails before commit.
- Existing Secret is preserved unchanged when backend reports `certificate_no_active_version`; status records the terminal backend state and no stale Secret rewrite occurs.
- Existing target Secrets that are not owned or explicitly managed by the matching `CerthubCertificate` are not overwritten.
- Owner-reference UID mismatch, `certhub.torob.dev/owner-uid` mismatch, missing required management labels, or conflicting Secret type causes a failed condition instead of mutating the existing Secret.
- Every valid live CR persists its finalizer before a managed Secret is created
  or gains the matching owner reference; finalizer patch failure prevents both
  operations.
- Newly created managed Secrets have the matching owner reference only for
  `secretDeletionPolicy=Delete`; Retain Secrets have no owner reference. An
  owned Secret gains or loses the reference to match the policy through an
  in-place metadata patch without changing UID, data, type, labels, or
  annotations, including when the backend returns `204 No Content`.
- Deleting a CR with default `secretDeletionPolicy=Retain`, including with
  foreground propagation, preserves the same Secret UID and data. A remaining
  matching owner reference is removed before the finalizer is released.
- Deleting a CR with `secretDeletionPolicy=Delete` deletes only an owned target
  Secret with UID and resource-version preconditions before releasing the
  finalizer.
- Cleanup and finalizer-patch failure matrices prove that the finalizer remains
  until the selected retention or deletion action is complete.
- Deleting a CR whose target Secret carries no ownership marker of that CR
  releases the finalizer for both policies, emits `SecretNotOwned`, and leaves
  the Secret unchanged. A target Secret that carries the CR UID but fails
  another ownership check keeps the finalizer.
- Policy transitions, ownership conflicts, and repeated reconciles preserve
  ordering and are idempotent.
- CRD admission accepts unchanged `spec.secretName` values on resources that
  predate the transition rule and rejects attempts to change the target name,
  so no previously managed Secret can be orphaned from cleanup.
- Deleting a CR never calls Certhub certificate revoke/delete APIs.
- Operator writes only the referenced same-namespace target Secret and never writes Secrets in namespaces not selected by its deployment mode and RBAC.
- Operator refuses CRs whose `secretName` targets another namespace by path-like, URL-like, or annotation-driven indirection.
- Operator does not copy Application tokens into managed TLS Secrets, CR status, annotations, labels, metrics, or Events.
- Operator reads the Certhub Application token only from `CERTHUB_TOKEN`, which the chart injects from a same-namespace Secret. It never reads that token through the Kubernetes API, lists Secrets, or watches Secrets.
- Operator never sends `Forwarded`, `X-Forwarded-For`, or other headers that attempt to claim a different source IP.
- Managed Secret contains only expected TLS data keys and non-secret Certhub annotations; status contains no private key or PEM material.
- Managed Secret labels, annotations, and owner references cannot point at
  objects outside the CR namespace or include raw certificate material,
  private keys, Application tokens, or backend material JSON.
- Every persisted status reports the current reconciled
  `status.observedGeneration`.
- Argo CD health fixtures cover absent and stale status, pending, DNS
  validation, issuing, failed, incompletely synced Ready, and fully synced
  Ready states; only the final state is `Healthy`.
- Status messages and Kubernetes Events sanitize backend failure messages before storing them in the Kubernetes API.
- Repeated reconciles do not create duplicate logical Certificates.
- Slow, failing, or numerous CRs of one namespace do not delay the watch
  events, lists, and reconciles of another namespace, or shutdown.
- A namespace above its limit of new Certificates waits without a
  `POST /v1/sync/certificates`, and other namespaces are not affected.
- Default metrics contain no namespace and no CR name, and a stalled metrics
  client does not stop reconciliation.
- Backend outage preserves existing Secret and retries with backoff.
- Retryable backend errors use `Retry-After` or `retry_after_seconds` for requeue timing.
- Operator logs and metrics include backend error codes without leaking Application tokens or certificate material.
- Operator RBAC manifests grant only the needed verbs for `CerthubCertificate`, status updates, Events, the configured Application-token Secret, and named Secret operations in watched namespaces; Secret list and watch remain forbidden.
- RBAC tests verify equivalent permissions in every selected namespace, no Secret access outside watched namespaces, no main-resource update permission, finalizer-only main-resource patches in the implementation, and no access to issuer, DNS provider, User, Application admin, or audit APIs.
- Multi-namespace and single-namespace deployment tests verify independent list/watch behavior, partial-failure isolation, and Secret writes constrained by the selected deployment mode.
- Delete/finalizer tests verify the operator never deletes or clears an unowned Secret and never logs Secret data during cleanup.
- A mutable certificate-criteria spec change requests a new certificate
  identity and syncs new material without changing the immutable Secret target.
