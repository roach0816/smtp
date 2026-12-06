# SMTP relay on K3s with local administration

This repository deploys a Postfix-to-Amazon-SES relay through Rancher
Continuous Delivery (Fleet), together with a small local administration UI.
The current application release is **0.20.0**.
The UI provides:

1. A first-run configuration wizard and ongoing configuration editor.
2. Postfix queue visibility and controls to flush, hold, release, requeue, or
   delete individual messages.
3. Lightweight queue, delivery, rejection, delay, and relay-health statistics.
4. cert-manager certificate configuration, status, renewal, and removal.
5. Relay health checks and metrics for Zabbix, with automatic discovery.
6. A local `admin` account that always works, plus optional single sign-on
   through any OpenID Connect identity provider, such as authentik.

No SMTP configuration, SES credential, or administrator password is committed
to Git. The wizard stores runtime values in Kubernetes Secrets inside the
`smtp` namespace.

## Lightweight design

The admin application is a Go binary of about 10 MiB. Its only third-party
code is the maintained OpenID Connect and OAuth 2.0 libraries
([`go-oidc`](https://github.com/coreos/go-oidc) and
[`x/oauth2`](https://pkg.go.dev/golang.org/x/oauth2)) used for optional single
sign-on. Its
container is based on the same `boky/postfix:5.1.0` image as the relay, so K3s
reuses almost all image layers already present on each node. Its default
resource request is 10 millicores and 24 MiB of memory.

The admin container runs as a sidecar in the single Postfix pod. Both
containers mount the same queue volume, allowing the UI to use Postfix's own
`postqueue` and `postsuper` tools. There is no database, JavaScript framework,
analytics, or telemetry, and an identity provider is optional.

## What is deployed

- Namespace: `smtp`
- Helm release and StatefulSet: `smtp-relay`
- SMTP Service: `LoadBalancer`, TCP/25 externally to TCP/587 in Postfix
- Admin Service: `LoadBalancer`, HTTP/TCP 80 redirecting to HTTPS/TCP 443
- Metrics Service: `ClusterIP`, TCP/9154, inside the cluster only
- Queue: 1 Gi persistent volume
- Postfix image: `boky/postfix:5.1.0`, including native ARM64 support
- Admin image: `ghcr.io/roach0816/smtp-admin:0.20.0`

The pinned upstream Postfix chart is vendored at
`deploy/smtp/charts/mail-5.1.0.tgz`. Rancher Fleet requires local Helm-chart
dependencies to be committed under the chart's `charts/` directory.

Both LoadBalancer Services accept only RFC1918 source ranges. Narrow those
ranges to the actual LAN subnet in
[`deploy/smtp/values.yaml`](deploy/smtp/values.yaml) when practical. Never
port-forward either service from the public Internet.

Both Services use `externalTrafficPolicy: Local`. This lets MetalLB safely
share the VIP across ports 25, 80, and 443 and ensures Postfix sees each
client's real LAN address when evaluating **Trusted client networks**. With
the `Cluster` policy, K3s may replace that address with a node or pod-network
address, which can cause an authorized client to receive `Client host
rejected: Access denied`.

## Secrets created by the interface

| Secret | Contents |
| --- | --- |
| `smtp-runtime-config` | Relay host, SES SMTP credentials, hostname, domains, networks, TLS policy, timezone, and log format |
| `smtp-admin-auth` | Salted PBKDF2-SHA256 hash of the local `admin` password, and the optional single sign-on settings (`OIDC_*` keys, including the client secret) |
| `smtp-admin-tls` | Auto-generated self-signed keypair, or a cert-manager-managed keypair when enabled |

The interface also keeps one ConfigMap, `smtp-relay-ses-history`, holding
message and billed-recipient totals for each finished month (no addresses or
other message details). It feeds the 12-month SES cost history and outlives the
70-day mail logs. Deleting it only clears that history.

The SMTP Secret is imported as Postfix environment variables when the pod
starts. Saving configuration recreates the pod so Postfix receives the new
values. Sessions are intentionally memory-only, so a restart signs the
administrator out. A session lasts 8 hours from sign-in, with no idle
extension; single sign-on group membership is checked at sign-in only. The
account card at the bottom of the sidebar opens an **Account** dialog showing
these details for the current session, read from `GET /auth/session`.

The interface uses the connection's source address for sign-in throttling,
audit logs, and the Account dialog. The chart publishes the admin Service
directly with `externalTrafficPolicy: Local`, so that address is the client's.
If you put the interface behind reverse proxies, set the `TRUSTED_PROXY_HOPS`
environment variable on the `smtp-admin` container to the number of proxies.
The client is then read from `X-Forwarded-For`, counting that many entries
from the right; entries further left are supplied by the client and ignored.

Kubernetes Secrets prevent values from being stored in this repository, but
they are not automatically encrypted in every cluster datastore. Consider
enabling [K3s secrets encryption](https://docs.k3s.io/security/secrets-encryption).

## 1. Build the admin image

Pushing the `admin/` directory to `main` starts
[the image workflow](.github/workflows/admin-image.yml). It publishes an
ARM64/AMD64 image to:

```text
ghcr.io/roach0816/smtp-admin:0.20.0
```

Before deploying, confirm the workflow completed and make the GHCR package
public. If it must remain private, create a registry pull Secret in the `smtp`
namespace and add it under `mail.imagePullSecrets` in
`deploy/smtp/values.yaml`.

## 2. Review storage and local network ranges

The chart uses the cluster's default StorageClass. Standard K3s normally uses
`local-path`; this keeps queued mail across pod restarts but pins the volume
and pod to one Pi. If that node is unavailable, the relay cannot fail over.

If a replicated StorageClass such as Longhorn is installed, set it before the
first deployment:

```yaml
mail:
  persistence:
    storageClass: longhorn
```

The LoadBalancer Services reserve TCP/25, TCP/80, and TCP/443. Verify those
ports are free. To restrict the services to selected nodes, configure a K3s
ServiceLB node pool and add matching `svccontroller.k3s.cattle.io/lbpool`
labels to both Services in the chart values/templates.

### Optional: one hostname and one MetalLB address

SMTP and the admin interface can share a hostname and fixed MetalLB address
because they use different ports and select the same pod. Choose an unused IP
from the configured MetalLB pool, reserve it outside DHCP, and apply matching
annotations to both Services. This deployment preserves the existing SMTP VIP,
`10.10.0.33`, for both Services:

```yaml
adminService:
  annotations:
    metallb.io/allow-shared-ip: smtp-relay
    metallb.io/loadBalancerIPs: "10.10.0.33"

mail:
  service:
    annotations:
      metallb.io/allow-shared-ip: smtp-relay
      metallb.io/loadBalancerIPs: "10.10.0.33"
```

The temporary deployment endpoints are `smtp2.roach3s.com:25` for SMTP and
`https://smtp2.roach3s.com/` for administration.

### Optional: Let's Encrypt through cert-manager

No Certificate settings are stored in `values.yaml`. After the first-run
wizard, sign in and open **Certificate**. Enter the DNS name to secure, such as
`smtp2.roach3s.com`, then select one of the ready ACME Issuers discovered from
the cluster. A ready Let's Encrypt production issuer is placed first and
selected automatically.

Choose **Request or update certificate**. The UI creates the namespaced
`smtp-relay-admin` Certificate resource, cert-manager writes the keypair to
`smtp-admin-tls`, and the HTTPS process picks up the issued and subsequently
renewed keypairs without another deployment or pod restart.

For this LAN-only service, the selected Issuer must use a DNS-01 ACME solver.
If no usable issuer exists, the page says so instead of asking for an obscure
resource name. Creating the issuer itself depends on the DNS provider hosting
the domain. Provider credentials remain in cert-manager's Kubernetes Secrets
and are neither shown in the SMTP interface nor committed to this repository.

The Certificate page shows readiness, issuer, DNS names, expiration,
and scheduled renewal time. **Renew now** uses the same status-subresource
operation as `cmctl renew`. **Remove certificate** deletes both the UI-managed
Certificate and its issued Secret, then restarts with the self-signed fallback.
During issuance, the Certificate page refreshes every five seconds and follows
the CertificateRequest, ACME Order, and DNS-01 Challenge through completion.
Provider errors and DNS propagation messages are shown inline; the initial
`IncorrectIssuer` transition is described as replacement of the bootstrap
self-signed certificate. Completed steps show their cert-manager transition
time. Order and DNS steps use a clearly labeled **Completed by** handoff time
when cert-manager does not expose a dedicated completion timestamp.

## 3. Add the repository to Rancher Continuous Delivery

Push the repository, then in Rancher:

1. Open **Continuous Delivery**.
2. Select `fleet-default` for a downstream cluster or `fleet-local` if this is
   Rancher's local cluster.
3. Open **Git Repos** and choose **Add Repository**.
4. Enter this repository's clone URL and the `main` revision.
5. Add the path `deploy/smtp`.
6. Leave **Target Namespace** empty. The bundle's `defaultNamespace: smtp`
   places namespaced resources correctly while allowing its read-only
   ClusterIssuer discovery Role and binding.
7. Target only the intended K3s cluster.
8. Create the GitRepo.

On the initial deployment, Postfix intentionally cannot complete startup
because no allowed sender domains exist yet. Its Secret references are
optional during this bootstrap state, so the admin sidecar still starts. The
admin Service deliberately publishes the not-yet-ready pod so the wizard
remains accessible. The Fleet bundle becomes Ready after the wizard saves
configuration and restarts the pod.

## 4. Complete the first-run wizard

Open the interface through any eligible K3s node:

```text
https://smtp2.roach3s.com/
```

Until internal DNS is configured, use `https://<admin-load-balancer-ip>/`.
HTTP requests are redirected to HTTPS. Until a certificate is requested from
the Certificate page, the UI generates and persists a self-signed certificate
and the browser displays a trust warning. The connection is still encrypted.

The wizard requests:

- A password of at least 12 characters for the local `admin` account.
- Postfix hostname and timezone.
- Amazon SES relay hostname, SMTP username, and SMTP password.
- Allowed sender domains.
- Trusted private client networks.
- TLS, recipient restriction, and logging settings.

The defaults match the previous relay, but nothing becomes active until the
form is submitted. After saving, wait about 15 seconds and sign in again.

## 5. Verify and cut over DNS

Check the completed rollout and Services:

```sh
kubectl -n smtp rollout status statefulset/smtp-relay
kubectl -n smtp get pods,pvc,service
kubectl -n smtp logs statefulset/smtp-relay -c mail --tail=100
kubectl -n smtp logs statefulset/smtp-relay -c smtp-admin --tail=100
nc -vz '<one-k3s-node-ip>' 25
```

Send a real test from an allowed domain to an SES-permitted recipient. SES
sandbox accounts require verified recipients:

```sh
swaks --server '<one-k3s-node-ip>' --port 25 \
  --from 'test@roach3s.com' --to '<verified-recipient@example.com>' \
  --header 'Subject: K3s SMTP relay test' \
  --body 'Postfix on K3s relayed this message through Amazon SES.'
```

Confirm successful SES delivery in the Postfix log and in the Queue page.
Then point `smtp2.roach3s.com` at the shared MetalLB VIP and verify clients
before moving the production `smtp.roach3s.com` record. Keep the old Docker
relay available until the DNS TTL expires and clients are verified.

## Single sign-on (optional)

Administrators can sign in through an OpenID Connect identity provider as well
as with the local account. The local account, username `admin`, can't be turned
off. It's the recovery route when the provider is down, misconfigured, or
unreachable from the cluster. Single sign-on is configured on the **Security**
page and takes effect without restarting the relay.

The relay is a confidential OIDC client. It uses the authorization-code flow
with PKCE (S256), a nonce, and single-use state, and it verifies the ID token's
signature, issuer, audience, and expiry. Signing in doesn't make someone an
administrator by itself: the user's subject ID, username claim, or verified
email must be listed on the Security page, or the user must be in a listed
group. Everyone else is refused.

### authentik

The existing provider is authentik at `https://auth.roach3s.com`.

1. In authentik's admin interface, open **Applications → Applications →
   Create with provider**. Name it `SMTP Relay`, slug `smtp-relay`.
2. Choose **OAuth2/OpenID Connect**, with **Client type: Confidential**.
3. Add one **strict** redirect URI, exactly:
   `https://smtp.roach3s.com/auth/oidc/callback`
   (the Security page shows this value for the URL it was opened on).
4. Select a **Signing Key**, such as the authentik self-signed certificate, so
   ID tokens are signed with RS256. Without one, authentik signs with the
   client secret (HS256), which the relay rejects.
5. Keep the default `openid`, `profile`, and `email` scopes. authentik's
   `profile` scope already includes the user's `groups`.
6. Create a group such as `SMTP Admins` and add the administrators. Bind the
   group to the application under **Policy / Group / User Bindings** so other
   users are refused by authentik as well as by the relay.
7. Open `https://auth.roach3s.com/application/o/smtp-relay/.well-known/openid-configuration`
   and note the `issuer` value. With authentik's default per-provider issuer
   mode it is `https://auth.roach3s.com/application/o/smtp-relay/`, including
   the trailing slash.
8. On the relay's **Security** page, enter:
   - **Provider name**: `authentik`.
   - **Admin interface URL**: `https://smtp.roach3s.com`.
   - **Issuer URL**: the issuer from step 7. The discovery URL also works.
   - **Client ID** and **Client secret**: from the authentik provider.
   - **Administrator groups**: `SMTP Admins`.
9. Turn on **Offer single sign-on on the sign-in page**, then save. Saving
   checks discovery from the relay pod and refuses to turn single sign-on on if
   the provider can't be reached or the issuer doesn't match. **Check
   connection** repeats that check later.
10. In a private browser window, choose **Sign in with authentik**. Also confirm
    that a user outside `SMTP Admins` is refused, and that `admin` still signs
    in with the local password.

To also end the authentik session when signing out of the relay, turn on **Also
sign out of the provider** (under *Claims, scopes, and sign-out*). If authentik
asks for allowed post-logout redirect URIs, add `https://smtp.roach3s.com/login`.

### Other providers

Any provider that supports OpenID Connect discovery works. Set the claims to
match what the provider sends:

| Provider | Issuer URL | Administrators |
| --- | --- | --- |
| Keycloak | `https://<host>/realms/<realm>` | Add a *Group Membership* mapper (full group path off) for `groups`, or set the groups claim to `realm_access.roles` |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | The `groups` claim lists group **object IDs**; enter those IDs |
| Google | `https://accounts.google.com` | No groups; list administrators' email addresses (verified emails only) |
| Pocket ID, Authelia, Zitadel, Okta, Auth0 | As shown in the provider's discovery document | Use a groups claim if the provider sends one; namespaced claims such as `https://example.com/groups` are read by their full name |

Prefer groups over usernames: in some providers, users can change their own
username. An email address only matches when the provider marks it verified.

### Requirements and limits

- The relay pod itself must resolve the provider's hostname and trust its HTTPS
  certificate. Its runtime image uses the public CA bundle; a provider using a
  private CA isn't supported. **Check connection** runs from the pod, so it
  tests the same path that sign-in uses.
- Sessions last 8 hours and are kept in memory. Saving single sign-on settings
  immediately ends provider sessions that the new settings no longer allow.
  Removing someone from the group in the provider takes effect at their next
  sign-in, within 8 hours, or immediately after a pod restart.
- Sign-in successes and failures are logged without passwords or tokens:
  `kubectl -n smtp logs statefulset/smtp-relay -c smtp-admin | grep 'auth:'`.

### Recovery and rollback

- **Provider down:** sign in as `admin` with the local password. The sign-in
  page always shows the local form.
- **Turn single sign-on off:** clear the checkbox on the Security page and save.
  The settings are kept for later. Without the UI:
  `kubectl -n smtp patch secret smtp-admin-auth --type merge -p '{"stringData":{"OIDC_ENABLED":"false"}}'`.
- **Local password forgotten:** sign in through the provider and set a new one on
  the Security page. An administrator signed in through the provider can reset it
  without the old password; a local session must enter the current one.
- **Both lost:** removing the `ADMIN_PASSWORD_HASH` key from `smtp-admin-auth`
  reopens the first-run wizard, which asks for the SMTP settings again.

## Security boundaries

- The admin Service and SMTP Service are limited to private source CIDRs at the
  LoadBalancer.
- The admin interface uses HTTPS, HttpOnly/SameSite=Strict/Secure session
  cookies, CSRF tokens, and login throttling. The local account is `admin`;
  optional single sign-on uses OpenID Connect with PKCE, nonce, and
  administrator allow-lists (see [Single sign-on](#single-sign-on-optional)).
- Queue commands and identifiers are strictly allow-listed; arbitrary shell
  commands cannot be submitted through the UI.
- The service account is namespace-scoped. Reads and updates are limited to
  the three application Secrets, and pod deletion is limited to
  `smtp-relay-0`. Kubernetes cannot restrict a Secret `create` request by
  resource name, so create permission applies to the otherwise dedicated
  `smtp` namespace.
- The admin sidecar runs as root, disallows privilege escalation, and uses a
  read-only root filesystem. It drops every Linux capability except `SETUID`
  and `SETGID`, which `postsuper` needs to become the postfix user before it
  holds, releases, requeues, or deletes a message. The pod adds the `postdrop`
  supplemental group so the sidecar can read and flush the queue.
- The metrics listener serves only `/metrics`, with no login. It publishes
  totals and fixed issue labels, never addresses, domains, queue identifiers,
  or log text. Any pod in the cluster can read it.

LAN-only is not a substitute for a firewall. Do not publish ports 25, 80, or 443
through a router, public load balancer, tunnel, or reverse proxy without
adding an appropriate security layer.

## Release numbering

Application releases use `MAJOR.MINOR.FIX` semantic numbering. The root
[`VERSION`](VERSION) file is the authoritative release number:

- Increment **MAJOR** for incompatible configuration, API, or upgrade changes.
- Increment **MINOR** for backward-compatible features.
- Increment **FIX** for backward-compatible corrections and security fixes.

The version is injected into the binary, exposed at `/version`, displayed in
the UI footer, applied as the OCI image version label, and used as the GHCR
image tag. Helm's chart version, application version, and admin image tag mirror
the root value. Run this before committing a release:

```sh
./scripts/check-version.sh
```

The image workflow runs the same check and refuses to publish mismatched or
malformed versions. Release `0.20.0` is a MINOR increment from `0.19.0`. It adds
a signed-in account card to the sidebar and an Account dialog with the current
session's details, served by `GET /auth/session`, and the optional
`TRUSTED_PROXY_HOPS` setting for running behind reverse proxies.

### Releasing without a deployment gap

Fleet reconciles as soon as `main` changes, but the image build takes a couple
of minutes. Build the image from a release branch first so the pod never waits
for a tag that does not exist yet:

```sh
git switch -c release/X.Y.Z
git add -A && git commit -m "feat: release X.Y.Z"
git push -u origin release/X.Y.Z
gh workflow run admin-image.yml --ref release/X.Y.Z

```

GitHub's filtered run searches can lag, so match the run by commit instead.
`main` is pushed only if the build succeeds:

```sh
sha=$(git rev-parse HEAD)
run_id=
for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
  run_id=$(gh run list --workflow admin-image.yml --limit 20 \
    --json databaseId,headSha --jq "[.[] | select(.headSha == \"$sha\")][0].databaseId // empty")
  [ -n "$run_id" ] && break
  sleep 5
done
if [ -z "$run_id" ]; then
  echo "No build found for $sha; main was not pushed."
elif gh run watch "$run_id" --exit-status; then
  git switch main && git merge --ff-only release/X.Y.Z && git push origin main
else
  echo "Build failed; main was not pushed."
fi
```

## Zabbix monitoring

The admin sidecar serves Prometheus-format metrics on TCP/9154 through the
`smtp-relay-metrics` Service. Download the template file for your Zabbix version
from the **Monitoring** page, or take it from
[`admin/cmd/smtp-admin/zabbix`](admin/cmd/smtp-admin/zabbix):

| | Zabbix 7.0 to 7.4 | Zabbix 8.0 |
| --- | --- | --- |
| File | `smtp-relay-zabbix-7.0.yaml` | `smtp-relay-zabbix-8.0.yaml` |
| Items, triggers, thresholds | Same | Same |
| Host Wizard | No | Yes, with labelled settings |
| Kubernetes API certificate check | Not verified | Verified by default |
| Dashboard | Graphs | Status tiles, problems, honeycombs, graphs, item cards |

Both use the same identifiers. After upgrading Zabbix, import the 8.0 file over
the 7.0 one with **Update existing** and **Create new** selected; history and
the discovered host are kept. Each file contains two templates:

| Template | Purpose |
| --- | --- |
| `SMTP relay Kubernetes discovery by HTTP` | Finds the metrics Service through the Kubernetes API and creates the relay host |
| `SMTP relay by HTTP` | Items, triggers, graphs, and dashboard; linked to the discovered host automatically |

1. In Zabbix, open **Data collection → Templates → Import** and import the file.
2. Open the existing host that carries `Kubernetes Cluster by HTTP` (8.0), or the
   older `Kubernetes cluster state by HTTP` or `Kubernetes nodes by HTTP`
   template, and also link
   `SMTP relay Kubernetes discovery by HTTP`. It reuses that host's
   `{$KUBE.API.URL}` and `{$KUBE.API.TOKEN}` macros, and the list permission on
   Services that the Zabbix Helm chart already grants.
3. Within about five minutes a host named `SMTP relay: smtp/smtp-relay` appears.
   Select **Execute now** on the discovery rule to avoid the wait.

Discovered hosts inherit the proxy of the Kubernetes host. A Zabbix proxy in
the cluster can reach the ClusterIP Service directly. If Zabbix polls from
outside the cluster, set `monitoring.service.type: LoadBalancer` with the same
MetalLB annotations as `adminService`; discovery then uses that address.

### Certificate verification in Zabbix 8.0

The 8.0 edition checks the Kubernetes API certificate before sending the API
token, controlled by `{$HTTP.TLS.VERIFY}` (`full`, `peer`, or `none`) like the
official 8.0 templates. K3s signs its API certificate with a private CA. If the
discovery rule reports `SSL certificate ... verify result`, either add the K3s
CA (`/var/lib/rancher/k3s/server/tls/server-ca.crt`) to the trusted CAs of the
Zabbix server or proxy, or set `{$HTTP.TLS.VERIFY:"SMTP relay"}` to `none` on the
Kubernetes host. A failed check does not remove hosts already discovered.

### Alerts

| Problem | Severity | Default condition |
| --- | --- | --- |
| Postfix is not accepting connections | Disaster | Three failed SMTP greetings |
| Mail is queued and not being delivered | High | Mail waiting 15 minutes and no SES handoff for 15 minutes |
| Queue depth is critical / Messages are queueing up | High / Warning | More than 100 for 5 minutes / 25 for 10 minutes |
| Oldest queued message is far too old / Messages are waiting too long | High / Warning | Over 1 hour / 15 minutes |
| Metrics are unavailable | High | No data for 5 minutes |
| Queue volume is almost full / running out of space | High / Warning | Under 5% / 15% free |
| Collector is failing | Average | One metric source unreadable for 10 minutes |
| HTTPS certificate has expired / expires soon | Average / Warning | Expired / under 14 days |
| Messages are bouncing | Warning | More than 5 in an hour |
| Upstream authentication failure | Warning | Any in an hour |
| Other issue categories | Warning | More than 10 in an hour (50 for untrusted clients) |

Held messages never raise queue alerts. Related problems depend on each other,
so one outage does not produce a page of alerts. Every threshold is a
`{$SMTP.*}` macro; tune one issue category with a macro context such as
`{$SMTP.ISSUES.WARN:"DNS resolution failure"}`.

Both files are generated by
[`scripts/generate-zabbix-templates.py`](scripts/generate-zabbix-templates.py);
edit that script rather than the YAML.

To check the endpoint directly:

```sh
kubectl -n smtp port-forward service/smtp-relay-metrics 9154:9154
curl -s http://127.0.0.1:9154/metrics
```

## Operations

The Dashboard refreshes on request and supports message-level queue management.
It charts delivered messages and issue events per clock hour across the rolling
24-hour window; hovering, tapping, or arrowing through the chart shows each
hour's figures, and a table view lists them all. The dashboard
shows current queue pressure, accepted/delivered/bounced/rejected activity,
deferred attempts, p95 SES handoff delay, the last successful SES handoff, and a
privacy-safe latest issue category. It also displays the live SMTP LoadBalancer
address alongside the configured DNS hostname. A monthly card estimates the
us-east-1 SES outbound sending charge at $0.10 per 1,000 successful recipient
handoffs, based on [Amazon SES pricing](https://aws.amazon.com/ses/pricing/).
It excludes free-tier allowances, credits, attachment-data charges, and data
transfer, so it is not a replacement for the AWS bill. Delivered volume is
compared with the immediately preceding 24 hours; estimated cost is compared
with the same calendar point in the previous month. **View 12-month history** on
the cost card opens a monthly chart and table. Totals for finished months are
saved to the `smtp-relay-ses-history` ConfigMap every six hours and whenever the
Dashboard loads, so history builds up beyond the log retention; months from
before the first save show as not tracked. The **Security** page changes the
local `admin` password and configures single sign-on; neither restarts the
relay. Certificate lifecycle details
and controls live on the dedicated Certificate page. The health banner applies
the same default thresholds as the Zabbix template.

SMTP and certificate application settings are managed in the web interface;
only deployment plumbing such as images, ports, storage, and the MetalLB VIP
remains in Git. Seventy compressed daily Postfix logs are retained on the
existing queue volume, so the current and comparable previous calendar periods
can be calculated without a database or additional metrics container.
Immediately after upgrading from an older release, comparisons only include the
logs that were already retained; complete month-over-month coverage accumulates
over the next two months. “Delivered” means Postfix
successfully handed a message to SES; it does not confirm final placement in the
recipient's inbox.
Equivalent CLI operations remain available:

```sh
# Follow Postfix logs
kubectl -n smtp logs -f statefulset/smtp-relay -c mail

# Inspect the queue
kubectl -n smtp exec smtp-relay-0 -c mail -- mailq

# Flush queued mail
kubectl -n smtp exec smtp-relay-0 -c mail -- postfix flush
```

Watchtower is not used. Upgrade the pinned Postfix chart/image and admin image
tags through Git, then allow Fleet to reconcile them.

## References

- [Rancher Continuous Delivery overview](https://ranchermanager.docs.rancher.com/integrations-in-rancher/fleet/overview)
- [Fleet Git repository contents](https://fleet.rancher.io/explanations/gitrepo-content)
- [K3s ServiceLB networking](https://docs.k3s.io/networking/networking-services#service-load-balancer)
- [`boky/postfix` configuration and Helm chart](https://github.com/bokysan/docker-postfix)
