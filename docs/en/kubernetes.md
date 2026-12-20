# Kubernetes deployment

The [Helm chart](../../charts/coauth/) and [native manifests](../../deploy/k8s/)
run one Coauth pod. PostgreSQL stores account and replay state. A dedicated
volume stores the encrypted KeyStore and local data. Give Coauth its own
database role, configuration, PVC, wrapping key and service credentials.
Communicate with the owning Station through its configured network endpoint.
Never mount the Station's database, configuration or private keys.

## Prepare the inputs

Use a verified release tag for `ghcr.io/arkret-org/coauth`. Replace all example
origins and trust domains. Provision these Secrets in the Coauth namespace
through the deployment's secret manager.

| Secret | Entry | Use |
| --- | --- | --- |
| `coauth-db` | `url` | PostgreSQL URI injected as `COAUTH_DATABASE__URI`. The CLI merges it into `database.uri` when loading the explicit config. |
| `coauth-keystore` | `master-key` | File containing the base64 representation of a 32-byte wrapping key, mounted at `/run/secrets/coauth/master-key`. |
| `coauth-config` | `config.yaml` | Complete private configuration, mounted read-only at `/etc/coauth/config.yaml`. Additional entries such as `station-channel` can supply per-edge file credentials. |

Start with the [configuration example](../../DEPLOYMENT.md#configuration).
Do not enable `--no-env-overrides` when using the database Secret. Never put
credentials in `config.yaml` under Helm values. The chart renders that value
as a ConfigMap when `config.existingSecret` is empty. With a private config
Secret, the chart omits the ConfigMap. Restart the pod after external Secret
changes so the process reads the new values.

Both deployment methods use UID/GID and fsGroup `65532`, a read-only root
filesystem, a writable `/tmp` and a PVC mounted at `/var/lib/coauth`. The
encrypted file belongs at `/var/lib/coauth/keystore.v1`. Ensure the storage
driver honors fsGroup or provision ownership before starting the pod. Keep
the wrapping key outside this volume.

## Render and provision

Run from the Coauth repository. These commands render locally.

```sh
helm lint --strict charts/coauth
helm template coauth charts/coauth --namespace auth \
  --set config.existingSecret=coauth-config \
  --set database.urlSecret=coauth-db \
  --set persistence.existingClaim=coauth-data
```

Omit `persistence.existingClaim` to let Helm create a ReadWriteOnce PVC.
For a new, intentionally empty store, authorize one initial startup with
`firstProvisioning=true`. Set it back to false once the bundle exists.
For an existing deployment, point the release at its original PVC and key.
The default Recreate strategy stops the old writer before starting its
replacement. Disabling persistence uses temporary storage and is suitable
only for disposable testing.

When upgrading an older pod that used an emptyDir, preserve its encrypted
bundle and required local data before terminating it. Arrange a consistent
backup and restore into the new PVC using the original wrapping key. Never
enable initial provisioning to repair a missing production bundle.

The native alternative uses `deploy/k8s/pvc.yaml` and requires the three
Secrets above. It listens on port 7080. The Helm example listens on 8080.
Match the health listener in the supplied configuration to the selected
container port. For native initial provisioning add `--first-provisioning`
to server arguments once, then remove it.

## Verify replacement and routing

Check `/livez` for process liveness and `/healthz` for database availability.
Readiness at `/readyz` also requires usable signing keys, Station trust and
the TLS deployment probe. After replacing the pod, verify the same PVC,
public signing identity and database state. Check that the old proof cannot
be replayed. Keep admin endpoints off public ingress and metrics on the
internal service port.

Enable `networkPolicy.enabled` with the actual PostgreSQL, upstream OIDC and
Station CIDRs. Adjust the DNS selectors to match the cluster. For a mounted
public URL, preserve the configured prefix exactly once when forwarding
requests. Reject duplicate authorization and DPoP fields before a proxy can
combine them.

## Debugging a distroless container

`coauth` images are distroless and contain no shell, package manager,
or coreutils. Standard `kubectl exec -it … -- sh` will fail. Operators
have three supported patterns:

1. **`kubectl debug` ephemeral container** — attaches a busybox /
   debug-tools container that shares the target pod's process and
   network namespaces. The `coauth` container itself is untouched.

   ```sh
   kubectl debug -n auth pod/coauth-7c89b6f5d9-abcde \
     --image=busybox:1.36 \
     --target=coauth \
     -it
   ```

   From the ephemeral container you can `wget http://localhost:8080/readyz`,
   inspect `/proc/<pid>/`, and read open sockets through `/proc/net/tcp`.

2. **Sidecar tools container** — for persistent debugging (e.g. a
   staging cluster), attach a long-running sidecar with strace / curl
   to the Deployment template. Disable in production via Helm values.

3. **Pull logs and metrics** — most production issues should be
   resolvable from logs (`kubectl logs`), Prometheus (`/metrics`), and
   traces (OTLP exporter). The distroless image is intentional: no
   shell means no attack surface for shell-based exploits.

Do **not** rebuild the production image with `busybox` baked in to
"make debugging easier" — that defeats the security posture.

## Network policy

Restrict the database namespace and only allow `coauth` pods to reach
Postgres on port 5432. Expose `/metrics` only inside the cluster; never
publish port 9091 through an ingress.

[Image tags and digest pinning](../container-images.md)
