# Running with Docker / Docker Compose

Both platforms ship in a Cosign-signed image index. [Image tags and digest pinning](../../container-images.md)

## Minimal `docker-compose.yaml`

```yaml
services:
  postgres:
    image: postgres:17-alpine
    environment:
      POSTGRES_USER: coauth
      POSTGRES_PASSWORD: change-me
      POSTGRES_DB: coauth
    volumes:
      - coauth-pg:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U coauth -d coauth"]
      interval: 10s
      timeout: 5s
      retries: 6
    restart: unless-stopped

  coauth:
    image: ghcr.io/arkret-org/coauth:edge
    depends_on:
      postgres:
        condition: service_healthy
    command: ["server", "--config", "/etc/coauth/config.yaml"]
    environment:
      COAUTH_CONFIG: /etc/coauth/config.yaml
      COAUTH_DATABASE__URI: postgresql://coauth:change-me@postgres/coauth
    read_only: true
    tmpfs:
      - /tmp
    volumes:
      - ./config.yaml:/etc/coauth/config.yaml:ro
      - ./master-key:/run/secrets/coauth/master-key:ro
      - coauth-state:/var/lib/coauth
    ports:
      - "7080:7080"   # public HTTP listener
      - "127.0.0.1:8091:8091"   # health and metrics on the Docker host
    # The image HEALTHCHECK reads COAUTH_CONFIG and probes /health.
    restart: unless-stopped

volumes:
  coauth-pg:
  coauth-state:
```

This example uses disposable local database credentials. Use a secret manager
for production. Supply a separately stored `master-key` file containing a
base64-encoded 32-byte key. UID/GID 65532 needs read access to the key and
configuration and write access to `/var/lib/coauth`. For a new empty store,
append `--first-provisioning` to the server command for the first startup
only. Keep the same encrypted store and master key when recreating the pod.
Use the [Kubernetes guide](../kubernetes.md) for the chart and PVC layout.

A minimal `config.yaml` to pair with this stack:

```yaml
http:
  public_base_url: http://localhost:7080/
  listeners:
    - name: public
      resources:
        - name: discovery
        - name: human
        - name: oauth
        - name: restapi
        - name: assets
      binds:
        - address: "[::]:7080"
    - name: internal
      resources:
        - name: health
        - name: prometheus
      binds:
        - address: "0.0.0.0:8091"

arkret:
  admin_audience: ak:did_core:web:localhost
  stations:
    - name: coland
      endpoint: https://coland.example.com/
      trust_domain: ak:trust_domain:coland.example.com

secrets:
  backend: encrypted_file
  path: /var/lib/coauth/keystore.v1
  master_key_file: /run/secrets/coauth/master-key

passwords:
  enabled: true
```

## Health probes

The image probes `/health` on the configured health listener. Use `/livez`
for process liveness, `/healthz` to check the database and `/readyz` to
check signing keys, Station trust and TLS readiness as well. No shell or
HTTP utility is required inside the distroless image.

To keep Prometheus metrics on a separate listener, set
`COAUTH_METRICS_BIND`, for example `COAUTH_METRICS_BIND=127.0.0.1:9091`.
This adds a metrics-only listener at `/metrics`; see
[Observability](../observability.md#prometheus-metrics).

## Verifying image signatures

```sh
cosign verify \
  --certificate-identity-regexp 'https://github\.com/arkret-org/coauth/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/arkret-org/coauth:edge
```

## See also

- [Installation](installation.md) — pre-built binaries and source builds.
- [Running the service](running.md) — systemd, configuration, doctor.
- [Reverse proxy](reverse-proxy.md) — `X-Forwarded-For` /
  `trusted_proxies` setup, PROXY protocol.
- [`misc/systemd/coauth.service`](../../../misc/systemd/coauth.service)
  — sample systemd unit for non-Docker deployments.
