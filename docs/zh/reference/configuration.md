# 配置文件参考

`coauth` 使用 YAML 配置文件。可以先生成一份完整样例：

```bash
coauth config generate > config.yaml
```

`docs/config.schema.json` 来自 `coauth_config::RootConfig` 自动生成。环境变量覆盖使用
`COAUTH_` 前缀。

## `http`

控制公开 URL、监听器以及暴露哪些路由组。

```yaml
http:
  public_base_url: https://auth.example.com/
  issuer: https://auth.example.com/
  listeners:
    - name: web
      binds:
        - address: "[::]:8080"
      resources:
        - name: discovery
        - name: human
        - name: oauth
        - name: restapi
        - name: assets
          path: ./dist
        - name: adminapi  # 管理 API
```

### `http.listeners`

常见资源名：

- `discovery`：`/.well-known/*`
- `human`：浏览器页面
- `oauth`：OAuth / OIDC 端点
- `restapi`：SPA/API 后端
- `assets`：前端静态资源
- `adminapi`：`/_coauth/admin/*`
- `health`、`prometheus`：运维端点

### 请求体限制与超时

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `http.max_body_bytes` | `1048576` (1 MiB) | 请求体最大字节数；与 Arkret `ak.server.read.describe.limits.max_body_bytes` 对齐。 |
| `http.request_timeout_seconds` | `30` | 每请求处理超时；填 `0` 表示关闭。 |
| `http.shutdown_grace_seconds` | `30` | 收到 SIGTERM/SIGINT 后给在途请求的完成时间。 |
| `http.trusted_proxies` | RFC1918 + 回环 | 允许设置 `X-Forwarded-For` 的 CIDR 段，详见 [反向代理](../setup/reverse-proxy.md)。 |

## `database`

PostgreSQL 连接配置。

```yaml
database:
  uri: postgresql://coauth:password@localhost/coauth
  min_connections: 0
  max_connections: 10
  connect_timeout: 30
```

`coauth` 不应直接连接到 transaction pooling 模式的 pgBouncer / pgCat，因为服务依赖
需要 session 语义的 PostgreSQL 特性。

## `arkret`

Arkret 部署元数据，叠加在通用 OIDC server 之上。

```yaml
arkret:
  deployment_profile: organization
  principal_method: did:webvh

  stations:
    - name: coland
      endpoint: https://coland.example.com/
      internal_authority_shared_secret_file: /run/secrets/coland_internal_authority_shared_secret
      embedded_webvh_registration_bearer: ${COLAND_WEBVH_REGISTRATION_BEARER}

  # 配置多个 Station trust edge 时必须显式指定。
  owning_station: coland

  identity_registry:
    resolver: https://resolver.example.com/
    proof_required_for_pairwise: true

  admin_audience: ak:did_core:web:auth.example.com
  session_grant_ttl: 300
```

- `stations`：受信任 Station 配置；首次启动从 exact endpoint 完整验证 WebVH
  history 与 authenticated service resolution 后自动持久化身份和防回滚 floor。
  不配置 `service_id`，也不需要管理员 bootstrap；裸 Describe 或 shared secret
  单独都不能建立或替换身份。shared secret 可内联，也可通过同名 `_file` 字段在
  启动时读取一次。
- `deployment_profile`：身份部署 profile。只有 `personal_node` 可接受
  `did:web` principal DID。
- `principal_method`：principal DID 方法。默认 `did:webvh`；`did:web`
  必须显式搭配 `deployment_profile: personal_node`。
- `identity_registry`：委托的 DID / identity resolver，通常是 public DID resolver 服务
- `owning_station`：选择拥有此部署私有 Account Authority 组件的 Station。
  仅配置一个 Station 时自动选择；配置多个 Station 时必须显式填写名称。
- Coauth 没有独立的 Arkret service DID 或 service registration。trust preflight
  完成后，它仅在 Account Authority 被委托的私有 issuer/controller 职责中使用已验证的
  owning Station 身份。
- Station 的 audience/DID 由配置 pin 或持久化的 trust enrollment 固定；
  `/_arkret/describe` 仅用于首次绑定与持续复验时的在线身份链核验。
- `admin_audience`：Arkret admin 集成期望的 audience，取 `did_core_id`；默认回退到 owning Station id
- `session_grant_ttl`：REST auth bridge 登录/交换路径以及 refresh endpoint
  返回的 Arkret session-grant JWT 生命周期，单位秒；默认 `300`（5 分钟）。

## `templates`

可选的 HTML 模板与翻译文件路径覆盖。

```yaml
templates:
  path: ./templates
  translations_path: ./translations
```

## `clients`

静态 OAuth / OIDC client 注册项，会在启动时同步到数据库。

```yaml
clients:
  - client_id: 01HFVBY12TMNTYTBV8W921M5FA
    client_auth_method: client_secret_post
    client_secret: super-secret
    redirect_uris:
      - https://app.example.com/callback
```

## `secrets`

应用加密密钥和 JOSE 私钥的持久存储。

```yaml
secrets:
  backend: encrypted_file
  path: /var/lib/coauth/keystore.v1
  master_key_file: /run/secrets/coauth_runtime_keys_master_key
```

`backend` 可选当前用户的平台凭据库 `platform`，或 `encrypted_file`。后者的数据文件与
32-byte、base64 编码的 master-key 文件必须分开备份。KeyStore 为空时，使用带
`--first-provisioning` 的生产 server；共享同一存储的并发首次启动原子复用首个提交值；后续 server、worker 和 `config sync` 只装载已存在
的 bundle，缺失时 fail closed。所有副本必须共享同一 encrypted file 和 master key。

## `passwords`

本地密码登录配置。

```yaml
passwords:
  enabled: true
  minimum_complexity: 3
  scheme:
    algorithm: argon2id
```

口令仅使用配置的哈希方案，默认为 argon2id。若配置使用 bcrypt，cost 须在 4..=31
之间，`secret` / `secret_file` pepper 不得包含 NUL 字节且长度须小于 71 字节，新写入与
rehash 的口令须满足 `UTF-8 字节数 + pepper 字节数 <= 71` 且不含 NUL 字节（不会静默截断）。

## `account`

自助账户管理开关。

```yaml
account:
  email_change_allowed: true
  displayname_change_allowed: true
  password_registration_enabled: false
  password_registration_contact_required: true
  registration_email_delivery_bypass_allowed: false
  password_change_allowed: true
  password_recovery_enabled: false
  account_deactivation_allowed: true
  login_with_email_allowed: false
  admin_portal_url: https://admin.example.com/
  registration_token_required: false
  bootstrap_admin_token: null
```

`bootstrap_admin_token` 是首个管理员账号的可选引导密钥。配置后，如果当前还没有管理员，
注册完成页会要求输入该 token；匹配成功的新账号会被标记为管理员。不输入 token 的注册
仍会作为普通用户完成；一旦系统里已有任意管理员，该 token 就不再授予管理员权限。

环境变量示例：

```bash
COAUTH_ACCOUNT__BOOTSTRAP_ADMIN_TOKEN=bootstrap-secret
```

## `captcha`

为登录、恢复、注册等易受滥用的流程配置 CAPTCHA。

```yaml
captcha:
  service: recaptcha_v2
  site_key: "site-key"
  secret_key: "secret-key"
```

## `policy`

授权策略引擎配置。

```yaml
policy:
  engine: cedar
  cedar_policy_file: ./policies/cedar/default.cedar
```

当前项目原生支持 Cedar，也可以在编译相应 feature 后把决策委托给远端策略服务。

## `rate_limiting`

登录、恢复、注册等流程的限流配置。

```yaml
rate_limiting:
  login:
    per_ip:
      burst: 3
      per_second: 0.05
    per_account:
      burst: 1800
      per_second: 0.5
  identity_resolution:
    per_ip:
      burst: 60
      per_second: 1.0
```

`identity_resolution` 独立限制公共 DID resolve/document 读取；默认每个来源 IP 每分钟 60 次，
不会与 handle directory 查询共享配额。

## `telemetry`

Tracing、metrics 和 Sentry 错误上报。

```yaml
telemetry:
  tracing:
    exporter: otlp
    endpoint: https://otel.example.com:4318
  metrics:
    exporter: prometheus
  sentry:
    dsn: https://public@host/1
```

## `email`

邮件发送配置。

```yaml
email:
  from: '"coauth" <noreply@example.com>'
  provider:
    type: resend
    api_key: re_xxxxxxxxx
```

支持的 provider family 包括 `blackhole`、`smtp`、`sendmail`、`resend`、
`sendgrid`、`twilio`、`brevo`、`aws_ses` 和 `http_webhook`。

## `sms`

短信发送配置。

```yaml
sms:
  provider:
    type: twilio
    account_sid: ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
    auth_token: your-auth-token
    from_number: "+12065550123"
```

## `upstream_oauth`

用于联邦登录的受信任 upstream OAuth / OIDC provider。

```yaml
upstream_oauth:
  providers:
    - id: 01HFVBY12TMNTYTBV8W921M5FA
      issuer: https://accounts.google.com
      client_id: your-client-id
      client_secret: your-client-secret
      token_endpoint_auth_method: client_secret_post
      scope: "openid email profile"
```

这个配置段会和 `clients` 一样，在启动时同步到数据库。

## `branding`

服务名、Logo、页脚链接、隐私政策、服务条款等品牌化配置。

```yaml
branding:
  service_name: Example Auth
  logo_uri: https://assets.example.com/logo.svg
  policy_uri: https://example.com/privacy
  tos_uri: https://example.com/terms
```

## `experimental`

还可能继续调整形态的实验性开关和时长参数。

```yaml
experimental:
  access_token_ttl: 300
```

## `storage`

文件或对象存储后端配置，用于上传资源和后续二进制工件。

```yaml
storage:
  backend: fs
```

使用 S3 兼容对象存储时，将 `storage.backend` 设为 `s3` 或 `s3-compatible`，并填写 `storage.bucket`。Coauth 序列化配置时会统一写为 `s3`。
