# Station 配置

coauth 作为所属 Station 的部署私有账号认证组件运行，位于 Station 发布的 Account
Authority surface 背后。Coland 等下游 Station 消费 OAuth/OIDC token 和 Arkret
session grant，但不会把 coauth 发现为独立 Arkret 服务角色。

## 配置 Coland Station

在 `arkret.stations` 中声明受信任的 Station：

```yaml
arkret:
  stations:
    - name: coland
      endpoint: https://coland.example.com/
      trust_domain: ak:trust_domain:coland.example.com
      internal_authority_shared_secret_file: /run/secrets/coland_internal_authority_shared_secret
```

- `name`：面向运维的 Station 标识。
- `endpoint`：通过 Arkret/OIDC discovery 发布的基础 URL。
- `trust_domain` 与 `internal_authority_shared_secret{_file}`：部署内固定通道的
  显式边界；文件在启动时只读取一次。

可选的 `embedded_webvh_registration_bearer` 供转发客户签署的 DID operation 时使用。以下私有接口共用内部通道凭据。

## 自动验证与耐久绑定

首次启动不要求管理员知道 Station service ID，也不要求执行初始化命令。coauth 从
配置的 exact endpoint 在线完整验证 WebVH 历史、service-identity binding、
authenticated resolution、role 与 endpoint binding，随后原子持久化 pin、防回滚
floor 和审计记录。裸 `/_arkret/describe` 响应或 shared secret 单独都不能建立身份；
并发实例只有验证出完全相同 tuple 才能幂等收敛。

Coauth HTTP 服务不会等待这项验证完成才开始监听。它会先发布 OIDC discovery、
公开 JWKS 和健康检查端点，让全新的 Station 能够取得 Account Authority 公钥；
后台验证成功前，业务路由统一返回 `503`，`/readyz` 也保持未就绪。独立 Worker
仍会在处理任务前执行同步 preflight。

发生合法的身份 genesis（新 SCID）后，显式替换 pin:

```console
$ coauth station trust replace --name coland \
    --expect-old ak:did_core:webvh:<old-scid> \
    --accept-new ak:did_core:webvh:<new-scid>
```

替换会在同一事务中吊销绑定旧 audience 的 session grant。
`coauth station trust revoke --name coland` 则整体移除 pin；此后服务在
下一轮自动完整验证重新建立 binding 之前拒绝提供服务。

## 部署私有 Account Authority 签名方

coauth 是所属 Station 的内部 Account Authority 进程。其签名凭据只属于部署内部：
它不是 Arkret service kind，不进入公开服务注册，也不通过 role-local Describe 或
peer discovery 暴露。客户端只从所属 Station 的
`authentication_metadata.account_authority` 发现入口 URL。

签名密钥和任何进程本地标识均为实现细节，不得进入公开服务注册，不得作为服务 DID
发布，也不得用于 peer/federation 身份。恢复与轮换通过 Station 部署的私有密钥管理
流程完成。

## 设备配对

将 `POST /_arkret/gate/account/device-pairings` 及其下的 `/claim-code`、`/propose`、`/confirm` 和 `/approve` 命令路由到 Coauth。批准设备通过 `/propose` 冻结候选授权。新设备签署原件，再通过 `/confirm` 提交请求 ID、配对码、候选摘要和签名，无需已有会话。两条命令都需要 `Idempotency-Key`。批准设备核验候选签名后才能调用 `/approve`。

Coland 提供只读的 `/_arkret/open/device-pairings/resolve` 和 `/status` 接口。配对码只能放在 JSON 请求体内。

## 部署内服务调用

Coland 与 Coauth 在上述 Station 配置的两个方向使用同一个 `Authorization: Bearer` 凭据。Coland 的 `COLAND_INTERNAL_AUTHORITY_SHARED_SECRET` 与对应 Station 条目的密钥相同。Coland 从 `COLAND_ACCOUNT_AUTHORITY_URL` 派生固定路径，Coauth 从已验证 Station 的 `endpoint` 发起反向调用。配置加载无需等待对端就绪。

| 调用方向 | POST 路径 | 用途 |
| --- | --- | --- |
| Coland → Coauth | `/_coauth/internal/session-grants/introspect` | 查询会话 grant 状态 |
| Coland → Coauth | `/_coauth/internal/auth-sessions/logout` | 终止认证侧会话 |
| Coland → Coauth | `/_coauth/internal/controller-gate-attestations` | 签发控制者账号状态证明 |
| Coland → Coauth | `/_coauth/internal/device-pairing/resolutions` | 解析配对 token |
| Coland → Coauth | `/_coauth/internal/device-pairing/status-queries` | 查询配对结果 |
| Coauth → Coland | `/_coland/account-authority/principal-genesis/admit` | 接纳主体控制记录创世请求 |
| Coauth → Coland | `/_coland/account-authority/events/admit` | 接纳完成配对的设备授权事件 |
| Coauth → Coland | `/_coland/account-authority/current-device/check` | 核验当前设备授权、代次和持有证明 |
| Coauth → Coland | `/_coland/account-authority/agent-participation/read` | 读取 Agent 参与状态 |
| Coauth → Coland | `/_coland/account-authority/agent-session-authority/read` | 按当前授权核定 Agent 会话范围；首次签发使用已持久化的预留起点，刷新使用原会话起点 |
| Coauth → Coland | `/_coland/gate/account/project` | 原子同步账号与主 localpart |

内部 Bearer 标识调用方所属的 Station。Grant 的 audience、设备持有证明和业务对象签名仍按各自接口校验。内省还要求 Coauth 使用当前 WebVH 授权的 `#station-signing` 公钥验证 Station 请求签名。Coland 使用委托的 `#account-authority` 公钥验证 HTTP 200 响应，验签成功后才能使用元数据。代理须保留请求方法、路径、认证头、签名头及正文原始字节。两端时钟偏差不得超过 30 秒。每次重试都要重新签名，PostgreSQL 保留请求随机数摘要 90 秒。

准入核验本次出示的完整凭据及受众。按 ID 查询只能用于管理。签名覆盖的元数据携带 `session_anchor_at`，刷新须逐次继承该值，不能靠轮换延长限时授权。

重启时保留 Coauth 原有加密密钥。签发和恢复账本使用该密钥保护凭据、预留、意图及响应原件。密钥缺失或不匹配时无法恢复原件。更新后的初始结构要求使用全新预发布数据库。两端分别保管各自的密钥和数据库。

升级时配套更新两端，使账号投影及主 localpart 写入同时切换到已有内部通道密钥。设备刷新使用 current-device/check。Coland 的设备公钥目录仍可单独查询，Coauth 的当前调用清单见上表。原先列出的 capability fanout 没有对应的生产路由。

## Discovery

coauth 只在 `/.well-known/openid-configuration` 发布标准 OpenID Provider discovery。
Arkret Describe 与 `authentication_metadata.account_authority` 入口由所属 Station 发布；coauth
不暴露 role-local `/_arkret/describe` 端点。

首次绑定已发布 DID 时，Coauth 独立获取完整日志和见证记录。核验每个启用见证的历史版本，并要求末条有见证。每个版本的有效票数须达到方法阈值和部署下限中较高者。

- `personal_node` 和 `small_team` 至少一票。同站自见证只提供降级保障。
- 默认的 `organization` 及以上配置至少两票，且须验证至少两个独立控制组织。
- 外部托管时，末条只统计 `arkret.registration_trusted_witnesses` 中不同于当前更新密钥的 Ed25519 `did:key`。空列表会禁用外部注册。

管理员须独立核实见证密钥的控制方，在 `arkret.registration_witness_organizations` 中将受信 `did:key` 映射到控制组织的 `did:webvh`。同一组织的多个密钥及搬迁前后的 DID 按稳定组织 ID 合并计数。不得采用注册人自报的绑定。组织归属变化或撤销后须及时更新配置。缺少足够的独立绑定时，需要该保障的注册会失败。此项检查不适用于新建 DID 的首次发布、已接纳证据的历史回放或普通 PCR 操作。
