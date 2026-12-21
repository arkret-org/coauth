# 授权与会话

`coauth` 负责认证用户和客户端，然后签发 OAuth/OIDC token 或 Arkret
session grant，供下游服务验证。

## 会话类型

### 浏览器会话

用户通过 Web UI 登录后，`coauth` 会创建浏览器会话，并以加密 Cookie 保存。

### OAuth 会话

OAuth 会话在客户端完成授权流程后创建，关联以下信息：

- 被授权的用户（如果该 grant 绑定用户）
- 请求授权的客户端
- 已授予的 scope
- access token 与 refresh token

### Arkret Session Grant

Station 通过[内部认证通道](../setup/station.md)向
`POST /_coauth/internal/session-grants/introspect` 提交本次出示的完整不透明凭据和受众。
按 ID 查询仅用于管理。签名响应返回活跃标记、状态和非敏感元数据，包括账号、持有者、
权限范围、受众、有效期及 `session_anchor_at`。

首次签发时，签发方将会话起点固定为 `not_before`。标准凭据轮换时继承该值，
恢复凭据不可轮换。`arkret.session_grant_ttl` 用于设置凭据有效期。即使凭据的到期时间
推迟，从原始会话起点计算的授权时限也不会随之延长。

## Grant Types

### Authorization Code

适合有浏览器交互能力的客户端。客户端把用户重定向到 `coauth`，拿到授权码后再换取
token。

### Device Authorization

适合不方便承载浏览器 redirect 的设备或 CLI。设备展示 code，用户在另一台设备确认，
客户端轮询直到 token 签发完成。

### Client Credentials

适合服务间自动化。客户端以自身身份认证，不需要用户浏览器会话。

## Access Token

Access token 对客户端是不透明字符串，`coauth` 在服务端保存 token 元数据：

- subject
- client
- granted scopes
- expiry
- revocation state

用户、管理员或授权客户端都可以通过撤销端点撤销 token。

## Personal Session

管理员可以签发 personal access token，用于自动化或委托用户操作。它们携带预定义
scope 和过期时间，可通过 admin API regenerate 或 revoke。
