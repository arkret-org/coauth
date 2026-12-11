# 使用管理 API

`coauth` 提供 REST-like 管理 API，供管理员、`codmin` 和受信任的自动化系统管理账号、
会话、设备、claim、OAuth 客户端、通知渠道、连接器和策略数据。

管理 API 默认不暴露。需要在 `http.listeners` 的 `resources` 中启用 `adminapi`。所有请求
都必须携带具备 `urn:coauth:admin` 或 `urn:arkret:admin:*` 的访问令牌。

## API 文档

默认构建不包含运行时 OpenAPI 文档或 Swagger UI。用 `cargo build --features openapi`
显式构建并启用监听器的 `adminapi` 资源后，可访问以下路径：

- `GET /_coauth/admin/openapi.yaml`：根据实际挂载的管理 API 生成的文档。
- `GET /api-doc/admin/openapi.json`：兼容 Swagger 工具的 JSON 版本。
- `GET /admin-swagger-ui/`：服务内置 Swagger UI。

账户 API 监听器上的 `/.well-known/arkret/openapi.yaml` 也仅在启用该 feature 时提供，
只描述实际挂载的 `/_arkret/*` 路由，不包含管理 API。发现与调用管理 API 不依赖此 feature。

Arkret-native 管理面现在包含 `GET /_coauth/admin/accounts`、
`GET /_coauth/admin/accounts/{id}`、`POST /_coauth/admin/accounts/{id}/lock` 和
`POST /_coauth/admin/accounts/{id}/disable`。DID binding、设备管理、claim
签发/吊销、policy dry-run 和 signed policy decision audit 路由已经进入 OpenAPI，
并作为受保护端点提供。设备清单从已持久化的 session grant 和设备吊销审计记录派生；
policy dry-run 会持久化 signed decision audit record，随后可通过 decision-audit
路由查询。

## 认证方式

管理 API 支持两种认证方式：

### 1. 交互式认证

使用浏览器会话进行认证。适合通过 Web 界面手动管理：

```bash
# 先通过设备码流程获取令牌
sh ./misc/device-code-grant.sh https://auth.example.com/ urn:coauth:admin
```

### 2. OAuth 令牌

使用客户端凭据流程获取管理 API 的访问令牌：

```bash
curl -X POST https://auth.example.com/oauth/token \
  -d "grant_type=client_credentials" \
  -d "client_id=你的客户端ID" \
  -d "client_secret=你的客户端密钥" \
  -d "scope=urn:coauth:admin"
```

## 响应格式

管理 API 借鉴 JSON:API 形状，列表、详情和错误响应都使用稳定 envelope。

### 成功响应

```json
{
  "data": {
    "type": "user",
    "id": "01HFRQFT5QFBM3Y5BHNFHMP6M0",
    "attributes": {
      "username": "alice"
    }
  }
}
```

### 分页

列表端点使用基于游标的分页：

```bash
# 获取前 10 个用户
curl "https://auth.example.com/_coauth/admin/users?page[first]=10"

# 使用游标获取下一页
curl "https://auth.example.com/_coauth/admin/users?page[first]=10&page[after]=游标值"
```

响应中包含分页信息：

```json
{
  "meta": {
    "count": 42
  },
  "links": {
    "self": "/_coauth/admin/users?page[first]=10",
    "next": "/_coauth/admin/users?page[first]=10&page[after]=01H..."
  }
}
```

会话和 session grant 端点只暴露 client ID、audience、scope、过期时间、吊销状态和
last activity 等元数据。列表和详情响应不会返回已存储的 JWT、refresh token、session
private key 或 provider secret。Personal access token 只会在创建或重新生成时返回一次。

## 管理员邀请复核

`POST /_coauth/admin/accounts/batch-invite` 在可选门禁元数据无法确定是否可放行、且
`consent_required` 为 false 时，会保存一条待管理员复核的记录。请求返回 HTTP 422，
原因为 `admin_invite_review_required`，不会签发注册令牌。不提供这类元数据的请求仍按
普通流程签发；要求 Consent 而无法满足的请求仍返回 HTTP 422 和 `consent_required`。

可选门禁元数据使用本地 `request_reference` 关联管理员复核，不能传原生
`consent_id`。Coauth 不通过展示摘要或 principal-only 查询判断接收方权限；
完整原签邀请转交到精确接收 Account 的 Station，由其按当前 peer 权限集接纳。

`GET /_coauth/admin/invite-reviews` 列出发起方 Coauth 部署的
`admin_invite_review_queue` 中的待复核记录。`POST
/_coauth/admin/invite-reviews/{id}/resolve` 接受 `decision: "approve"` 或 `"reject"`，
以及可选的 `note`。批准后按保存的数量、使用次数上限和有效期签发令牌，并通过
`minted_tokens` 返回；拒绝不会签发令牌。重复处理已完成的记录返回 HTTP 404，不会
再次签发令牌或产生处理审计记录。已有的部分失败行为保持不变：记录已批准后若令牌
签发失败，记录仍为已批准，响应不含新令牌。

这些记录属于发起方管理员的管理队列，与 holder Station 私有的
`ak.account.holder_quarantine` 及 Consent 状态分别归属不同对象。管理员批准不会授予
接收方 Consent。处理审计使用 `admin_invite_review.approve` /
`admin_invite_review.reject`，资源类型为 `admin_invite_review_queue`，记录标识放在
元数据键 `admin_invite_review_id` 中。旧路径 `/_coauth/admin/invite-quarantine`
不提供兼容别名。

## 常用操作

### 列出所有账号

```bash
curl -H "Authorization: Bearer $TOKEN" \
  https://auth.example.com/_coauth/admin/accounts
```

### 锁定账号

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  https://auth.example.com/_coauth/admin/accounts/$ACCOUNT_ID/lock
```

### 终止会话

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  https://auth.example.com/_coauth/admin/user-sessions/$SESSION_ID/finish
```

### 吊销 personal session

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  https://auth.example.com/_coauth/admin/personal-sessions/$SESSION_ID/revoke
```
