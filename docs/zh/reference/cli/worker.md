# `worker`

以独立进程运行后台任务 Worker。

## 用法

```bash
coauth worker -c config.yaml
```

## Worker 的职责

Worker 处理以下异步任务：

- **发送邮件** — 验证码、密码重置链接、通知邮件
- **Principal account 任务** — 旧账号生命周期任务现在通过本地 Station 抽象执行
- **会话清理** — 根据配置的 TTL 过期旧会话和令牌
- **定时维护** — 刷新活动追踪数据等定期任务

## 何时单独运行 Worker

默认情况下，`coauth server` 会在同一进程中运行 Worker。以下场景适合单独运行：

- **水平扩展** — 多个 HTTP 服务器实例但只需一个 Worker
- **资源隔离** — 后台任务不应与 HTTP 请求处理竞争资源
- **分布式部署** — HTTP 服务器和 Worker 运行在不同节点上

## 核对邮件和短信的发送结果

Worker 每分钟扫描一次到期任务。领取后两分钟仍处于 `reserved` 的任务可以重新领取。进入 `sending` 时重新计时，Worker 先提交状态、释放数据库连接，再等待供应商响应，最长等待 90 秒。若结果不明，或 `sending` 持续两分钟仍未写回结果，任务进入 `outcome_unknown`，不会自动重发。可用以下只读查询查找待核对任务。

```sql
SELECT id, notification_request_id, provider_binding_key, provider_message_id,
       attempt_count, sent_at
FROM notification_deliveries
WHERE status = 'outcome_unknown'
ORDER BY sent_at, id
LIMIT 100;
```

按投递 ID、供应商消息 ID 和发送时间核对供应商记录。Paloud 和 Resend 使用同一投递 ID 作为重试幂等键。受支持的已验证邮件回调可以确认待核对记录。若没有可核验的回执，保留原记录，按需从产品发起新的验证或恢复请求。不要把原任务改回 `pending`，也不要从数据库复制验证码或恢复链接。
