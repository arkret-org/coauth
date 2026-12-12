# `worker`

Global options:
- `--config <config>`: Path to the configuration file.
- `--help`: Print help.

## `worker`

Runs the background task worker as a standalone process.

```
$ coauth worker -c config.yaml
```

### What the worker does

The worker process handles asynchronous tasks that do not need to be performed during an HTTP request. These include:

- **Sending emails** — Verification codes, password reset links, and notification emails.
- **Principal account tasks** — Account lifecycle jobs run against the local Station abstraction.
- **Session cleanup** — Expiring old sessions and tokens according to configured TTL values.
- **Scheduled maintenance** — Periodic tasks like flushing activity tracking data to the database.

### When to use a separate worker

By default, `coauth server` runs the worker in the same process (unless `--no-worker` is passed). Running the worker separately is useful when:

- **Horizontal scaling** — You want multiple HTTP server instances but only one worker processing tasks.
- **Resource isolation** — Background tasks should not compete with HTTP request handling for CPU and memory.
- **Different deployment targets** — The HTTP server runs behind a load balancer while the worker runs on a separate node.

### Configuration

The worker uses the same configuration file as the server. It requires access to:

- The PostgreSQL database (for the task queue)
- SMTP credentials (if email sending is configured)
- Arkret Station configuration, when downstream session grants are enabled

### Example: systemd service

```ini
[Unit]
Description=coauth Background Worker
After=network.target postgresql.service

[Service]
ExecStart=/usr/local/bin/coauth worker -c /etc/coauth/config.yaml
Restart=on-failure
User=coauth

[Install]
WantedBy=multi-user.target
```

## Reconcile uncertain email and SMS delivery

The worker scans for due deliveries every minute. It may reclaim a `reserved` delivery after two minutes. Entering `sending` restarts the lease. The worker commits this state and releases the database connection before waiting up to 90 seconds for the provider. An ambiguous handoff or a `sending` lease that expires after two minutes leaves the delivery in `outcome_unknown`. The worker skips these records on subsequent dispatches. Use this read-only query to locate them.

```sql
SELECT id, notification_request_id, provider_binding_key, provider_message_id,
       attempt_count, sent_at
FROM notification_deliveries
WHERE status = 'outcome_unknown'
ORDER BY sent_at, id
LIMIT 100;
```

Check provider records using the delivery ID, provider message ID and send time. Paloud and Resend use the delivery ID as the idempotency key across attempts. A supported, authenticated email webhook can settle an uncertain outcome. If no receipt can be verified, preserve the record and initiate a new verification or recovery request through the product as needed. Never reset the record to `pending` or copy verification codes or recovery links from the database.
