# dovecrate Operations Guide

Production deployment, configuration, observability, and troubleshooting guide for `dovecrate`.

## 1. Configuration & Environment Variables

`dovecrate` loads its TOML configuration via `--config /etc/dovecrate/dovecrate.toml` or the `DOVECRATE_CONFIG` environment variable (see [`dovecrate.example.toml`](../dovecrate.example.toml)).

### Key Configuration Sections

| Section | Purpose |
| --- | --- |
| `[imap]` | `enabled`, `bind` (143), `imaps_bind` (993), `hostname` |
| `[pop3]` | `enabled`, `bind` (110), `pop3s_bind` (995), `hostname` |
| `[lmtp]` | `enabled`, `bind` (24), `hostname`, `max_message_size` |
| `[managesieve]` | `enabled`, `bind` (4190) |
| `[jmap]` | `enabled`, `bind` (8080), `base_url` |
| `[[accounts]]` | Optional bootstrap accounts (`email`, `password`, `quota_bytes`) for standalone mode |

### Environment Variables

| Variable | Description |
| --- | --- |
| `DOVECRATE_CONFIG` | Path to `dovecrate.toml` configuration file. |
| `RUST_LOG` | Tracing filter override (e.g. `info,dovecrate_imap=debug`). |
| `DATABASE_URL` | PostgreSQL connection URI for `PgMailStore` / live integration tests. |

## 2. Network Ports

| Port | Exposure | Protocol |
| --- | --- | --- |
| `143/tcp` | Public | IMAP (+ STARTTLS) |
| `993/tcp` | Public | IMAPS (Implicit TLS) |
| `110/tcp` | Public (optional) | POP3 (+ STARTTLS) |
| `995/tcp` | Public (optional) | POP3S (Implicit TLS) |
| `4190/tcp` | Public or Internal | ManageSieve (+ STARTTLS) |
| `24/tcp` | **Internal only** | LMTP delivery from `mxwire` |
| `8080/tcp` | Reverse-proxy / Internal | JMAP API, `/healthz`, `/metrics` |

## 3. Health Checks & Prometheus Metrics

### Health Check

```bash
curl -fsS http://127.0.0.1:8080/healthz
```

### Prometheus Metrics (`GET /metrics`)

| Metric | Type | Description |
| --- | --- | --- |
| `dovecrate_active_sessions` | gauge | Current active client sessions by `protocol` (`imap`, `pop3`, `jmap`, `lmtp`, `managesieve`) |
| `dovecrate_auth_total` | counter | Total authentication attempts by `protocol` and `result` (`success` / `failure`) |
| `dovecrate_messages_delivered_total` | counter | Total messages delivered via LMTP |
| `dovecrate_messages_appended_total` | counter | Total messages appended via IMAP or JMAP |
| `dovecrate_fts_indexed_docs` | gauge | Number of documents currently indexed in Tantivy FTS |
| `dovecrate_sieve_executions_total` | counter | Total Sieve and IMAPSieve script executions |

## 4. Deployment

### Docker

```bash
docker run -d --name dovecrate --restart unless-stopped \
  -p 143:143 -p 993:993 -p 110:110 -p 995:995 -p 4190:4190 -p 127.0.0.1:8080:8080 \
  -v /etc/dovecrate/dovecrate.toml:/etc/dovecrate/dovecrate.toml:ro \
  -v /etc/mailox/tls:/etc/dovecrate/tls:ro \
  -v /var/lib/dovecrate:/var/lib/dovecrate \
  -e DOVECRATE_CONFIG=/etc/dovecrate/dovecrate.toml \
  ghcr.io/foisalislambd/dovecrate:latest
```

### systemd

```ini
[Unit]
Description=dovecrate IMAP/POP3/LMTP/Sieve/JMAP Mail Store
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=dovecrate
Group=dovecrate
Environment=DOVECRATE_CONFIG=/etc/dovecrate/dovecrate.toml
ExecStart=/usr/local/bin/dovecrate serve
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/dovecrate

[Install]
WantedBy=multi-user.target
```

## 5. Troubleshooting

- **LMTP delivery rejected:** Check `[lmtp].max_message_size`, account existence, and per-mailbox `quota_bytes`.
- **JMAP Webmail discovery:** Ensure `[jmap].base_url` matches the external HTTPS URL behind your reverse proxy so `/.well-known/jmap` advertises reachable endpoints.
- **PostgreSQL migrations:** `PgMailStore::migrate()` automatically applies `0001_initial.sql` and `0002_acls_and_vanished.sql` idempotently on startup.
