# Configuration Reference

`dovecrate` is configured with a single TOML file (defaulting to built-in localhost settings if `--config` is omitted, or via the `DOVECRATE_CONFIG` environment variable).

See [`dovecrate.example.toml`](../dovecrate.example.toml) for a ready-to-use template.

## Sections

### `[storage]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `blob_dir` | Path | `./data/blobs` | Directory for content-addressed SHA-256 message blobs (`tmp/` + `blobs/`). |
| `fts_dir` | Path | `./data/fts` | Directory for the persistent Tantivy FTS index. |
| `postgres_url` | String (optional) | _none_ | PostgreSQL connection URL (apply `crates/dovecrate-store/migrations/0001_initial.sql`). |

### `[imap]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | Bool | `true` | Enable or disable the IMAP4rev1/rev2 listener. |
| `bind_addr` | SocketAddr | `127.0.0.1:1143` | TCP address and port for IMAP. |
| `greeting` | String | `dovecrate IMAP4rev2 ready` | Banner text sent in the initial `* OK` greeting. |

### `[lmtp]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | Bool | `true` | Enable or disable the RFC 2033 LMTP listener. |
| `bind_addr` | SocketAddr | `127.0.0.1:2424` | TCP address and port for LMTP local delivery. |
| `hostname` | String | `localhost` | Hostname advertised in `220` and `LHLO` responses. |
| `max_message_size` | Integer | `52428800` | Maximum accepted message size in bytes (50 MiB). |

### `[managesieve]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | Bool | `true` | Enable or disable the RFC 5804 ManageSieve listener. |
| `bind_addr` | SocketAddr | `127.0.0.1:4190` | TCP address and port for ManageSieve. |

### `[jmap]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | Bool | `true` | Enable or disable the JMAP HTTP API listener. |
| `bind_addr` | SocketAddr | `127.0.0.1:8080` | TCP address and port for JMAP HTTP. |
| `base_url` | String | `http://127.0.0.1:8080` | Public base URL advertised in `/.well-known/jmap`. |

### `[[accounts]]`

Repeatable table for bootstrapping local development accounts:

```toml
[[accounts]]
email = "alice@example.com"
password = "changeme"
quota_bytes = 1073741824
```
