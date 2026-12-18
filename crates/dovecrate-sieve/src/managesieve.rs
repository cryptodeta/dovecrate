use std::net::SocketAddr;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use dovecrate_store::MailStore;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::parser::parse_script;

/// Configuration for the RFC 5804 `ManageSieve` server.
#[derive(Debug, Clone)]
pub struct ManageSieveConfig {
    pub bind_addr: SocketAddr,
    pub implementation: String,
}

impl Default for ManageSieveConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 4190)),
            implementation: "dovecrate-sieve 0.1".into(),
        }
    }
}

/// Async RFC 5804 `ManageSieve` server for remote Sieve script management.
#[derive(Debug)]
pub struct ManageSieveServer<S: MailStore> {
    store: Arc<S>,
    config: ManageSieveConfig,
}

impl<S: MailStore + 'static> ManageSieveServer<S> {
    pub fn new(store: Arc<S>, config: ManageSieveConfig) -> Self {
        Self { store, config }
    }

    /// Runs the `ManageSieve` listener until the accept loop terminates.
    pub async fn serve(self, listener: TcpListener) -> std::io::Result<()> {
        info!(addr = %listener.local_addr()?, "ManageSieve server listening");
        loop {
            let (stream, peer) = listener.accept().await?;
            let store = Arc::clone(&self.store);
            let impl_name = self.config.implementation.clone();
            tokio::spawn(async move {
                if let Err(err) = handle_managesieve_session(stream, store, &impl_name).await {
                    warn!(%peer, error = %err, "ManageSieve session error");
                }
            });
        }
    }
}

/// Handles a single `ManageSieve` TCP session.
pub async fn handle_managesieve_session<S: MailStore>(
    stream: TcpStream,
    store: Arc<S>,
    implementation: &str,
) -> std::io::Result<()> {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    send_capabilities(&mut writer, implementation).await?;

    let mut authed_account: Option<String> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']).trim();
        if trimmed.is_empty() {
            continue;
        }
        debug!(cmd = trimmed, "ManageSieve command");

        let (cmd, rest) = split_first_word(trimmed);
        match cmd.to_ascii_uppercase().as_str() {
            "CAPABILITY" => {
                send_capabilities(&mut writer, implementation).await?;
            }
            "NOOP" => {
                writer.write_all(b"OK \"NOOP completed\"\r\n").await?;
            }
            "LOGOUT" => {
                writer.write_all(b"OK \"Logout completed\"\r\n").await?;
                break;
            }
            "AUTHENTICATE" => {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() < 2 || !parts[0].trim_matches('"').eq_ignore_ascii_case("PLAIN") {
                    writer
                        .write_all(b"NO \"Only AUTHENTICATE PLAIN <base64> is supported\"\r\n")
                        .await?;
                    continue;
                }
                let b64 = parts[1].trim_matches('"');
                let Ok(decoded) = BASE64.decode(b64) else {
                    writer.write_all(b"NO \"Invalid base64\"\r\n").await?;
                    continue;
                };
                let fields: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
                if fields.len() < 3 {
                    writer
                        .write_all(b"NO \"Malformed PLAIN payload\"\r\n")
                        .await?;
                    continue;
                }
                let user = String::from_utf8_lossy(fields[1]).to_string();
                let pass = String::from_utf8_lossy(fields[2]).to_string();
                if store.authenticate(&user, &pass).await.unwrap_or(false) {
                    authed_account = Some(user);
                    writer.write_all(b"OK \"Authenticated\"\r\n").await?;
                } else {
                    writer
                        .write_all(b"NO \"Authentication failed\"\r\n")
                        .await?;
                }
            }
            "LISTSCRIPTS" => {
                let Some(ref acc) = authed_account else {
                    writer.write_all(b"NO \"Authenticate first\"\r\n").await?;
                    continue;
                };
                match store.list_sieve_scripts(acc).await {
                    Ok(scripts) => {
                        for item in scripts {
                            let active_tag = if item.active { " ACTIVE" } else { "" };
                            let entry = format!("\"{}\"{}\r\n", item.name, active_tag);
                            writer.write_all(entry.as_bytes()).await?;
                        }
                        writer.write_all(b"OK\r\n").await?;
                    }
                    Err(err) => {
                        writer
                            .write_all(format!("NO \"{err}\"\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "PUTSCRIPT" => {
                let Some(ref acc) = authed_account else {
                    writer.write_all(b"NO \"Authenticate first\"\r\n").await?;
                    continue;
                };
                let (name_raw, size_raw) = split_first_word(rest);
                let name = name_raw.trim_matches('"');
                let Some(size) = parse_literal_size(size_raw) else {
                    writer
                        .write_all(b"NO \"Expected literal {size+}\"\r\n")
                        .await?;
                    continue;
                };
                let mut buf = vec![0u8; size];
                reader.read_exact(&mut buf).await?;
                // Consume trailing CRLF after literal
                let mut trailing = String::new();
                let _ = reader.read_line(&mut trailing).await?;
                let source = String::from_utf8_lossy(&buf).to_string();
                if let Err(err) = parse_script(&source) {
                    writer
                        .write_all(format!("NO \"Sieve syntax error: {err}\"\r\n").as_bytes())
                        .await?;
                    continue;
                }
                match store.put_sieve_script(acc, name, &source).await {
                    Ok(()) => writer.write_all(b"OK \"Script stored\"\r\n").await?,
                    Err(err) => {
                        writer
                            .write_all(format!("NO \"{err}\"\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "SETACTIVE" => {
                let Some(ref acc) = authed_account else {
                    writer.write_all(b"NO \"Authenticate first\"\r\n").await?;
                    continue;
                };
                let name = rest.trim().trim_matches('"');
                let target = if name.is_empty() { None } else { Some(name) };
                match store.set_active_sieve_script(acc, target).await {
                    Ok(()) => {
                        writer
                            .write_all(b"OK \"Active script updated\"\r\n")
                            .await?;
                    }
                    Err(err) => {
                        writer
                            .write_all(format!("NO \"{err}\"\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "DELETESCRIPT" => {
                let Some(ref acc) = authed_account else {
                    writer.write_all(b"NO \"Authenticate first\"\r\n").await?;
                    continue;
                };
                let name = rest.trim().trim_matches('"');
                match store.delete_sieve_script(acc, name).await {
                    Ok(()) => {
                        writer.write_all(b"OK \"Script deleted\"\r\n").await?;
                    }
                    Err(err) => {
                        writer
                            .write_all(format!("NO \"{err}\"\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "HAVESPACE" => {
                writer.write_all(b"OK\r\n").await?;
            }
            _ => {
                writer.write_all(b"NO \"Unknown command\"\r\n").await?;
            }
        }
    }

    Ok(())
}

async fn send_capabilities<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    implementation: &str,
) -> std::io::Result<()> {
    let banner = format!(
        "\"IMPLEMENTATION\" \"{implementation}\"\r\n\"SIEVE\" \"fileinto reject vacation\"\r\n\"SASL\" \"PLAIN\"\r\n\"VERSION\" \"1.0\"\r\nOK\r\n"
    );
    writer.write_all(banner.as_bytes()).await
}

fn split_first_word(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], s[idx..].trim_start()),
        None => (s, ""),
    }
}

fn parse_literal_size(s: &str) -> Option<usize> {
    let trimmed = s.trim();
    let inner = trimmed.strip_prefix('{')?.strip_suffix('}')?;
    let digits = inner.strip_suffix('+').unwrap_or(inner);
    digits.parse().ok()
}
