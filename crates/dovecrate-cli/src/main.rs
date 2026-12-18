mod config;

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use dovecrate_fts::FtsIndex;
use dovecrate_imap::{ImapConfig, ImapServer};
use dovecrate_lmtp::{LmtpConfig, LmtpServer};
use dovecrate_sieve::{parse_script, ManageSieveConfig, ManageSieveServer};
use dovecrate_store::{FsBlobStore, InMemoryMailStore, MailStore};
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::config::Config;

#[derive(Debug, Parser)]
#[command(
    name = "dovecrate",
    version,
    about = "Modern Rust mail store, IMAP4rev2, LMTP, Sieve, JMAP, and Tantivy FTS daemon"
)]
struct Cli {
    /// Path to dovecrate.toml configuration file.
    #[arg(short, long, global = true, env = "DOVECRATE_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the IMAP, LMTP, `ManageSieve`, and JMAP servers.
    Serve,

    /// Rebuild the Tantivy full-text search index from stored messages.
    Reindex,

    /// Mailbox administration commands.
    Mailbox {
        #[command(subcommand)]
        action: MailboxAction,
    },

    /// Validate a Sieve filter script file for syntax errors.
    SieveCheck {
        /// Path to the .sieve script file.
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum MailboxAction {
    /// List mailboxes for an account.
    List {
        /// Account email address.
        #[arg(short, long)]
        account: String,
    },
}

async fn init_store(
    cfg: &Config,
) -> Result<(Arc<InMemoryMailStore<FsBlobStore>>, Arc<FtsIndex>), Box<dyn std::error::Error>> {
    let blobs = FsBlobStore::open(&cfg.storage.blob_dir).await?;
    let store = Arc::new(InMemoryMailStore::with_blob_store(blobs));
    for acc in &cfg.accounts {
        store
            .ensure_account(&acc.email, &acc.password, acc.quota_bytes)
            .await?;
    }
    let fts = Arc::new(FtsIndex::open_in_dir(&cfg.storage.fts_dir)?);
    Ok((store, fts))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::SieveCheck { file } => {
            let source = std::fs::read_to_string(&file)?;
            let script = parse_script(&source)?;
            println!(
                "OK: {} parsed cleanly ({} top-level command(s))",
                file.display(),
                script.commands.len()
            );
            Ok(())
        }
        Commands::Serve => {
            let cfg = Config::load(cli.config.as_deref())?;
            let (store, fts) = init_store(&cfg).await?;

            if cfg.storage.postgres_url.is_some() {
                info!("PostgreSQL URL configured; SQL schema available in dovecrate_store::POSTGRES_INITIAL_MIGRATION");
            }

            let mut handles = Vec::new();

            if cfg.imap.enabled {
                let listener = TcpListener::bind(cfg.imap.bind_addr).await?;
                let server = ImapServer::new(
                    Arc::clone(&store),
                    Some(Arc::clone(&fts)),
                    ImapConfig {
                        bind_addr: cfg.imap.bind_addr,
                        greeting: cfg.imap.greeting.clone(),
                    },
                );
                handles.push(tokio::spawn(async move {
                    if let Err(err) = server.serve(listener).await {
                        warn!(error = %err, "IMAP server exited");
                    }
                }));
            }

            if cfg.lmtp.enabled {
                let listener = TcpListener::bind(cfg.lmtp.bind_addr).await?;
                let server = LmtpServer::new(
                    Arc::clone(&store),
                    Some(Arc::clone(&fts)),
                    LmtpConfig {
                        bind_addr: cfg.lmtp.bind_addr,
                        hostname: cfg.lmtp.hostname.clone(),
                        max_message_size: cfg.lmtp.max_message_size,
                    },
                );
                handles.push(tokio::spawn(async move {
                    if let Err(err) = server.serve(listener).await {
                        warn!(error = %err, "LMTP server exited");
                    }
                }));
            }

            if cfg.managesieve.enabled {
                let listener = TcpListener::bind(cfg.managesieve.bind_addr).await?;
                let server = ManageSieveServer::new(
                    Arc::clone(&store),
                    ManageSieveConfig {
                        bind_addr: cfg.managesieve.bind_addr,
                        ..ManageSieveConfig::default()
                    },
                );
                handles.push(tokio::spawn(async move {
                    if let Err(err) = server.serve(listener).await {
                        warn!(error = %err, "ManageSieve server exited");
                    }
                }));
            }

            if cfg.jmap.enabled {
                let listener = TcpListener::bind(cfg.jmap.bind_addr).await?;
                let app = dovecrate_jmap::router(
                    Arc::clone(&store),
                    Some(Arc::clone(&fts)),
                    cfg.jmap.base_url.clone(),
                );
                info!(addr = %listener.local_addr()?, "JMAP HTTP server listening");
                handles.push(tokio::spawn(async move {
                    if let Err(err) = axum::serve(listener, app).await {
                        warn!(error = %err, "JMAP server exited");
                    }
                }));
            }

            info!("dovecrate daemon started; press Ctrl+C to shut down");
            tokio::signal::ctrl_c().await?;
            info!("Shutdown signal received");
            for h in handles {
                h.abort();
            }
            Ok(())
        }
        Commands::Reindex => {
            let cfg = Config::load(cli.config.as_deref())?;
            let (store, fts) = init_store(&cfg).await?;
            let accounts = store.list_accounts().await?;
            let mut indexed = 0usize;

            for account in accounts {
                for mb in store.list_mailboxes(&account).await? {
                    for meta in store.list_messages(&account, mb.id).await? {
                        let body = store.get_message_body(&account, mb.id, meta.uid).await?;
                        fts.index_raw_message(&account, mb.id, meta.uid, &body)?;
                        indexed += 1;
                    }
                }
            }
            println!(
                "Reindexed {indexed} message(s) into {}",
                cfg.storage.fts_dir.display()
            );
            Ok(())
        }
        Commands::Mailbox { action } => match action {
            MailboxAction::List { account } => {
                let cfg = Config::load(cli.config.as_deref())?;
                let (store, _) = init_store(&cfg).await?;
                let mailboxes = store.list_mailboxes(&account).await?;
                println!(
                    "{:<20} {:>8} {:>8} {:>12} {:>8}",
                    "MAILBOX", "MESSAGES", "UNSEEN", "UIDVALIDITY", "UIDNEXT"
                );
                for mb in mailboxes {
                    let st = store.mailbox_status(&account, mb.id).await?;
                    println!(
                        "{:<20} {:>8} {:>8} {:>12} {:>8}",
                        mb.name, st.messages, st.unseen, st.uid_validity, st.uid_next
                    );
                }
                Ok(())
            }
        },
    }
}
