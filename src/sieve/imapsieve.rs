//! RFC 6785 `IMAPSieve` engine and Mailcow-compatible spam/ham learning triggers.
//!
//! Reference: Pigeonhole src/plugins/imapsieve/ and RFC 6785.
//! Fires Sieve scripts and/or spam-learning hooks on IMAP APPEND, COPY, MOVE, and FLAG changes.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use tracing::debug;

use crate::sieve::ast::Script;
use crate::sieve::eval::{evaluate, SieveAction, SieveMessage};
use crate::sieve::parser::{parse_script, ParseError};

/// RFC 6785 section 4.1 IMAP event cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImapSieveCause {
    Append,
    Copy,
    Flag,
}

impl ImapSieveCause {
    /// Returns the RFC 6785 imap.cause environment string.
    pub const fn as_env_str(self) -> &'static str {
        match self {
            Self::Append => "APPEND",
            Self::Copy => "COPY",
            Self::Flag => "FLAG",
        }
    }
}

/// Event payload dispatched when an IMAP mutation occurs on a mailbox.
#[derive(Debug, Clone)]
pub struct ImapSieveEvent {
    pub account: String,
    pub cause: ImapSieveCause,
    pub mailbox: String,
    /// Optional source mailbox when triggered by COPY or MOVE.
    pub source_mailbox: Option<String>,
    /// Changed flags for FLAG cause.
    pub changed_flags: Vec<String>,
    /// Raw RFC 5322 message bytes.
    pub raw_message: Vec<u8>,
}

/// Spam/ham training signal emitted by `IMAPSieve` rules (e.g. moving mail into/out of Junk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpamLearnSignal {
    LearnSpam {
        account: String,
        mailbox: String,
        raw_message: Vec<u8>,
    },
    LearnHam {
        account: String,
        mailbox: String,
        source_mailbox: String,
        raw_message: Vec<u8>,
    },
}

/// Async callback invoked when `IMAPSieve` triggers spam or ham training (e.g. forwarding to mxshield).
#[async_trait]
pub trait SpamLearnHook: Send + Sync + std::fmt::Debug {
    async fn on_signal(&self, signal: SpamLearnSignal);
}

/// Custom `IMAPSieve` rule binding a mailbox + cause to a compiled Sieve script.
#[derive(Debug, Clone)]
pub struct ImapSieveRule {
    pub mailbox: String,
    pub causes: Vec<ImapSieveCause>,
    pub script: Script,
}

/// Result of processing an `ImapSieveEvent`.
#[derive(Debug, Clone, Default)]
pub struct ImapSieveOutcome {
    pub actions: Vec<SieveAction>,
    pub signals: Vec<SpamLearnSignal>,
}

/// RFC 6785 `IMAPSieve` execution engine.
#[derive(Debug, Default)]
pub struct ImapSieveEngine {
    junk_mailbox: String,
    trash_mailbox: String,
    rules: Vec<ImapSieveRule>,
    learn_hook: Option<Arc<dyn SpamLearnHook>>,
}

impl ImapSieveEngine {
    /// Creates an engine with default Mailcow-style Junk/Trash spam-learning semantics.
    pub fn new() -> Self {
        Self {
            junk_mailbox: "Junk".to_string(),
            trash_mailbox: "Trash".to_string(),
            rules: Vec::new(),
            learn_hook: None,
        }
    }

    /// Configures a custom Junk mailbox name (default: "Junk").
    #[must_use]
    pub fn with_junk_mailbox(mut self, name: impl Into<String>) -> Self {
        self.junk_mailbox = name.into();
        self
    }

    /// Registers a `SpamLearnHook` invoked on Junk/Ham transitions.
    #[must_use]
    pub fn with_spam_learn_hook(mut self, hook: Arc<dyn SpamLearnHook>) -> Self {
        self.learn_hook = Some(hook);
        self
    }

    /// Compiles and registers a custom RFC 6785 `IMAPSieve` script rule.
    pub fn add_rule(
        &mut self,
        mailbox: impl Into<String>,
        causes: Vec<ImapSieveCause>,
        script_source: &str,
    ) -> Result<(), ParseError> {
        let script = parse_script(script_source)?;
        self.rules.push(ImapSieveRule {
            mailbox: mailbox.into(),
            causes,
            script,
        });
        Ok(())
    }

    /// Evaluates built-in spam/ham learning triggers and all matching `IMAPSieve` rules for event.
    pub async fn handle_event(&self, event: &ImapSieveEvent) -> ImapSieveOutcome {
        let mut outcome = ImapSieveOutcome::default();

        let dest_is_junk = event.mailbox.eq_ignore_ascii_case(&self.junk_mailbox);
        let dest_is_trash = event.mailbox.eq_ignore_ascii_case(&self.trash_mailbox);
        let src_is_junk = event
            .source_mailbox
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case(&self.junk_mailbox));

        if dest_is_junk
            && matches!(event.cause, ImapSieveCause::Copy | ImapSieveCause::Append)
            && !src_is_junk
        {
            let sig = SpamLearnSignal::LearnSpam {
                account: event.account.clone(),
                mailbox: event.mailbox.clone(),
                raw_message: event.raw_message.clone(),
            };
            debug!(account = %event.account, mailbox = %event.mailbox, "IMAPSieve LearnSpam triggered");
            if let Some(hook) = &self.learn_hook {
                hook.on_signal(sig.clone()).await;
            }
            outcome.signals.push(sig);
        } else if src_is_junk
            && !dest_is_junk
            && !dest_is_trash
            && matches!(event.cause, ImapSieveCause::Copy)
        {
            let sig = SpamLearnSignal::LearnHam {
                account: event.account.clone(),
                mailbox: event.mailbox.clone(),
                source_mailbox: event.source_mailbox.clone().unwrap_or_default(),
                raw_message: event.raw_message.clone(),
            };
            debug!(account = %event.account, mailbox = %event.mailbox, "IMAPSieve LearnHam triggered");
            if let Some(hook) = &self.learn_hook {
                hook.on_signal(sig.clone()).await;
            }
            outcome.signals.push(sig);
        }

        let mut env_map = HashMap::new();
        env_map.insert("imap.mailbox".to_string(), event.mailbox.clone());
        env_map.insert(
            "imap.cause".to_string(),
            event.cause.as_env_str().to_string(),
        );
        env_map.insert("imap.user".to_string(), event.account.clone());
        if !event.changed_flags.is_empty() {
            env_map.insert(
                "imap.changedflags".to_string(),
                event.changed_flags.join(" "),
            );
        }
        let msg = SieveMessage::from_raw(&event.raw_message).with_environment(env_map);

        for rule in &self.rules {
            let mailbox_matches =
                rule.mailbox == "*" || rule.mailbox.eq_ignore_ascii_case(&event.mailbox);
            let cause_matches = rule.causes.is_empty() || rule.causes.contains(&event.cause);
            if mailbox_matches && cause_matches {
                let actions = evaluate(&rule.script, &msg);
                outcome.actions.extend(actions);
            }
        }

        outcome
    }
}
