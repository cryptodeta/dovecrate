use tokio::sync::broadcast;

use crate::store::types::MailboxId;

/// Real-time mailbox mutation event published by `MailStore` implementations
/// for IMAP IDLE (RFC 2177) and JMAP state tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreEvent {
    /// A new message was appended/delivered into a mailbox.
    MessageAppended {
        account: String,
        mailbox_id: MailboxId,
        uid: u32,
        modseq: u64,
        exists: u32,
    },
    /// Message flags were modified on one or more UIDs.
    FlagsChanged {
        account: String,
        mailbox_id: MailboxId,
        uids: Vec<u32>,
        highest_modseq: u64,
    },
    /// Messages were permanently expunged from a mailbox.
    MessagesExpunged {
        account: String,
        mailbox_id: MailboxId,
        uids: Vec<u32>,
        highest_modseq: u64,
    },
    /// Mailbox metadata (creation, rename, deletion, subscription) changed.
    MailboxChanged {
        account: String,
        mailbox_id: MailboxId,
    },
}

/// Broadcast event bus for real-time store notifications.
#[derive(Debug, Clone)]
pub struct EventBus {
    tx: broadcast::Sender<StoreEvent>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl EventBus {
    /// Creates a new event bus with the given ring buffer capacity.
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    /// Subscribes to live `StoreEvent` notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<StoreEvent> {
        self.tx.subscribe()
    }

    /// Publishes an event to all active subscribers (ignoring if no subscribers exist).
    pub fn publish(&self, event: StoreEvent) {
        let _ = self.tx.send(event);
    }
}
