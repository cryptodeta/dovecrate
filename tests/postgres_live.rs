#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use bytes::Bytes;
use dovecrate::store::{
    AclRight, AppendRequest, Flag, FlagOperation, FlagUpdate, InMemoryBlobStore, MailStore,
    PgMailStore,
};

#[tokio::test]
#[ignore = "requires live PostgreSQL via DATABASE_URL"]
async fn postgres_live_migrations_crud_acl_and_qresync_vanished() {
    let database_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set to run live PostgreSQL integration tests");

    let store = PgMailStore::connect(&database_url, InMemoryBlobStore::new())
        .await
        .expect("connect to PostgreSQL");
    store
        .migrate()
        .await
        .expect("apply 0001_initial.sql and 0002_acls_and_vanished.sql migrations");

    let unique = uuid::Uuid::new_v4().simple().to_string();
    let alice = format!("alice-{unique}@example.com");
    let bob = format!("bob-{unique}@example.com");

    store
        .ensure_account(&alice, "secret-pass", 50 * 1024 * 1024)
        .await
        .expect("ensure alice");
    store
        .ensure_account(&bob, "bob-pass", 50 * 1024 * 1024)
        .await
        .expect("ensure bob");

    assert!(store
        .authenticate(&alice, "secret-pass")
        .await
        .expect("auth ok"));
    assert!(!store
        .authenticate(&alice, "wrong-pass")
        .await
        .expect("auth fail"));

    // Mailbox CRUD
    let projects = store
        .create_mailbox(&alice, "Projects", None)
        .await
        .expect("create Projects");
    let mailboxes = store.list_mailboxes(&alice).await.expect("list mailboxes");
    assert!(mailboxes.iter().any(|m| m.name == "INBOX"));
    assert!(mailboxes.iter().any(|m| m.id == projects.id));

    let inbox = store.get_mailbox(&alice, "INBOX").await.expect("get INBOX");

    // Append messages & verify CRUD
    let m1 = store
        .append_message(AppendRequest {
            account: alice.clone(),
            mailbox: "INBOX".to_string(),
            raw: Bytes::from_static(
                b"From: sender@example.com\r\nTo: alice@example.com\r\nSubject: PG Msg 1\r\n\r\nHello PostgreSQL 1",
            ),
            flags: BTreeSet::new(),
            internal_date: None,
        })
        .await
        .expect("append m1");
    let m2 = store
        .append_message(AppendRequest {
            account: alice.clone(),
            mailbox: "INBOX".to_string(),
            raw: Bytes::from_static(
                b"From: sender@example.com\r\nTo: alice@example.com\r\nSubject: PG Msg 2\r\n\r\nHello PostgreSQL 2",
            ),
            flags: BTreeSet::new(),
            internal_date: None,
        })
        .await
        .expect("append m2");

    let listed = store
        .list_messages(&alice, inbox.id)
        .await
        .expect("list messages");
    assert_eq!(listed.len(), 2);

    // Update flags & mark m1 \Deleted for QRESYNC expunge test
    let before_expunge_modseq = m2.modseq;
    store
        .update_flags(
            &alice,
            inbox.id,
            &[m1.uid],
            FlagUpdate {
                operation: FlagOperation::Add,
                flags: BTreeSet::from([Flag::Deleted]),
            },
        )
        .await
        .expect("mark m1 deleted");

    let expunged = store.expunge(&alice, inbox.id).await.expect("expunge");
    assert_eq!(expunged, vec![m1.uid]);

    // Verify QRESYNC vanished UID log
    let vanished = store
        .list_vanished_since(&alice, inbox.id, before_expunge_modseq)
        .await
        .expect("list_vanished_since");
    assert!(
        vanished.contains(&m1.uid),
        "expected vanished UID {} in {:?}",
        m1.uid,
        vanished
    );

    // Verify RFC 4314 ACL CRUD
    store
        .set_acl(&alice, projects.id, &bob, "lr")
        .await
        .expect("set_acl");
    let acls = store.get_acl(&alice, projects.id).await.expect("get_acl");
    assert!(acls
        .iter()
        .any(|e| e.identifier == bob && e.rights.contains(AclRight::Read)));

    let bob_rights = store.my_rights(&bob, projects.id).await.expect("my_rights");
    assert!(bob_rights.contains(AclRight::Lookup) && bob_rights.contains(AclRight::Read));

    store
        .delete_acl(&alice, projects.id, &bob)
        .await
        .expect("delete_acl");
    let acls_after = store
        .get_acl(&alice, projects.id)
        .await
        .expect("get_acl after delete");
    assert!(!acls_after.iter().any(|e| e.identifier == bob));

    store
        .delete_mailbox(&alice, "Projects")
        .await
        .expect("delete Projects");
}
