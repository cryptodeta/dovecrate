# dovecrate — Porting & Capability Progress

**Headline Progress: `96.1%`** (`132.6` / `138` weighted capability points)

- **Verified Tests:** `29` passed, `0` failed (`cargo test --workspace`)
- **Features:** `19` active (`18` done, `0` via_crate, `1` partial, `0` todo) · `0` excluded (`na`)
- **Credit Rules:** `done` = 100%, `via_crate` = 100%, `partial` = 40%, `todo` = 0%, `na` = excluded
- **Last Updated:** 2026-12-18 21:43 UTC+6

## Subsystem Breakdown

| Subsystem | Features | Weight | Done | Via Crate | Partial | Todo | Progress |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `storage` | 4 | 28 | 3 | 0 | 1 | 0 | **80.7%** |
| `mail` | 1 | 8 | 1 | 0 | 0 | 0 | **100.0%** |
| `imap` | 6 | 45 | 6 | 0 | 0 | 0 | **100.0%** |
| `fts` | 1 | 8 | 1 | 0 | 0 | 0 | **100.0%** |
| `lmtp` | 1 | 7 | 1 | 0 | 0 | 0 | **100.0%** |
| `pop3` | 1 | 5 | 1 | 0 | 0 | 0 | **100.0%** |
| `jmap` | 1 | 10 | 1 | 0 | 0 | 0 | **100.0%** |
| `sieve` | 4 | 27 | 4 | 0 | 0 | 0 | **100.0%** |

## Capability Matrix

| Feature | Subsystem | Wt | Status | RFC | Upstream Reference | Rust File | Tests |
| --- | --- | ---: | --- | --- | --- | --- | --- |
| `postgres_mailbox_store` | `storage` | 9 | `partial` | RFC 9051 | `reference/dovecot/src/lib-storage,reference/dovecot/src/lib-index` | `crates/dovecrate-store/src/postgres.rs,crates/dovecrate-store/migrations/0001_initial.sql,crates/dovecrate-store/migrations/0002_acls_and_vanished.sql` | `mail_store_lifecycle_uid_modseq_quota_and_expunge,condstore_unchangedsince_qresync_vanished_and_acl_enforcement` |
| `blob_message_storage` | `storage` | 7 | `done` | - | `reference/dovecot/src/lib-storage` | `crates/dovecrate-store/src/blob.rs` | `fs_blob_store_roundtrip_dedup_and_compression` |
| `quota_enforcement_accounting` | `storage` | 6 | `done` | RFC 9208 | `reference/dovecot/src/plugins/quota` | `crates/dovecrate-store/src/store.rs,crates/dovecrate-lmtp/src/lib.rs,crates/dovecrate-imap/src/server.rs` | `mail_store_lifecycle_uid_modseq_quota_and_expunge,lmtp_multi_recipient_sieve_flags_quota_and_fts,imap_condstore_qresync_esearch_sort_thread_quota_xoauth2_acl_and_imapsieve` |
| `shared_mailbox_acls` | `storage` | 6 | `done` | RFC 4314 | `reference/dovecot/src/plugins/acl` | `crates/dovecrate-store/src/acl.rs,crates/dovecrate-store/src/memory.rs,crates/dovecrate-imap/src/server.rs` | `acl_rights_parse_legacy_and_modifiers,condstore_unchangedsince_qresync_vanished_and_acl_enforcement,imap_condstore_qresync_esearch_sort_thread_quota_xoauth2_acl_and_imapsieve` |
| `mime_rfc5322_parser` | `mail` | 8 | `done` | RFC 5322,RFC 2045 | `reference/dovecot/src/lib-mail` | `crates/dovecrate-store/src/mime.rs` | `mime_parser_envelope_bodystructure_and_parts` |
| `imap_session_auth_tls` | `imap` | 7 | `done` | RFC 9051,RFC 3501 | `reference/dovecot/src/imap-login,reference/dovecot/src/auth` | `crates/dovecrate-imap/src/server.rs,crates/dovecrate-imap/src/parser.rs,crates/dovecrate-imap/src/ext.rs` | `imap_starttls_and_implicit_imaps,imap_condstore_qresync_esearch_sort_thread_quota_xoauth2_acl_and_imapsieve` |
| `imap_mailbox_ops` | `imap` | 7 | `done` | RFC 9051,RFC 6154 | `reference/dovecot/src/imap/cmd-list.c,reference/dovecot/src/imap/cmd-select.c,reference/dovecot/src/imap/cmd-namespace.c` | `crates/dovecrate-imap/src/server.rs` | `imap_e2e_lmtp_sieve_fts_envelope_bodystructure_peek_move_expunge` |
| `imap_fetch_bodystructure` | `imap` | 9 | `done` | RFC 9051 | `reference/dovecot/src/imap/cmd-fetch.c,reference/dovecot/src/lib-imap` | `crates/dovecrate-imap/src/server.rs,crates/dovecrate-store/src/mime.rs` | `imap_e2e_lmtp_sieve_fts_envelope_bodystructure_peek_move_expunge` |
| `imap_store_copy_move_expunge` | `imap` | 7 | `done` | RFC 9051,RFC 6851 | `reference/dovecot/src/imap/cmd-store.c,reference/dovecot/src/imap/cmd-copy.c,reference/dovecot/src/imap/cmd-expunge.c` | `crates/dovecrate-imap/src/server.rs` | `imap_e2e_lmtp_sieve_fts_envelope_bodystructure_peek_move_expunge` |
| `imap_idle_realtime_push` | `imap` | 7 | `done` | RFC 2177 | `reference/dovecot/src/imap/cmd-idle.c` | `crates/dovecrate-imap/src/server.rs,crates/dovecrate-store/src/events.rs` | `imap_live_idle_receives_exists_on_concurrent_lmtp_delivery` |
| `imap_condstore_qresync` | `imap` | 8 | `done` | RFC 7162 | `reference/dovecot/src/imap,reference/dovecot/src/lib-index` | `crates/dovecrate-imap/src/server.rs,crates/dovecrate-store/src/memory.rs` | `condstore_unchangedsince_qresync_vanished_and_acl_enforcement,imap_condstore_qresync_esearch_sort_thread_quota_xoauth2_acl_and_imapsieve` |
| `imap_search_and_fts` | `fts` | 8 | `done` | RFC 9051,RFC 4731,RFC 5256 | `reference/dovecot/src/imap/cmd-search.c,reference/dovecot/src/plugins/fts,reference/dovecot/src/indexer` | `crates/dovecrate-imap/src/ext.rs,crates/dovecrate-imap/src/server.rs,crates/dovecrate-fts/src/lib.rs` | `fts_index_search_scope_and_delete,fts_persistent_directory_reopen,fts_indexes_attachment_filenames_and_text_content,imap_condstore_qresync_esearch_sort_thread_quota_xoauth2_acl_and_imapsieve` |
| `lmtp_delivery_server` | `lmtp` | 7 | `done` | RFC 2033 | `reference/dovecot/src/lmtp/lmtp-local.c` | `crates/dovecrate-lmtp/src/lib.rs` | `lmtp_multi_recipient_sieve_flags_quota_and_fts,lmtp_plus_addressing_subaddress_delivery_and_sieve_detail` |
| `pop3_server` | `pop3` | 5 | `done` | RFC 1939,RFC 2595 | `reference/dovecot/src/pop3/pop3-commands.c,reference/dovecot/src/pop3-login` | `crates/dovecrate-pop3/src/lib.rs` | `pop3_full_session_user_pass_stat_uidl_retr_top_dele_quit,pop3_stls_upgrade_over_plaintext,pop3_stls_and_implicit_pop3s` |
| `jmap_core_mail_api` | `jmap` | 10 | `done` | RFC 8620,RFC 8621 | `reference/dovecot/src/imap` | `crates/dovecrate-jmap/src/lib.rs` | `jmap_discovery_mailbox_email_backref_thread_and_submission,jmap_mailbox_set_changes_and_email_create_destroy,jmap_upload_import_download_identity_querychanges_submission_and_sse_push` |
| `sieve_lexer_parser_vm` | `sieve` | 9 | `done` | RFC 5228 | `reference/pigeonhole/src/lib-sieve/sieve.c` | `crates/dovecrate-sieve/src/parser.rs,crates/dovecrate-sieve/src/eval.rs,crates/dovecrate-sieve/src/ast.rs` | `sieve_parse_and_evaluate_fileinto_address_flags_and_size,sieve_allof_anyof_not_discard` |
| `sieve_extensions_vacation_flags` | `sieve` | 7 | `done` | RFC 5230,RFC 5232,RFC 5229,RFC 5233 | `reference/pigeonhole/src/lib-sieve` | `crates/dovecrate-sieve/src/eval.rs,crates/dovecrate-sieve/src/parser.rs` | `sieve_vacation_tracker_deduplicates_per_sender,sieve_parse_and_evaluate_fileinto_address_flags_and_size,sieve_variables_regex_subaddress_and_envelope` |
| `managesieve_server` | `sieve` | 6 | `done` | RFC 5804 | `reference/pigeonhole/src/managesieve/managesieve-commands.c,reference/pigeonhole/src/managesieve-login` | `crates/dovecrate-sieve/src/managesieve.rs` | `managesieve_put_invalid_reject_activate_list_get,managesieve_starttls_and_checkscript_havespace,managesieve_renamescript_preserves_active_over_tcp` |
| `imapsieve_spam_learning` | `sieve` | 5 | `done` | RFC 6785 | `reference/pigeonhole/src/plugins/imapsieve` | `crates/dovecrate-sieve/src/imapsieve.rs,crates/dovecrate-imap/src/server.rs` | `imapsieve_triggers_spam_and_ham_learning_and_custom_rules,imap_condstore_qresync_esearch_sort_thread_quota_xoauth2_acl_and_imapsieve` |
