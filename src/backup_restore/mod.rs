//! Backup and restore logic for the `_storage` directory.
//!
//! - `build_full_zip` creates an in-memory ZIP of the entire storage tree.
//! - `check_and_restore_backup` runs at startup: if `backup.agbak` (or a legacy
//!   `backup.tgwbak`) exists in the dedicated `backup_restore` directory, it archives
//!   the old storage, extracts the backup, and signals the caller to restart.
//! - `extract_zip_to_dir` inflates a ZIP file into a target directory.
//! - Backup files are encrypted with AES-256-GCM (see `encryption` module).
//!   The resulting `.agbak` file is NOT a ZIP — it is an encrypted binary blob.

pub mod audit;
pub mod encryption;
pub mod handlers;
pub mod manifest;
pub mod normalize;
pub mod reencrypt;

pub use handlers::{backup_storage, restore_storage};

use sha2::Digest;
use tracing::warn;

use crate::observability::loggable;

/// Directories to skip when building a backup ZIP (ephemeral / regenerated data).
const BACKUP_SKIP_DIRS: &[&str] = &["logs", "system_metrics"];

/// Subdirectory name for pre-restore snapshots of `_storage`.
const LOCAL_BACKUPS_DIR: &str = "local_backups";

/// Working filename a staged backup is written to before a startup restore.
pub(crate) const BACKUP_STAGING_FILENAME: &str = "backup.agbak";

/// Legacy staging filename, still honored at startup for backward compatibility
/// with backups written by older versions.
pub(crate) const LEGACY_BACKUP_STAGING_FILENAME: &str = "backup.tgwbak";

/// Marker naming, by the SHA-256 of its bytes, the staged backup a startup
/// restore installed, kept until that staged file is removed. A staged backup
/// that cannot be removed after its restore is then never installed again.
const RESTORE_DONE_MARKER: &str = ".restore-done";

/// Resolve a staged backup awaiting restore, preferring the current filename and
/// falling back to the legacy one so backups written by older versions still restore.
pub(crate) fn staged_backup_path(backup_restore_dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let current = backup_restore_dir.join(BACKUP_STAGING_FILENAME);
    if current.exists() {
        return Some(current);
    }
    let legacy = backup_restore_dir.join(LEGACY_BACKUP_STAGING_FILENAME);
    if legacy.exists() {
        return Some(legacy);
    }
    None
}

#[derive(Clone, Copy)]
struct ArchiveLimits {
    max_entries: usize,
    max_entry_uncompressed_bytes: u64,
    max_total_uncompressed_bytes: u64,
    max_compression_ratio: u64,
    max_manifest_bytes: u64,
}

pub(super) const MAX_ENCRYPTED_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;

const ARCHIVE_LIMITS: ArchiveLimits = ArchiveLimits {
    max_entries: 100_000,
    max_entry_uncompressed_bytes: 128 * 1024 * 1024,
    max_total_uncompressed_bytes: 512 * 1024 * 1024,
    max_compression_ratio: 200,
    max_manifest_bytes: manifest::MAX_MANIFEST_BYTES,
};

/// Build a full (no redaction) ZIP of the `_storage` directory, copying every
/// file except stray backup manifests byte-for-byte. Used for the pre-restore
/// snapshot, which must round-trip this node's on-disk state.
pub fn build_full_zip(storage_root: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    build_zip(storage_root, false, None, None)
}

/// Build a portable ZIP of the `_storage` directory. Whole-file `.enc` blobs (records
/// such as `id.json.enc` and secret files such as `update_keys.enc`) are decrypted to
/// plaintext and lose their `.enc`, so the archive does not depend on this node's
/// encryption key (KEK); any residual field-level `ENC[...]` value in a `.json` file
/// is also flattened. The whole archive is BEK-encrypted afterwards by the caller. A
/// `.enc` that cannot be decrypted (no/wrong key) is kept verbatim with a warning —
/// the export never aborts and never drops data. Other files are copied
/// byte-for-byte, so with encryption disabled this is identical to
/// [`build_full_zip`].
pub fn build_portable_zip(
    storage_root: &std::path::Path,
    source_domain: &str,
) -> anyhow::Result<Vec<u8>> {
    // Build the decryption service once: when encryption-at-rest is disabled the global
    // service is a pass-through, so this reads the configured key source instead.
    let service = normalize::backup_decryption_service();
    if service.is_none() {
        warn!(
            "Portable backup: no decryption key is available — any encrypted files are exported \
             verbatim and will be unreadable after restore. Check the encryption key source."
        );
    }
    let manifest = manifest::BackupManifest::new(source_domain, false)?;
    build_zip(storage_root, true, service.as_ref(), Some(&manifest))
}

fn build_zip(
    storage_root: &std::path::Path,
    normalize: bool,
    decrypt_service: Option<&crate::encryption::EncryptionService>,
    manifest: Option<&manifest::BackupManifest>,
) -> anyhow::Result<Vec<u8>> {
    use std::io::{Cursor, Write};
    use zip::write::{FileOptions, SimpleFileOptions, ZipWriter};

    if !storage_root.is_dir() {
        anyhow::bail!("Storage directory does not exist: {}", storage_root.display());
    }

    let cursor = Cursor::new(Vec::new());
    let mut zip = ZipWriter::new(cursor);
    let options: SimpleFileOptions = FileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    if let Some(manifest) = manifest {
        zip.start_file(manifest::MANIFEST_PATH, options)?;
        zip.write_all(&serde_json::to_vec(manifest)?)?;
    }

    fn walk(
        base: &std::path::Path,
        dir: &std::path::Path,
        zip: &mut ZipWriter<Cursor<Vec<u8>>>,
        options: SimpleFileOptions,
        normalize: bool,
        decrypt_service: Option<&crate::encryption::EncryptionService>,
    ) -> anyhow::Result<()> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)?
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let path = entry.path();
            let relative = path
                .strip_prefix(base)
                .unwrap_or(&path);
            let relative_str = relative
                .to_string_lossy()
                .replace('\\', "/");

            if path.is_dir() {
                // Skip ephemeral directories (logs, system_metrics) that can
                // grow to hundreds of MB and are regenerated at runtime.
                let dir_name = path
                    .file_name()
                    .map(|n| {
                        n.to_string_lossy()
                            .to_string()
                    })
                    .unwrap_or_default();
                if BACKUP_SKIP_DIRS.contains(&dir_name.as_str()) {
                    warn!("Backup: skipping ephemeral directory {}", relative_str);
                    continue;
                }
                walk(base, &path, zip, options, normalize, decrypt_service)?;
            } else if path.is_file() {
                let content = match std::fs::read(&path) {
                    Ok(c) => c,
                    Err(e) => {
                        warn!("Skipping unreadable file {}: {}", loggable::record_path(relative).display(), e);
                        continue;
                    }
                };
                if manifest::is_manifest_path(&relative_str) {
                    warn!("Backup: skipping stray backup manifest {}; it is not used and can be deleted", relative_str);
                    continue;
                }
                if normalize {
                    // An encrypted sibling is authoritative: when it can be decrypted,
                    // skip the raw plaintext file so the archive carries one plaintext
                    // entry rather than a duplicate.
                    if !relative_str.ends_with(".enc") {
                        let mut enc_sibling = path.clone().into_os_string();
                        enc_sibling.push(".enc");
                        if std::fs::read(&enc_sibling)
                            .is_ok_and(|bytes| normalize::decrypts_whole_file(decrypt_service, &bytes))
                        {
                            continue;
                        }
                    }
                    let (entry_name, out) = normalize::backup_entry_for_file(&relative_str, &content, decrypt_service);
                    if manifest::is_manifest_path(&entry_name) {
                        warn!(
                            "Backup: skipping stray backup manifest {}; it is not used and can be deleted",
                            relative_str
                        );
                        continue;
                    }
                    zip.start_file(&entry_name, options)?;
                    zip.write_all(&out)?;
                } else {
                    zip.start_file(&relative_str, options)?;
                    zip.write_all(&content)?;
                }
            }
        }
        Ok(())
    }

    walk(storage_root, storage_root, &mut zip, options, normalize, decrypt_service)?;

    let cursor = zip.finish()?;
    Ok(cursor.into_inner())
}

/// Record a current-key configuration failure when a startup restore is staged.
pub(crate) fn record_startup_restore_key_unavailable(
    backup_restore_dir: &std::path::Path,
    target_domain: &str,
) {
    if staged_backup_path(backup_restore_dir).is_none() {
        return;
    }

    let canonical_target = manifest::canonicalize_domain(target_domain).ok();
    for (outcome, failure_category) in [("attempt", None), ("failure", Some("key_unavailable"))] {
        audit::record_startup_storage_audit(audit::StorageAuditEvent {
            operation: audit::StorageOperation::Restore,
            actor_id: "system",
            actor_type: "system",
            restore_path: Some("startup"),
            key_source: None,
            source_domain: None,
            target_domain: canonical_target.as_deref(),
            outcome,
            failure_category,
            archive_size_bytes: None,
        });
    }
}

/// Check for a staged backup at startup and perform the restore procedure if found.
///
/// The staged file is `backup.agbak` (or a legacy `backup.tgwbak`). If it is encrypted
/// (has TGWENC magic trailer), it is authenticated and decrypted in memory before
/// extraction. `key` is the already-resolved current key; optional legacy fallback is
/// read only through `legacy_backup_encryption_keys`.
///
/// Returns `true` if a restore was performed (caller should exit).
pub fn check_and_restore_backup(
    storage_root: &std::path::Path,
    backup_restore_dir: &std::path::Path,
    key: &[u8; 32],
    legacy_backup_encryption_keys: Option<&str>,
    target_domain: &str,
) -> bool {
    if staged_backup_path(backup_restore_dir).is_none() {
        return false;
    }
    let legacy_keys = match encryption::resolve_legacy_backup_keys(legacy_backup_encryption_keys) {
        Ok(keys) => keys,
        Err(e) => {
            let canonical_target = manifest::canonicalize_domain(target_domain).ok();
            for (outcome, failure_category) in
                [("attempt", None), ("failure", Some("legacy_key_configuration_invalid"))]
            {
                audit::record_startup_storage_audit(audit::StorageAuditEvent {
                    operation: audit::StorageOperation::Restore,
                    actor_id: "system",
                    actor_type: "system",
                    restore_path: Some("startup"),
                    key_source: None,
                    source_domain: None,
                    target_domain: canonical_target.as_deref(),
                    outcome,
                    failure_category,
                    archive_size_bytes: None,
                });
            }
            eprintln!("ERROR: Legacy backup key configuration is invalid: {e}");
            return false;
        }
    };
    check_and_restore_backup_with_keys(storage_root, backup_restore_dir, key, &legacy_keys, target_domain)
}

fn check_and_restore_backup_with_keys(
    storage_root: &std::path::Path,
    backup_restore_dir: &std::path::Path,
    key: &[u8; 32],
    legacy_keys: &[[u8; 32]],
    target_domain: &str,
) -> bool {
    if let Err(e) = std::fs::create_dir_all(backup_restore_dir) {
        eprintln!("ERROR: Failed to create backups directory {}: {}", backup_restore_dir.display(), e);
        return false;
    }

    let backup_zip_path = match staged_backup_path(backup_restore_dir) {
        Some(path) => path,
        None => return false,
    };
    if already_restored(backup_restore_dir, &backup_zip_path) {
        println!("Staged backup {} was already restored; removing it.", backup_zip_path.display());
        remove_staged_backups(backup_restore_dir);
        return false;
    }

    let canonical_target_domain = match manifest::canonicalize_domain(target_domain) {
        Ok(domain) => domain,
        Err(e) => {
            audit::record_startup_storage_audit(audit::StorageAuditEvent {
                operation: audit::StorageOperation::Restore,
                actor_id: "system",
                actor_type: "system",
                restore_path: Some("startup"),
                key_source: None,
                source_domain: None,
                target_domain: None,
                outcome: "failure",
                failure_category: Some("target_domain_invalid"),
                archive_size_bytes: None,
            });
            eprintln!("ERROR: Current did.domain is invalid for backup restore: {e}");
            return false;
        }
    };
    let target_domain = canonical_target_domain.as_str();

    audit::record_startup_storage_audit(audit::StorageAuditEvent {
        operation: audit::StorageOperation::Restore,
        actor_id: "system",
        actor_type: "system",
        restore_path: Some("startup"),
        key_source: None,
        source_domain: None,
        target_domain: Some(target_domain),
        outcome: "attempt",
        failure_category: None,
        archive_size_bytes: None,
    });
    println!("Staged backup detected at {}. Starting restore procedure...", backup_zip_path.display());
    println!("Note: backup does not include directories: {:?}. These will not be restored.", BACKUP_SKIP_DIRS);

    let data = {
        use std::io::Read;

        let file = match std::fs::File::open(&backup_zip_path) {
            Ok(file) => file,
            Err(e) => {
                audit::record_startup_storage_audit(audit::StorageAuditEvent {
                    operation: audit::StorageOperation::Restore,
                    actor_id: "system",
                    actor_type: "system",
                    restore_path: Some("startup"),
                    key_source: None,
                    source_domain: None,
                    target_domain: Some(target_domain),
                    outcome: "failure",
                    failure_category: Some("read_failed"),
                    archive_size_bytes: None,
                });
                eprintln!("ERROR: Failed to open staged backup {}: {}", backup_zip_path.display(), e);
                return false;
            }
        };
        let mut data = Vec::new();
        if let Err(e) = file
            .take(MAX_ENCRYPTED_ARCHIVE_BYTES as u64 + 1)
            .read_to_end(&mut data)
        {
            audit::record_startup_storage_audit(audit::StorageAuditEvent {
                operation: audit::StorageOperation::Restore,
                actor_id: "system",
                actor_type: "system",
                restore_path: Some("startup"),
                key_source: None,
                source_domain: None,
                target_domain: Some(target_domain),
                outcome: "failure",
                failure_category: Some("read_failed"),
                archive_size_bytes: None,
            });
            eprintln!("ERROR: Failed to read staged backup {}: {}", backup_zip_path.display(), e);
            return false;
        }
        if data.len() > MAX_ENCRYPTED_ARCHIVE_BYTES {
            audit::record_startup_storage_audit(audit::StorageAuditEvent {
                operation: audit::StorageOperation::Restore,
                actor_id: "system",
                actor_type: "system",
                restore_path: Some("startup"),
                key_source: None,
                source_domain: None,
                target_domain: Some(target_domain),
                outcome: "failure",
                failure_category: Some("archive_too_large"),
                archive_size_bytes: Some(data.len()),
            });
            eprintln!("ERROR: Encrypted backup exceeds the 64 MiB archive limit");
            return false;
        }
        data
    };
    let staged_digests = staged_digests(backup_restore_dir);
    if !encryption::is_encrypted_backup(&data) {
        audit::record_startup_storage_audit(audit::StorageAuditEvent {
            operation: audit::StorageOperation::Restore,
            actor_id: "system",
            actor_type: "system",
            restore_path: Some("startup"),
            key_source: None,
            source_domain: None,
            target_domain: Some(target_domain),
            outcome: "failure",
            failure_category: Some("encryption_required"),
            archive_size_bytes: Some(data.len()),
        });
        eprintln!("ERROR: Startup restore requires an encrypted backup");
        return false;
    }

    println!("Encrypted backup detected — decrypting...");
    let decrypted = match encryption::decrypt_backup_with_keys(key, legacy_keys, &data) {
        Ok(decrypted) => decrypted,
        Err(e) => {
            audit::record_startup_storage_audit(audit::StorageAuditEvent {
                operation: audit::StorageOperation::Restore,
                actor_id: "system",
                actor_type: "system",
                restore_path: Some("startup"),
                key_source: None,
                source_domain: None,
                target_domain: Some(target_domain),
                outcome: "failure",
                failure_category: Some("authentication_failed"),
                archive_size_bytes: Some(data.len()),
            });
            eprintln!("ERROR: Backup decryption failed: {}", e);
            return false;
        }
    };
    let zip_data = decrypted.bytes;
    let key_source = decrypted.key_source;
    let key_source_label = match key_source {
        encryption::BackupKeySource::Current => "current",
        encryption::BackupKeySource::Legacy => "legacy",
    };
    if let Err(e) = validate_zip_entries(&zip_data) {
        audit::record_startup_storage_audit(audit::StorageAuditEvent {
            operation: audit::StorageOperation::Restore,
            actor_id: "system",
            actor_type: "system",
            restore_path: Some("startup"),
            key_source: Some(key_source_label),
            source_domain: None,
            target_domain: Some(target_domain),
            outcome: "failure",
            failure_category: Some("zip_invalid"),
            archive_size_bytes: Some(zip_data.len()),
        });
        eprintln!("ERROR: Backup ZIP validation failed: {e}");
        return false;
    }
    let parsed_manifest = match manifest::read_optional_backup_manifest(&zip_data) {
        Ok(manifest) => manifest,
        Err(e) => {
            audit::record_startup_storage_audit(audit::StorageAuditEvent {
                operation: audit::StorageOperation::Restore,
                actor_id: "system",
                actor_type: "system",
                restore_path: Some("startup"),
                key_source: Some(key_source_label),
                source_domain: None,
                target_domain: Some(target_domain),
                outcome: "failure",
                failure_category: Some("manifest_invalid"),
                archive_size_bytes: Some(zip_data.len()),
            });
            eprintln!("ERROR: Backup manifest validation failed: {e}");
            return false;
        }
    };
    let parsed_source_domain = parsed_manifest
        .as_ref()
        .and_then(|manifest| manifest::canonicalize_domain(&manifest.source_domain).ok());
    let backup_manifest = match parsed_manifest {
        Some(manifest) => match manifest::validate_parsed_backup_manifest(manifest, target_domain) {
            Ok(manifest) => Some(manifest),
            Err(e) => {
                audit::record_startup_storage_audit(audit::StorageAuditEvent {
                    operation: audit::StorageOperation::Restore,
                    actor_id: "system",
                    actor_type: "system",
                    restore_path: Some("startup"),
                    key_source: Some(key_source_label),
                    source_domain: parsed_source_domain.as_deref(),
                    target_domain: Some(target_domain),
                    outcome: "failure",
                    failure_category: Some("manifest_invalid"),
                    archive_size_bytes: Some(zip_data.len()),
                });
                eprintln!("ERROR: Backup manifest validation failed: {e}");
                return false;
            }
        },
        None if key_source == encryption::BackupKeySource::Legacy => None,
        None => {
            audit::record_startup_storage_audit(audit::StorageAuditEvent {
                operation: audit::StorageOperation::Restore,
                actor_id: "system",
                actor_type: "system",
                restore_path: Some("startup"),
                key_source: Some(key_source_label),
                source_domain: None,
                target_domain: Some(target_domain),
                outcome: "failure",
                failure_category: Some("manifest_missing"),
                archive_size_bytes: Some(zip_data.len()),
            });
            eprintln!("ERROR: Backup manifest is required");
            return false;
        }
    };
    let restore_source_domain = backup_manifest
        .as_ref()
        .map(|manifest| {
            manifest
                .source_domain
                .as_str()
        });
    let record_failure = |failure_category| {
        audit::record_startup_storage_audit(audit::StorageAuditEvent {
            operation: audit::StorageOperation::Restore,
            actor_id: "system",
            actor_type: "system",
            restore_path: Some("startup"),
            key_source: Some(key_source_label),
            source_domain: restore_source_domain,
            target_domain: Some(target_domain),
            outcome: "failure",
            failure_category: Some(failure_category),
            archive_size_bytes: Some(zip_data.len()),
        });
    };

    let staging_path = backup_restore_dir.join(".restore-staging");
    if staging_path.exists()
        && let Err(e) = std::fs::remove_dir_all(&staging_path)
    {
        record_failure("staging_cleanup_failed");
        eprintln!("ERROR: Failed to clean stale restore staging directory: {e}");
        return false;
    }
    if let Err(e) = std::fs::create_dir_all(&staging_path) {
        record_failure("staging_directory_failed");
        eprintln!("ERROR: Failed to create restore staging directory: {e}");
        return false;
    }
    if let Err(e) = extract_zip_bytes_to_dir(&zip_data, &staging_path) {
        let _ = std::fs::remove_dir_all(&staging_path);
        record_failure("staging_extraction_failed");
        eprintln!("ERROR: Failed to validate and stage backup contents: {e}");
        return false;
    }

    let local_backups = backup_restore_dir.join(LOCAL_BACKUPS_DIR);
    if let Err(e) = std::fs::create_dir_all(&local_backups) {
        let _ = std::fs::remove_dir_all(&staging_path);
        record_failure("snapshot_directory_failed");
        eprintln!("ERROR: Failed to create local_backups directory: {e}");
        return false;
    }

    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let archive_path = local_backups.join(format!("storage-before-restore-{ts}.zip"));
    let had_existing_storage = storage_root.is_dir();
    if had_existing_storage {
        match build_full_zip(storage_root) {
            Ok(zip_bytes) => {
                if let Err(e) = std::fs::write(&archive_path, &zip_bytes) {
                    let _ = std::fs::remove_dir_all(&staging_path);
                    record_failure("snapshot_write_failed");
                    eprintln!("ERROR: Failed to write pre-restore backup: {e}");
                    return false;
                }
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(&staging_path);
                record_failure("snapshot_build_failed");
                eprintln!("ERROR: Failed to build pre-restore backup zip: {e}");
                return false;
            }
        }
    } else if let Err(e) = std::fs::create_dir_all(storage_root) {
        let _ = std::fs::remove_dir_all(&staging_path);
        record_failure("storage_directory_failed");
        eprintln!("ERROR: Failed to create storage directory: {e}");
        return false;
    }

    if let Err(failure) = install_staged_restore(&staging_path, storage_root, had_existing_storage, &archive_path) {
        let _ = std::fs::remove_dir_all(&staging_path);
        record_failure(
            if failure
                .rollback_error
                .is_none()
            {
                "storage_install_failed_rolled_back"
            } else {
                "storage_install_and_rollback_failed"
            },
        );
        eprintln!("ERROR: Failed to install staged backup: {}", failure.install_error);
        if let Some(rollback_error) = failure.rollback_error {
            eprintln!("ERROR: Failed to restore the pre-restore snapshot: {rollback_error}");
        }
        return false;
    }
    let _ = std::fs::remove_dir_all(&staging_path);

    if let Err(e) = std::fs::write(backup_restore_dir.join(RESTORE_DONE_MARKER), staged_digests.join("\n")) {
        eprintln!("WARNING: Failed to record the restored backup: {e}");
    }
    remove_staged_backups(backup_restore_dir);

    // 6. Remove the pre-restore snapshot on success. It is a full copy of the
    //    previous _storage (secret material) kept only as a rollback net while
    //    the restore runs; leaving it behind lingers secrets in local_backups.
    if archive_path.exists() {
        match std::fs::remove_file(&archive_path) {
            Ok(()) => println!("Removed pre-restore snapshot {}", archive_path.display()),
            Err(e) => {
                eprintln!("WARNING: Failed to remove pre-restore snapshot {}: {}", archive_path.display(), e);
                eprintln!("Remove it manually — it contains a copy of your previous secrets.");
            }
        }
    }

    audit::record_startup_storage_audit(audit::StorageAuditEvent {
        operation: audit::StorageOperation::Restore,
        actor_id: "system",
        actor_type: "system",
        restore_path: Some("startup"),
        key_source: Some(key_source_label),
        source_domain: backup_manifest
            .as_ref()
            .map(|manifest| {
                manifest
                    .source_domain
                    .as_str()
            }),
        target_domain: Some(target_domain),
        outcome: "success",
        failure_category: if backup_manifest.is_none() {
            Some("legacy_import")
        } else {
            None
        },
        archive_size_bytes: Some(zip_data.len()),
    });
    println!("Restore complete. Exiting for final restart...");
    // Request a re-encryption sweep on the next boot so restored plaintext field
    // values are re-encrypted under this node's local KEK.
    reencrypt::mark_reencrypt_pending(backup_restore_dir);
    true
}

/// Whether `staged` is one of the backups the restore marker names as staged
/// when a restore was installed.
fn already_restored(
    backup_restore_dir: &std::path::Path,
    staged: &std::path::Path,
) -> bool {
    let Ok(marker) = std::fs::read_to_string(backup_restore_dir.join(RESTORE_DONE_MARKER)) else {
        return false;
    };
    file_digest(staged).is_some_and(|digest| {
        marker
            .lines()
            .any(|line| line.trim() == digest)
    })
}

/// The digest of every staged backup, current and legacy, taken before a
/// restore installs one of them.
fn staged_digests(backup_restore_dir: &std::path::Path) -> Vec<String> {
    [BACKUP_STAGING_FILENAME, LEGACY_BACKUP_STAGING_FILENAME]
        .into_iter()
        .filter_map(|name| file_digest(&backup_restore_dir.join(name)))
        .collect()
}

fn file_digest(path: &std::path::Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = sha2::Sha256::new();
    std::io::copy(&mut file, &mut hasher).ok()?;
    Some(hex::encode(hasher.finalize()))
}

/// Removes every staged backup, current and legacy, so an older file left
/// beside the one just restored is not restored over it on the next start.
/// The restore marker goes once no staged file is left.
fn remove_staged_backups(backup_restore_dir: &std::path::Path) {
    let mut left = false;
    for name in [BACKUP_STAGING_FILENAME, LEGACY_BACKUP_STAGING_FILENAME] {
        let path = backup_restore_dir.join(name);
        if path.exists()
            && let Err(e) = std::fs::remove_file(&path)
        {
            eprintln!("WARNING: Failed to remove staged backup {}: {}", path.display(), e);
            left = true;
        }
    }
    if !left {
        let _ = std::fs::remove_file(backup_restore_dir.join(RESTORE_DONE_MARKER));
    }
}

#[derive(Debug)]
struct RestoreInstallationFailure {
    install_error: anyhow::Error,
    rollback_error: Option<anyhow::Error>,
}

fn install_staged_restore(
    staging_path: &std::path::Path,
    storage_root: &std::path::Path,
    had_existing_storage: bool,
    archive_path: &std::path::Path,
) -> Result<(), RestoreInstallationFailure> {
    install_staged_restore_with(storage_root, had_existing_storage, archive_path, || {
        clear_directory_contents(storage_root).and_then(|_| move_directory_contents(staging_path, storage_root))
    })
}

fn install_staged_restore_with(
    storage_root: &std::path::Path,
    had_existing_storage: bool,
    archive_path: &std::path::Path,
    install: impl FnOnce() -> anyhow::Result<()>,
) -> Result<(), RestoreInstallationFailure> {
    if let Err(install_error) = install() {
        let rollback_error = clear_directory_contents(storage_root)
            .and_then(|_| {
                if had_existing_storage {
                    let snapshot = std::fs::read(archive_path)?;
                    extract_zip_bytes_to_dir(&snapshot, storage_root)?;
                }
                Ok(())
            })
            .err();
        return Err(RestoreInstallationFailure { install_error, rollback_error });
    }
    Ok(())
}

/// Remove all files and subdirectories inside `dir` without removing `dir` itself.
/// This is necessary when `dir` is a Docker volume mount point — removing the mount
/// point itself will fail with "Permission denied".
fn clear_directory_contents(dir: &std::path::Path) -> anyhow::Result<usize> {
    let mut count = 0;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            std::fs::remove_dir_all(&path)?;
        } else {
            std::fs::remove_file(&path)?;
        }
        count += 1;
    }
    Ok(count)
}

fn move_directory_contents(
    source: &std::path::Path,
    target: &std::path::Path,
) -> anyhow::Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(source)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        move_directory_entry(&entry.path(), &target.join(entry.file_name()))?;
    }
    Ok(())
}

fn move_directory_entry(
    source: &std::path::Path,
    target: &std::path::Path,
) -> anyhow::Result<()> {
    match std::fs::rename(source, target) {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() != std::io::ErrorKind::CrossesDevices => return Err(error.into()),
        Err(_) => {}
    }

    if source.is_dir() {
        std::fs::create_dir(target)?;
        let mut entries: Vec<_> = std::fs::read_dir(source)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            move_directory_entry(&entry.path(), &target.join(entry.file_name()))?;
        }
        std::fs::remove_dir(source)?;
    } else if source.is_file() {
        std::fs::copy(source, target)?;
        std::fs::File::open(target)?.sync_all()?;
        std::fs::remove_file(source)?;
    } else {
        anyhow::bail!("restore staging contains an unsupported filesystem entry");
    }
    Ok(())
}

/// Validate a ZIP entry name is safe for extraction into `target_dir`.
///
/// Returns the sanitized relative path on success. Rejects:
/// - Absolute paths (starting with `/` or a Windows prefix)
/// - Paths containing `..` components
///
/// This check is independent of the zip crate's own normalization so that
/// safety does not depend on reader implementation details.
fn validated_entry_path(entry_name: &str) -> anyhow::Result<std::path::PathBuf> {
    use std::path::{Component, Path, PathBuf};

    let path = Path::new(entry_name);
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!("ZIP contains unsafe path (absolute): {}", entry_name);
            }
            Component::ParentDir => {
                anyhow::bail!("ZIP contains unsafe path ('..' traversal): {}", entry_name);
            }
            Component::Normal(component) => normalized.push(component),
            Component::CurDir => {}
        }
    }
    if normalized
        .as_os_str()
        .is_empty()
    {
        anyhow::bail!("ZIP contains an empty entry path");
    }

    Ok(normalized)
}

fn is_manifest_entry(path: &std::path::Path) -> bool {
    let name = path
        .components()
        .map(|component| {
            component
                .as_os_str()
                .to_string_lossy()
        })
        .collect::<Vec<_>>()
        .join("/");
    manifest::is_manifest_path(&name)
}

pub(super) fn validate_zip_entries(zip_bytes: &[u8]) -> anyhow::Result<()> {
    validate_zip_entries_with_limits(zip_bytes, ARCHIVE_LIMITS)
}

fn validate_zip_entries_with_limits(
    zip_bytes: &[u8],
    limits: ArchiveLimits,
) -> anyhow::Result<()> {
    use std::collections::HashSet;
    use std::io::{Read, sink};

    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))?;
    if archive.len() > limits.max_entries {
        anyhow::bail!("ZIP contains too many entries");
    }

    let mut seen_paths = HashSet::new();
    let mut file_paths = HashSet::new();
    let mut paths_with_children = HashSet::new();
    let mut total_uncompressed_bytes = 0u64;

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let entry_name = entry.name()?.into_owned();
        let path = validated_entry_path(&entry_name)?;
        let is_manifest = is_manifest_entry(&path);
        if !seen_paths.insert(path.clone()) {
            anyhow::bail!("ZIP contains duplicate entry path: {}", entry_name);
        }
        if path
            .ancestors()
            .skip(1)
            .any(|ancestor| {
                !ancestor
                    .as_os_str()
                    .is_empty()
                    && file_paths.contains(ancestor)
            })
            || (!entry.is_dir() && paths_with_children.contains(&path))
        {
            anyhow::bail!("ZIP contains a file/directory path collision: {}", entry_name);
        }
        for ancestor in path.ancestors().skip(1) {
            if !ancestor
                .as_os_str()
                .is_empty()
            {
                paths_with_children.insert(ancestor.to_path_buf());
            }
        }
        if !entry.is_dir() {
            file_paths.insert(path);
        }

        let uncompressed_bytes = entry.size();
        let compressed_bytes = entry.compressed_size();
        if uncompressed_bytes > limits.max_entry_uncompressed_bytes {
            anyhow::bail!("ZIP entry exceeds the uncompressed size limit: {}", entry_name);
        }
        if is_manifest && (entry.is_dir() || uncompressed_bytes > limits.max_manifest_bytes) {
            anyhow::bail!("backup manifest exceeds the size limit");
        }
        total_uncompressed_bytes = total_uncompressed_bytes
            .checked_add(uncompressed_bytes)
            .ok_or_else(|| anyhow::anyhow!("ZIP total uncompressed size overflow"))?;
        if total_uncompressed_bytes > limits.max_total_uncompressed_bytes {
            anyhow::bail!("ZIP exceeds the total uncompressed size limit");
        }
        if uncompressed_bytes > 0
            && (compressed_bytes == 0
                || uncompressed_bytes > compressed_bytes.saturating_mul(limits.max_compression_ratio))
        {
            anyhow::bail!("ZIP entry exceeds the compression ratio limit: {}", entry_name);
        }

        if !entry.is_dir() {
            let expected_bytes = uncompressed_bytes;
            let actual_bytes = std::io::copy(
                &mut entry
                    .by_ref()
                    .take(limits.max_entry_uncompressed_bytes + 1),
                &mut sink(),
            )?;
            if actual_bytes != expected_bytes || actual_bytes > limits.max_entry_uncompressed_bytes {
                anyhow::bail!("ZIP entry size does not match its metadata: {}", entry_name);
            }
        }
    }
    Ok(())
}

fn extract_zip_bytes_to_dir(
    zip_bytes: &[u8],
    target_dir: &std::path::Path,
) -> anyhow::Result<usize> {
    use std::io::Read;

    validate_zip_entries(zip_bytes)?;

    if !target_dir.is_dir() {
        anyhow::bail!("Target directory does not exist: {}", target_dir.display());
    }
    let canonical_target = target_dir.canonicalize()?;

    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))?;
    let mut count = 0;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let entry_name = entry.name()?.into_owned();

        // Primary guard: validate the raw entry name for absolute paths and
        // '..' traversal, independent of the zip crate's normalization.
        let rel_path = validated_entry_path(&entry_name)?;
        if is_manifest_entry(&rel_path) {
            continue;
        }

        let out_path = canonical_target.join(&rel_path);

        // Defense in depth: verify the resolved path is inside target_dir.
        if let Ok(canonical_out) = out_path.canonicalize() {
            if !canonical_out.starts_with(&canonical_target) {
                anyhow::bail!("ZIP entry resolves outside target directory: {}", entry_name);
            }
        } else if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
            let canonical_parent = parent.canonicalize()?;
            if !canonical_parent.starts_with(&canonical_target) {
                anyhow::bail!("ZIP entry resolves outside target directory: {}", entry_name);
            }
        }

        if entry.is_dir() {
            std::fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut output = std::fs::File::create(&out_path)?;
            let written = std::io::copy(
                &mut entry
                    .by_ref()
                    .take(ARCHIVE_LIMITS.max_entry_uncompressed_bytes + 1),
                &mut output,
            )?;
            if written != entry.size() || written > ARCHIVE_LIMITS.max_entry_uncompressed_bytes {
                anyhow::bail!("ZIP entry size does not match its metadata: {}", entry_name);
            }
            output.sync_all()?;
            count += 1;
        }
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    /// Create a temp dir with a `_storage` subtree containing known files.
    fn create_test_storage() -> TempDir {
        let dir = TempDir::new().unwrap();
        let storage = dir.path().join("_storage");

        let channels = storage.join("channels");
        fs::create_dir_all(&channels).unwrap();
        fs::write(channels.join("ch1.json"), r#"{"name":"test"}"#).unwrap();

        let nested = channels.join("sub");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("deep.txt"), "deep-content").unwrap();

        let metrics = storage.join("metrics");
        fs::create_dir_all(&metrics).unwrap();
        fs::write(metrics.join("m.json"), r#"{"v":1}"#).unwrap();

        dir
    }

    // ── backup tests ─────────────────────────────────────────────────────

    #[cfg(unix)]
    #[test]
    fn backup_logs_an_unreadable_file_by_its_directory_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let storage_root = dir.path().join("_storage");
        let sessions = storage_root.join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        let token = "0f2c9d7e-1b3a-4c5d-8e9f-a0b1c2d3e4f5";
        let session_file = sessions.join(format!("{token}.json"));
        fs::write(&session_file, "{}").unwrap();
        fs::set_permissions(&session_file, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&session_file).is_ok() {
            // Root reads the file regardless of its mode, so nothing is unreadable.
            return;
        }
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        build_full_zip(&storage_root).expect("an unreadable file is skipped");

        let text = logs.text();
        assert!(text.contains("Skipping unreadable file sessions/<redacted>"), "{text}");
        assert!(!text.contains(token), "{text}");
    }

    #[test]
    fn backup_creates_valid_zip() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");

        let zip_bytes = build_full_zip(&storage_root).expect("build_full_zip should succeed");

        // Must be a non-empty byte vector starting with ZIP magic bytes (PK)
        assert!(zip_bytes.len() > 4, "zip must not be empty");
        assert_eq!(&zip_bytes[0..2], &[0x50, 0x4B], "must start with PK magic");

        // Re-open the zip and verify expected entries exist
        let cursor = std::io::Cursor::new(&zip_bytes);
        let archive = zip::ZipArchive::new(cursor).expect("must be a valid zip archive");

        let names: Vec<String> = (0..archive.len())
            .map(|i| {
                archive
                    .name_for_index(i)
                    .expect("entry exists")
                    .expect("entry name decodes")
                    .into_owned()
            })
            .collect();

        assert!(names.contains(&"channels/ch1.json".to_string()), "missing channels/ch1.json: {names:?}");
        assert!(names.contains(&"channels/sub/deep.txt".to_string()), "missing channels/sub/deep.txt: {names:?}");
        assert!(names.contains(&"metrics/m.json".to_string()), "missing metrics/m.json: {names:?}");
    }

    /// Read a zip archive into `(entry_name, bytes)` pairs.
    fn zip_entries(zip_bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        use std::io::Read;
        let cursor = std::io::Cursor::new(zip_bytes.to_vec());
        let mut archive = zip::ZipArchive::new(cursor).expect("valid zip");
        let mut out = Vec::new();
        for i in 0..archive.len() {
            let mut file = archive.by_index(i).unwrap();
            let name = file
                .name()
                .expect("entry name decodes")
                .into_owned();
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)
                .unwrap();
            out.push((name, buf));
        }
        out
    }

    #[test]
    fn portable_zip_contains_canonical_source_domain_manifest() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");

        let zip_bytes = build_portable_zip(&storage_root, "Gateway.Example.com.").expect("portable zip");
        let entries = zip_entries(&zip_bytes);
        let manifests: Vec<_> = entries
            .iter()
            .filter(|(name, _)| name == "META-INF/agent-gateway-backup.json")
            .collect();

        assert_eq!(manifests.len(), 1);
        let manifest: serde_json::Value = serde_json::from_slice(&manifests[0].1).unwrap();
        assert_eq!(manifest["format_version"], 2);
        assert_eq!(manifest["product"], "agent-gateway");
        assert_eq!(manifest["source_domain"], "gateway.example.com");
        assert!(
            manifest["created_at"]
                .as_str()
                .is_some()
        );
    }

    fn write_stray_manifests(storage_root: &std::path::Path) {
        let meta_inf = storage_root.join("META-INF");
        fs::create_dir_all(&meta_inf).unwrap();
        fs::write(meta_inf.join("agent-gateway-backup.json"), b"untrusted").unwrap();
        fs::write(
            meta_inf.join("trust-gateway-backup.json"),
            br#"{"format_version":2,"product":"trust-gateway","source_domain":"other.example.com","created_at":"2025-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        fs::write(meta_inf.join("other.json"), b"{}").unwrap();
    }

    #[test]
    fn portable_zip_excludes_stray_manifest_files_from_storage() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        write_stray_manifests(&storage_root);

        let zip_bytes = build_portable_zip(&storage_root, "gateway.example.com").unwrap();
        let entries = zip_entries(&zip_bytes);
        let names: Vec<&str> = entries
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();

        assert_eq!(
            names
                .iter()
                .filter(|name| manifest::is_manifest_path(name))
                .collect::<Vec<_>>(),
            vec![&manifest::MANIFEST_PATH]
        );
        assert!(names.contains(&"META-INF/other.json"), "non-manifest META-INF files are kept: {names:?}");
        let manifest = manifest::validate_backup_manifest(&zip_bytes, "gateway.example.com").unwrap();
        assert_eq!(manifest.source_domain, "gateway.example.com");
        assert_eq!(manifest.product, "agent-gateway");
    }

    #[test]
    fn full_zip_excludes_stray_manifest_files_from_storage() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        write_stray_manifests(&storage_root);

        let names: Vec<String> = zip_entries(&build_full_zip(&storage_root).unwrap())
            .into_iter()
            .map(|(name, _)| name)
            .collect();

        assert!(
            !names
                .iter()
                .any(|name| manifest::is_manifest_path(name)),
            "{names:?}"
        );
        assert!(names.contains(&"META-INF/other.json".to_string()));
    }

    fn staged_backup(
        storage_root: &std::path::Path,
        key: &[u8; 32],
    ) -> Vec<u8> {
        encryption::encrypt_backup(key, &build_portable_zip(storage_root, "gateway.example.com").unwrap()).unwrap()
    }

    #[test]
    fn a_restore_removes_the_current_and_the_legacy_staged_backup() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let key = [0x31; 32];
        let archive = staged_backup(&storage_root, &key);
        fs::write(backup_restore_dir.join(BACKUP_STAGING_FILENAME), &archive).unwrap();
        fs::write(backup_restore_dir.join(LEGACY_BACKUP_STAGING_FILENAME), &archive).unwrap();

        assert!(check_and_restore_backup_with_keys(
            &storage_root,
            &backup_restore_dir,
            &key,
            &[],
            "gateway.example.com"
        ));

        assert_eq!(staged_backup_path(&backup_restore_dir), None, "no staged backup is left to restore");
        assert!(
            !backup_restore_dir
                .join(RESTORE_DONE_MARKER)
                .exists()
        );
    }

    #[test]
    fn a_staged_backup_left_after_its_restore_is_not_restored_again() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let key = [0x31; 32];
        let archive = staged_backup(&storage_root, &key);
        let staged = backup_restore_dir.join(BACKUP_STAGING_FILENAME);
        fs::write(&staged, &archive).unwrap();
        fs::write(backup_restore_dir.join(RESTORE_DONE_MARKER), hex::encode(sha2::Sha256::digest(&archive))).unwrap();
        fs::write(storage_root.join("channels/written-after-restore.json"), b"{}").unwrap();

        let restored =
            check_and_restore_backup_with_keys(&storage_root, &backup_restore_dir, &key, &[], "gateway.example.com");

        assert!(!restored, "the node starts normally instead of restoring and exiting again");
        assert!(
            storage_root
                .join("channels/written-after-restore.json")
                .exists()
        );
        assert!(!staged.exists());
        assert!(
            !backup_restore_dir
                .join(RESTORE_DONE_MARKER)
                .exists()
        );
    }

    #[test]
    fn a_legacy_backup_left_beside_the_restored_one_is_not_restored_over_it() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let key = [0x31; 32];
        let legacy = backup_restore_dir.join(LEGACY_BACKUP_STAGING_FILENAME);
        fs::write(&legacy, staged_backup(&storage_root, &key)).unwrap();
        fs::write(backup_restore_dir.join(BACKUP_STAGING_FILENAME), b"the newer backup").unwrap();
        let digests = staged_digests(&backup_restore_dir);
        assert_eq!(digests.len(), 2, "both staged backups are hashed before the install");
        fs::write(backup_restore_dir.join(RESTORE_DONE_MARKER), digests.join("\n")).unwrap();
        fs::remove_file(backup_restore_dir.join(BACKUP_STAGING_FILENAME)).unwrap();
        fs::write(storage_root.join("channels/written-after-restore.json"), b"{}").unwrap();

        let restored =
            check_and_restore_backup_with_keys(&storage_root, &backup_restore_dir, &key, &[], "gateway.example.com");

        assert!(!restored, "the legacy archive is recognised as staged alongside the restored one");
        assert!(
            storage_root
                .join("channels/written-after-restore.json")
                .exists()
        );
        assert!(!legacy.exists());
    }

    #[test]
    fn a_different_backup_staged_after_a_restore_is_restored() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let key = [0x31; 32];
        fs::write(backup_restore_dir.join(RESTORE_DONE_MARKER), hex::encode(sha2::Sha256::digest(b"an older backup")))
            .unwrap();
        fs::write(backup_restore_dir.join(BACKUP_STAGING_FILENAME), staged_backup(&storage_root, &key)).unwrap();

        assert!(check_and_restore_backup_with_keys(
            &storage_root,
            &backup_restore_dir,
            &key,
            &[],
            "gateway.example.com"
        ));
        assert_eq!(staged_backup_path(&backup_restore_dir), None);
    }

    #[test]
    fn startup_restores_backup_taken_from_storage_with_stray_manifests() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        write_stray_manifests(&storage_root);
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let key = [0x31; 32];
        let zip_bytes = build_portable_zip(&storage_root, "gateway.example.com").unwrap();
        fs::write(backup_restore_dir.join("backup.tgwbak"), encryption::encrypt_backup(&key, &zip_bytes).unwrap())
            .unwrap();

        let restored =
            check_and_restore_backup_with_keys(&storage_root, &backup_restore_dir, &key, &[], "gateway.example.com");

        assert!(restored);
        assert!(
            !storage_root
                .join("META-INF/agent-gateway-backup.json")
                .exists()
        );
        assert!(
            !storage_root
                .join("META-INF/trust-gateway-backup.json")
                .exists()
        );
        assert_eq!(fs::read(storage_root.join("META-INF/other.json")).unwrap(), b"{}");
    }

    #[test]
    fn startup_restores_archive_carrying_both_manifests_without_writing_them() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let current = manifest::BackupManifest::new("gateway.example.com", false).unwrap();
        let mut legacy = current.clone();
        legacy.product = "trust-gateway".to_string();
        legacy.source_domain = "other.example.com".to_string();
        let zip_bytes = make_zip_with_entries(
            &[
                ("channels/restored.json", b"{\"restored\":true}"),
                ("META-INF/trust-gateway-backup.json", &serde_json::to_vec(&legacy).unwrap()),
                (manifest::MANIFEST_PATH, &serde_json::to_vec(&current).unwrap()),
            ],
            zip::CompressionMethod::Deflated,
        );
        let key = [0x31; 32];
        fs::write(backup_restore_dir.join("backup.tgwbak"), encryption::encrypt_backup(&key, &zip_bytes).unwrap())
            .unwrap();

        let restored =
            check_and_restore_backup_with_keys(&storage_root, &backup_restore_dir, &key, &[], "gateway.example.com");

        assert!(restored);
        assert_eq!(fs::read(storage_root.join("channels/restored.json")).unwrap(), b"{\"restored\":true}");
        assert!(
            !storage_root
                .join("META-INF")
                .exists()
        );
    }

    #[test]
    fn startup_restore_of_legacy_manifest_backup_keeps_later_backups_restorable() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let mut legacy = manifest::BackupManifest::new("gateway.example.com", false).unwrap();
        legacy.product = "trust-gateway".to_string();
        let legacy_zip = make_zip_with_entries(
            &[
                ("channels/restored.json", b"{\"restored\":true}"),
                ("META-INF/trust-gateway-backup.json", &serde_json::to_vec(&legacy).unwrap()),
            ],
            zip::CompressionMethod::Deflated,
        );
        let key = [0x31; 32];
        let backup_path = backup_restore_dir.join("backup.tgwbak");
        fs::write(&backup_path, encryption::encrypt_backup(&key, &legacy_zip).unwrap()).unwrap();

        assert!(check_and_restore_backup_with_keys(
            &storage_root,
            &backup_restore_dir,
            &key,
            &[],
            "gateway.example.com"
        ));
        assert!(
            !storage_root
                .join("META-INF/trust-gateway-backup.json")
                .exists()
        );

        let zip_bytes = build_portable_zip(&storage_root, "gateway.example.com").unwrap();
        let manifest = manifest::read_optional_backup_manifest(&zip_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(manifest.product, "agent-gateway");
        fs::write(&backup_path, encryption::encrypt_backup(&key, &zip_bytes).unwrap()).unwrap();

        assert!(check_and_restore_backup_with_keys(
            &storage_root,
            &backup_restore_dir,
            &key,
            &[],
            "gateway.example.com"
        ));
        assert_eq!(fs::read(storage_root.join("channels/restored.json")).unwrap(), b"{\"restored\":true}");
        assert!(!backup_path.exists());
    }

    #[test]
    fn portable_zip_excludes_decrypted_stray_manifest_blob() {
        use crate::encryption::{EncryptionService, KeySource};

        let dir = TempDir::new().unwrap();
        let storage_root = dir.path().join("_storage");
        let meta_inf = storage_root.join("META-INF");
        fs::create_dir_all(&meta_inf).unwrap();
        let service = EncryptionService::new(KeySource::Raw { key: [5u8; 32] }).unwrap();
        let envelope = service
            .encrypt_string(r#"{"stray":true}"#.to_string())
            .unwrap();
        fs::write(meta_inf.join("trust-gateway-backup.json.enc"), envelope.as_bytes()).unwrap();
        fs::write(storage_root.join("meta.json"), r#"{"v":1}"#).unwrap();
        let backup_manifest = manifest::BackupManifest::new("gateway.example.com", false).unwrap();

        let zip_bytes = build_zip(&storage_root, true, Some(&service), Some(&backup_manifest)).unwrap();
        let names: Vec<String> = zip_entries(&zip_bytes)
            .into_iter()
            .map(|(name, _)| name)
            .collect();

        assert_eq!(names, vec![manifest::MANIFEST_PATH.to_string(), "meta.json".to_string()]);
    }

    #[test]
    fn extract_skips_manifest_paths_with_dot_segments() {
        let target = TempDir::new().unwrap();
        let zip_bytes = make_zip_with_entries(
            &[
                ("record.json", b"{}"),
                ("META-INF/./trust-gateway-backup.json", b"{}"),
                ("./META-INF/agent-gateway-backup.json", b"{}"),
            ],
            zip::CompressionMethod::Stored,
        );

        let count = extract_zip_bytes_to_dir(&zip_bytes, target.path()).unwrap();

        assert_eq!(count, 1);
        assert!(
            target
                .path()
                .join("record.json")
                .exists()
        );
        assert!(
            !target
                .path()
                .join("META-INF")
                .exists()
        );
    }

    #[test]
    fn extract_skips_both_manifest_paths() {
        let target = TempDir::new().unwrap();
        let zip_bytes = make_zip_with_entries(
            &[("record.json", b"{}"), ("META-INF/trust-gateway-backup.json", b"{}"), (manifest::MANIFEST_PATH, b"{}")],
            zip::CompressionMethod::Stored,
        );

        let count = extract_zip_bytes_to_dir(&zip_bytes, target.path()).unwrap();

        assert_eq!(count, 1);
        assert!(
            target
                .path()
                .join("record.json")
                .exists()
        );
        assert!(
            !target
                .path()
                .join("META-INF")
                .exists()
        );
    }

    #[test]
    fn portable_zip_manifest_validates_for_matching_domain() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let zip_bytes = build_portable_zip(&storage_root, "Gateway.Example.com.").unwrap();

        let manifest = manifest::validate_backup_manifest(&zip_bytes, "gateway.example.com").unwrap();

        assert_eq!(manifest.source_domain, "gateway.example.com");
        assert_eq!(manifest.product, "agent-gateway");
    }

    #[test]
    fn portable_zip_decrypts_whole_file_enc_to_plaintext_json() {
        use crate::encryption::{EncryptionService, KeySource};

        let dir = TempDir::new().unwrap();
        let storage_root = dir.path().join("_storage");
        let identity = storage_root.join("identity");
        fs::create_dir_all(&identity).unwrap();

        let service = EncryptionService::new(KeySource::Raw { key: [5u8; 32] }).unwrap();
        let plaintext = r#"{"private_key":"abc","did":"did:key:z6Mk"}"#;
        let envelope = service
            .encrypt_string(plaintext.to_string())
            .unwrap();
        fs::write(identity.join("x.json.enc"), envelope.as_bytes()).unwrap();
        fs::write(storage_root.join("meta.json"), r#"{"v":1}"#).unwrap();

        let zip_bytes = build_zip(&storage_root, true, Some(&service), None).expect("portable zip");
        let entries = zip_entries(&zip_bytes);
        let names: Vec<&str> = entries
            .iter()
            .map(|(n, _)| n.as_str())
            .collect();

        assert!(names.contains(&"identity/x.json"), "expected plaintext identity/x.json: {names:?}");
        assert!(
            !names
                .iter()
                .any(|n| n.ends_with(".json.enc")),
            "archive must contain no .json.enc entries: {names:?}"
        );
        for (_, body) in &entries {
            assert!(!body.starts_with(b"ENC["), "no archive entry may be an ENC[...] envelope");
        }
        let decrypted = entries
            .iter()
            .find(|(n, _)| n == "identity/x.json")
            .map(|(_, b)| b.clone())
            .unwrap();
        assert_eq!(decrypted, plaintext.as_bytes());
    }

    /// The update keys beside a `did:webvh` log are a whole-file secret, not a
    /// `.json` record. A portable backup taken under one encryption key, restored
    /// where that key is not, still lets the log take its next entry.
    #[tokio::test]
    async fn a_portable_restore_under_another_key_keeps_the_did_log_updatable() {
        use crate::encryption::{EncryptionService, KeySource};
        use crate::vta::control_key::ControlKey;

        let source = TempDir::new().unwrap();
        let storage_root = source.path().join("_storage");
        fs::create_dir_all(&storage_root).unwrap();
        let key = ControlKey::generate();
        let did = crate::vta::auth_did::ensure_auth_did(&storage_root, "gw.example", &key)
            .await
            .unwrap();
        let auth_dir = crate::vta::auth_did::auth_did_dir(&storage_root);
        let service = EncryptionService::new(KeySource::Raw { key: [5u8; 32] }).unwrap();
        let plaintext = fs::read_to_string(auth_dir.join("update_keys")).unwrap();
        let envelope = service
            .encrypt_string(plaintext)
            .unwrap();
        fs::write(auth_dir.join("update_keys.enc"), envelope).unwrap();
        fs::remove_file(auth_dir.join("update_keys")).unwrap();

        let zip_bytes = build_zip(&storage_root, true, Some(&service), None).expect("portable zip");
        assert!(
            zip_entries(&zip_bytes)
                .iter()
                .all(|(_, body)| !body.starts_with(b"ENC[")),
            "no archive entry may be an ENC[...] envelope"
        );

        let target = TempDir::new().unwrap();
        extract_zip_bytes_to_dir(&zip_bytes, target.path()).expect("restore");
        let restored_dir = crate::vta::auth_did::auth_did_dir(target.path());
        let next = ControlKey::generate_for(crate::config::vta::ControlKeyAlgorithm::MlDsa87);
        crate::vta::auth_did::introduce_key(&restored_dir, &did, &key, "key-2", &next)
            .await
            .expect("the restored log takes its next entry");
        let raw = crate::storage::did_artifacts::read_did_log_raw(&restored_dir)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(crate::vta::auth_did::declared_keys(&raw).len(), 2);
    }

    #[test]
    fn portable_zip_skips_raw_json_when_decryptable_enc_sibling_present() {
        use crate::encryption::{EncryptionService, KeySource};

        let dir = TempDir::new().unwrap();
        let storage_root = dir.path().join("_storage");
        let identity = storage_root.join("identity");
        fs::create_dir_all(&identity).unwrap();

        let service = EncryptionService::new(KeySource::Raw { key: [6u8; 32] }).unwrap();
        let canonical = r#"{"v":"from-enc"}"#;
        let envelope = service
            .encrypt_string(canonical.to_string())
            .unwrap();
        // Transient migration state: both the stale plaintext and the authoritative
        // encrypted record exist on disk.
        fs::write(identity.join("x.json"), r#"{"v":"stale-plaintext"}"#).unwrap();
        fs::write(identity.join("x.json.enc"), envelope.as_bytes()).unwrap();

        let zip_bytes = build_zip(&storage_root, true, Some(&service), None).expect("portable zip");
        let entries = zip_entries(&zip_bytes);
        let json_entries: Vec<&(String, Vec<u8>)> = entries
            .iter()
            .filter(|(n, _)| n == "identity/x.json")
            .collect();

        assert_eq!(json_entries.len(), 1, "exactly one identity/x.json entry: {entries:?}");
        assert_eq!(json_entries[0].1, canonical.as_bytes(), "decrypted record wins over stale plaintext");
    }

    #[test]
    fn portable_zip_keeps_plaintext_beside_an_enc_sibling_it_cannot_decrypt() {
        use crate::encryption::{EncryptionService, KeySource};

        let dir = TempDir::new().unwrap();
        let storage_root = dir.path().join("_storage");
        fs::create_dir_all(&storage_root).unwrap();
        let other_key = EncryptionService::new(KeySource::Raw { key: [8u8; 32] }).unwrap();
        let envelope = other_key
            .encrypt_string("seed-under-another-key".to_string())
            .unwrap();
        fs::write(storage_root.join("update_keys"), "readable-seed").unwrap();
        fs::write(storage_root.join("update_keys.enc"), envelope.as_bytes()).unwrap();

        let service = EncryptionService::new(KeySource::Raw { key: [7u8; 32] }).unwrap();
        let zip_bytes = build_zip(&storage_root, true, Some(&service), None).expect("portable zip");
        let entries = zip_entries(&zip_bytes);

        let plaintext = entries
            .iter()
            .find(|(n, _)| n == "update_keys")
            .unwrap_or_else(|| panic!("the readable plaintext is kept: {entries:?}"));
        assert_eq!(plaintext.1, b"readable-seed");
    }

    #[test]
    fn portable_zip_without_key_keeps_enc_blob_verbatim() {
        let dir = TempDir::new().unwrap();
        let storage_root = dir.path().join("_storage");
        fs::create_dir_all(&storage_root).unwrap();
        let blob = b"ENC[v1:not-decryptable-without-a-key]";
        fs::write(storage_root.join("x.json.enc"), blob).unwrap();

        // No decryption service available (policy B): keep the blob verbatim, never abort.
        let zip_bytes = build_zip(&storage_root, true, None, None).expect("portable zip");
        let entries = zip_entries(&zip_bytes);

        let kept = entries
            .iter()
            .find(|(n, _)| n == "x.json.enc");
        assert!(kept.is_some(), "undecryptable blob kept under its .json.enc name: {entries:?}");
        assert_eq!(kept.unwrap().1, blob.to_vec());
    }

    #[test]
    fn portable_zip_with_no_encrypted_files_matches_full_zip() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");

        let full = build_full_zip(&storage_root).expect("full zip");
        let portable = build_portable_zip(&storage_root, "gateway.example.com").expect("portable zip");
        let portable_entries: Vec<_> = zip_entries(&portable)
            .into_iter()
            .filter(|(name, _)| name != manifest::MANIFEST_PATH)
            .collect();

        assert_eq!(
            zip_entries(&full),
            portable_entries,
            "portable export content must match the verbatim archive when no values need normalization"
        );
    }

    // ── restore tests ────────────────────────────────────────────────────

    #[test]
    fn startup_rejects_manifestless_plaintext_without_mutating_storage() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let original = fs::read(storage_root.join("channels/ch1.json")).unwrap();
        let zip_bytes = build_full_zip(&storage_root).unwrap();
        fs::write(backup_restore_dir.join("backup.tgwbak"), zip_bytes).unwrap();

        let restored =
            check_and_restore_backup(&storage_root, &backup_restore_dir, &[0u8; 32], None, "gateway.example.com");

        assert!(!restored);
        assert_eq!(fs::read(storage_root.join("channels/ch1.json")).unwrap(), original);
    }

    #[test]
    fn startup_rejects_plaintext_even_with_valid_manifest() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let original = fs::read(storage_root.join("channels/ch1.json")).unwrap();
        let plaintext = build_portable_zip(&storage_root, "gateway.example.com").unwrap();
        fs::write(backup_restore_dir.join("backup.tgwbak"), plaintext).unwrap();

        let restored = check_and_restore_backup_with_keys(
            &storage_root,
            &backup_restore_dir,
            &[0x31; 32],
            &[],
            "gateway.example.com",
        );

        assert!(!restored);
        assert_eq!(fs::read(storage_root.join("channels/ch1.json")).unwrap(), original);
    }

    #[test]
    fn startup_rejects_mismatched_domain_without_mutating_storage() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let original = fs::read(storage_root.join("channels/ch1.json")).unwrap();
        let current = [0x31; 32];
        let zip_bytes = build_portable_zip(&storage_root, "source.example.com").unwrap();
        let encrypted = encryption::encrypt_backup(&current, &zip_bytes).unwrap();
        fs::write(backup_restore_dir.join("backup.tgwbak"), encrypted).unwrap();

        let restored =
            check_and_restore_backup_with_keys(&storage_root, &backup_restore_dir, &current, &[], "target.example.com");

        assert!(!restored);
        assert_eq!(fs::read(storage_root.join("channels/ch1.json")).unwrap(), original);
    }

    #[test]
    fn startup_restores_current_key_backup_for_matching_domain() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let current = [0x31; 32];
        let zip_bytes = build_portable_zip(&storage_root, "gateway.example.com").unwrap();
        let encrypted = encryption::encrypt_backup(&current, &zip_bytes).unwrap();
        fs::write(backup_restore_dir.join("backup.tgwbak"), encrypted).unwrap();

        let restored = check_and_restore_backup_with_keys(
            &storage_root,
            &backup_restore_dir,
            &current,
            &[],
            "gateway.example.com",
        );

        assert!(restored);
        assert!(
            storage_root
                .join("channels/ch1.json")
                .exists()
        );
    }

    #[test]
    fn staged_backup_prefers_current_over_legacy_filename() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path()
                .join(BACKUP_STAGING_FILENAME),
            b"new",
        )
        .unwrap();
        fs::write(
            dir.path()
                .join(LEGACY_BACKUP_STAGING_FILENAME),
            b"old",
        )
        .unwrap();
        assert_eq!(
            staged_backup_path(dir.path()),
            Some(
                dir.path()
                    .join(BACKUP_STAGING_FILENAME)
            )
        );
    }

    #[test]
    fn staged_backup_falls_back_to_legacy_filename() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(staged_backup_path(dir.path()), None);
        fs::write(
            dir.path()
                .join(LEGACY_BACKUP_STAGING_FILENAME),
            b"old",
        )
        .unwrap();
        assert_eq!(
            staged_backup_path(dir.path()),
            Some(
                dir.path()
                    .join(LEGACY_BACKUP_STAGING_FILENAME)
            )
        );
    }

    #[test]
    fn startup_restores_current_filename_backup_and_removes_it() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let current = [0x31; 32];
        let zip_bytes = build_portable_zip(&storage_root, "gateway.example.com").unwrap();
        let encrypted = encryption::encrypt_backup(&current, &zip_bytes).unwrap();
        fs::write(backup_restore_dir.join(BACKUP_STAGING_FILENAME), encrypted).unwrap();

        let restored = check_and_restore_backup_with_keys(
            &storage_root,
            &backup_restore_dir,
            &current,
            &[],
            "gateway.example.com",
        );

        assert!(restored);
        assert!(
            storage_root
                .join("channels/ch1.json")
                .exists()
        );
        assert!(
            !backup_restore_dir
                .join(BACKUP_STAGING_FILENAME)
                .exists(),
            "staged backup should be removed after a successful restore"
        );
    }

    #[test]
    fn startup_legacy_restore_rejects_invalid_target_domain() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let current = [0x31; 32];
        let legacy = [0x32; 32];
        let zip_bytes = build_full_zip(&storage_root).unwrap();
        let encrypted = encryption::encrypt_backup(&legacy, &zip_bytes).unwrap();
        fs::write(backup_restore_dir.join("backup.tgwbak"), encrypted).unwrap();

        let restored = check_and_restore_backup_with_keys(
            &storage_root,
            &backup_restore_dir,
            &current,
            &[legacy],
            "https://gateway.example.com",
        );

        assert!(!restored);
    }

    #[test]
    fn startup_accepts_explicitly_configured_encrypted_legacy_backup() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let current = [0x31; 32];
        let legacy = [0x32; 32];
        let zip_bytes = build_full_zip(&storage_root).unwrap();
        let encrypted = encryption::encrypt_backup(&legacy, &zip_bytes).unwrap();
        fs::write(backup_restore_dir.join("backup.tgwbak"), encrypted).unwrap();

        let restored = check_and_restore_backup_with_keys(
            &storage_root,
            &backup_restore_dir,
            &current,
            &[legacy],
            "gateway.example.com",
        );

        assert!(restored);
        assert!(
            storage_root
                .join("channels/ch1.json")
                .exists()
        );
    }

    #[test]
    fn restore_removes_pre_restore_snapshot_on_success() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();

        let key = [0x31; 32];
        let zip_bytes = build_portable_zip(&storage_root, "gateway.example.com").unwrap();
        let encrypted = encryption::encrypt_backup(&key, &zip_bytes).unwrap();
        let backup_zip_path = backup_restore_dir.join("backup.tgwbak");
        fs::write(&backup_zip_path, encrypted).unwrap();

        let restored = check_and_restore_backup(&storage_root, &backup_restore_dir, &key, None, "gateway.example.com");
        assert!(restored, "restore must succeed");

        // The pre-restore snapshot is a full copy of the previous _storage (secret
        // material) and must not linger after a successful restore.
        let local_backups = backup_restore_dir.join(LOCAL_BACKUPS_DIR);
        let archives: Vec<_> = fs::read_dir(&local_backups)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("storage-before-restore-")
            })
            .collect();

        assert_eq!(archives.len(), 0, "pre-restore snapshot must be removed after a successful restore");
    }

    #[test]
    fn failed_install_restores_the_pre_restore_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        let storage_root = directory
            .path()
            .join("_storage");
        std::fs::create_dir_all(&storage_root).unwrap();
        std::fs::write(storage_root.join("original.json"), b"original").unwrap();
        let snapshot_path = directory
            .path()
            .join("snapshot.zip");
        std::fs::write(&snapshot_path, build_full_zip(&storage_root).unwrap()).unwrap();

        let failure = install_staged_restore_with(&storage_root, true, &snapshot_path, || {
            clear_directory_contents(&storage_root)?;
            std::fs::write(storage_root.join("partial.json"), b"partial")?;
            anyhow::bail!("injected installation failure")
        })
        .unwrap_err();

        assert!(
            failure
                .rollback_error
                .is_none()
        );
        assert_eq!(std::fs::read(storage_root.join("original.json")).unwrap(), b"original");
        assert!(
            !storage_root
                .join("partial.json")
                .exists()
        );
    }

    #[test]
    fn restore_extracts_zip_contents() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();

        let key = [0x31; 32];
        let zip_bytes = build_portable_zip(&storage_root, "gateway.example.com").unwrap();
        let encrypted = encryption::encrypt_backup(&key, &zip_bytes).unwrap();
        let backup_zip_path = backup_restore_dir.join("backup.tgwbak");
        fs::write(&backup_zip_path, encrypted).unwrap();

        let restored = check_and_restore_backup(&storage_root, &backup_restore_dir, &key, None, "gateway.example.com");
        assert!(restored, "restore must succeed");

        // backup.tgwbak must have been removed
        assert!(!backup_zip_path.exists(), "backup.tgwbak should be removed after restore");

        // _storage must exist again (it was deleted then re-created from the zip)
        assert!(storage_root.is_dir(), "_storage must be recreated");
    }

    #[test]
    fn restore_structure_matches_original() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();

        // Snapshot original file contents before restore
        let orig_ch1 = fs::read_to_string(storage_root.join("channels/ch1.json")).unwrap();
        let orig_deep = fs::read_to_string(storage_root.join("channels/sub/deep.txt")).unwrap();
        let orig_m = fs::read_to_string(storage_root.join("metrics/m.json")).unwrap();

        let key = [0x31; 32];
        let zip_bytes = build_portable_zip(&storage_root, "gateway.example.com").unwrap();
        let encrypted = encryption::encrypt_backup(&key, &zip_bytes).unwrap();
        fs::write(backup_restore_dir.join("backup.tgwbak"), encrypted).unwrap();

        let restored = check_and_restore_backup(&storage_root, &backup_restore_dir, &key, None, "gateway.example.com");
        assert!(restored, "restore must succeed");

        // Verify every file exists with identical content
        assert_eq!(
            fs::read_to_string(storage_root.join("channels/ch1.json")).unwrap(),
            orig_ch1,
            "channels/ch1.json content must match"
        );
        assert_eq!(
            fs::read_to_string(storage_root.join("channels/sub/deep.txt")).unwrap(),
            orig_deep,
            "channels/sub/deep.txt content must match"
        );
        assert_eq!(
            fs::read_to_string(storage_root.join("metrics/m.json")).unwrap(),
            orig_m,
            "metrics/m.json content must match"
        );

        // Verify no unexpected top-level dirs leaked in
        let restored_dirs: Vec<String> = fs::read_dir(&storage_root)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| {
                e.file_name()
                    .to_string_lossy()
                    .to_string()
            })
            .collect();

        assert!(restored_dirs.contains(&"channels".to_string()));
        assert!(restored_dirs.contains(&"metrics".to_string()));
        assert_eq!(restored_dirs.len(), 2, "only channels and metrics expected at top level");
    }

    // ── path-traversal security tests ────────────────────────────────────

    fn make_zip_with_entries(
        entries: &[(&str, &[u8])],
        compression_method: zip::CompressionMethod,
    ) -> Vec<u8> {
        use std::io::{Cursor, Write};
        use zip::write::{FileOptions, SimpleFileOptions, ZipWriter};

        let cursor = Cursor::new(Vec::new());
        let mut zip = ZipWriter::new(cursor);
        let options: SimpleFileOptions = FileOptions::default().compression_method(compression_method);
        for (entry_name, content) in entries {
            zip.start_file(*entry_name, options)
                .unwrap();
            zip.write_all(content)
                .unwrap();
        }
        zip.finish()
            .unwrap()
            .into_inner()
    }

    fn make_zip_with_entry(
        entry_name: &str,
        content: &[u8],
    ) -> Vec<u8> {
        make_zip_with_entries(&[(entry_name, content)], zip::CompressionMethod::Stored)
    }

    fn corrupt_first_entry_payload(mut zip_bytes: Vec<u8>) -> Vec<u8> {
        let name_len = u16::from_le_bytes([zip_bytes[26], zip_bytes[27]]) as usize;
        let extra_len = u16::from_le_bytes([zip_bytes[28], zip_bytes[29]]) as usize;
        let compressed_size = u32::from_le_bytes([zip_bytes[18], zip_bytes[19], zip_bytes[20], zip_bytes[21]]) as usize;
        let data_start = 30 + name_len + extra_len;
        zip_bytes[data_start + compressed_size / 2] ^= 0xff;
        zip_bytes
    }

    fn test_archive_limits() -> ArchiveLimits {
        ArchiveLimits {
            max_entries: 10,
            max_entry_uncompressed_bytes: 1024,
            max_total_uncompressed_bytes: 4096,
            max_compression_ratio: 1000,
            max_manifest_bytes: 1024,
        }
    }

    #[test]
    fn zip_validation_enforces_entry_and_expansion_limits() {
        let two_entries = make_zip_with_entries(&[("one", b"1"), ("two", b"2")], zip::CompressionMethod::Stored);
        for limits in [
            ArchiveLimits {
                max_entries: 1,
                ..test_archive_limits()
            },
            ArchiveLimits {
                max_total_uncompressed_bytes: 1,
                ..test_archive_limits()
            },
        ] {
            assert!(validate_zip_entries_with_limits(&two_entries, limits).is_err());
        }

        let oversized_entry = make_zip_with_entry("large", b"1234");
        assert!(
            validate_zip_entries_with_limits(
                &oversized_entry,
                ArchiveLimits {
                    max_entry_uncompressed_bytes: 3,
                    ..test_archive_limits()
                },
            )
            .is_err()
        );

        for manifest_name in
            [manifest::MANIFEST_PATH, "META-INF/trust-gateway-backup.json", "META-INF/./trust-gateway-backup.json"]
        {
            let manifest = make_zip_with_entry(manifest_name, b"1234");
            assert!(
                validate_zip_entries_with_limits(
                    &manifest,
                    ArchiveLimits {
                        max_manifest_bytes: 3,
                        ..test_archive_limits()
                    },
                )
                .is_err(),
                "{manifest_name} must respect the manifest size limit"
            );
        }
        let other = make_zip_with_entry("META-INF/other.json", b"1234");
        assert!(
            validate_zip_entries_with_limits(
                &other,
                ArchiveLimits {
                    max_manifest_bytes: 3,
                    ..test_archive_limits()
                },
            )
            .is_ok()
        );

        let compressible = make_zip_with_entries(&[("compressed", &vec![0; 1024])], zip::CompressionMethod::Deflated);
        assert!(
            validate_zip_entries_with_limits(
                &compressible,
                ArchiveLimits {
                    max_compression_ratio: 2,
                    ..test_archive_limits()
                },
            )
            .is_err()
        );
    }

    #[test]
    fn zip_validation_rejects_corrupt_payload_and_path_collisions() {
        let compressed = make_zip_with_entries(&[("payload", &vec![b'x'; 4096])], zip::CompressionMethod::Deflated);
        assert!(validate_zip_entries(&corrupt_first_entry_payload(compressed)).is_err());

        let duplicate = make_zip_with_entries(&[("same", b"one"), ("./same", b"two")], zip::CompressionMethod::Stored);
        assert!(validate_zip_entries(&duplicate).is_err());

        let collision =
            make_zip_with_entries(&[("parent", b"file"), ("parent/child", b"child")], zip::CompressionMethod::Stored);
        assert!(validate_zip_entries(&collision).is_err());
    }

    #[test]
    fn startup_rejects_unsafe_zip_path_before_mutating_storage() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let original = fs::read(storage_root.join("channels/ch1.json")).unwrap();
        let key = [0x31; 32];
        let unsafe_zip = make_zip_with_entry("../outside.json", b"{}");
        let backup = manifest::add_backup_manifest(&unsafe_zip, "gateway.example.com", false).unwrap();
        let encrypted = encryption::encrypt_backup(&key, &backup).unwrap();
        fs::write(backup_restore_dir.join("backup.tgwbak"), encrypted).unwrap();

        let restored =
            check_and_restore_backup_with_keys(&storage_root, &backup_restore_dir, &key, &[], "gateway.example.com");

        assert!(!restored);
        assert_eq!(fs::read(storage_root.join("channels/ch1.json")).unwrap(), original);
        assert!(
            !dir.path()
                .join("outside.json")
                .exists()
        );
    }

    #[test]
    fn startup_rejects_corrupt_compressed_payload_without_mutating_storage() {
        let dir = create_test_storage();
        let storage_root = dir.path().join("_storage");
        let backup_restore_dir = dir
            .path()
            .join("_backup_restore");
        fs::create_dir_all(&backup_restore_dir).unwrap();
        let original = fs::read(storage_root.join("channels/ch1.json")).unwrap();
        let zip_bytes = make_zip_with_entries(
            &[("channels/replacement.json", &vec![b'x'; 4096])],
            zip::CompressionMethod::Deflated,
        );
        let corrupted = corrupt_first_entry_payload(zip_bytes);
        let with_manifest = manifest::add_backup_manifest(&corrupted, "gateway.example.com", false).unwrap();
        let encrypted = encryption::encrypt_backup(&[0x31; 32], &with_manifest).unwrap();
        fs::write(backup_restore_dir.join("backup.tgwbak"), encrypted).unwrap();

        let restored = check_and_restore_backup_with_keys(
            &storage_root,
            &backup_restore_dir,
            &[0x31; 32],
            &[],
            "gateway.example.com",
        );

        assert!(!restored);
        assert_eq!(fs::read(storage_root.join("channels/ch1.json")).unwrap(), original);
        assert!(
            !storage_root
                .join("channels/replacement.json")
                .exists()
        );
    }

    #[test]
    fn validated_entry_path_rejects_absolute_paths() {
        let cases = ["/etc/evil.conf", "/home/user/.ssh/authorized_keys", "/tmp/pwned"];
        for name in &cases {
            let result = validated_entry_path(name);
            assert!(result.is_err(), "should reject absolute path: {name}");
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("absolute"),
                "error for {name} should mention 'absolute'"
            );
        }
    }

    #[test]
    fn validated_entry_path_rejects_dot_dot_traversal() {
        let cases = ["../../../etc/passwd", "foo/../../bar", "a/../../../outside"];
        for name in &cases {
            let result = validated_entry_path(name);
            assert!(result.is_err(), "should reject '..' traversal: {name}");
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("traversal"),
                "error for {name} should mention 'traversal'"
            );
        }
    }

    #[test]
    fn validated_entry_path_accepts_safe_names() {
        let cases = ["channels/ch1.json", "subdir/nested/file.txt", "root-file.json", "./current-dir-file.txt"];
        for name in &cases {
            let result = validated_entry_path(name);
            assert!(result.is_ok(), "should accept safe name: {name}");
        }
    }

    #[test]
    fn extract_rejects_dot_dot_traversal() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("output");
        fs::create_dir_all(&target).unwrap();

        let zip_bytes = make_zip_with_entry("../../../etc/passwd", b"malicious");

        let result = extract_zip_bytes_to_dir(&zip_bytes, &target);
        assert!(result.is_err(), ".. traversal entry must be rejected");
    }

    #[test]
    fn extract_accepts_safe_relative_paths() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("output");
        fs::create_dir_all(&target).unwrap();

        let zip_bytes = make_zip_with_entry("subdir/safe.txt", b"ok");

        let count = extract_zip_bytes_to_dir(&zip_bytes, &target).expect("safe path must succeed");
        assert_eq!(count, 1);
        assert_eq!(fs::read_to_string(target.join("subdir/safe.txt")).unwrap(), "ok");
    }
}
