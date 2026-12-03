//! RBAC configuration loader for rbac.json
//!
//! This module handles loading RBAC (Role-Based Access Control) configuration
//! from the rbac.json file.

use anyhow::{Context, Result};
use std::path::Path;

/// Load RBAC configuration from file
pub fn load_rbac_config<P: AsRef<Path>>(path: P) -> Result<crate::rbac::RbacConfig> {
    let path = path.as_ref();
    let content =
        std::fs::read_to_string(path).with_context(|| format!("Failed to read RBAC config from {}", path.display()))?;

    let config: crate::rbac::RbacConfig = serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse RBAC config from {}", path.display()))?;

    refuse_unknown_roles(&config).with_context(|| format!("Invalid RBAC config {}", path.display()))?;

    Ok(config)
}

/// Refuse a permission whose role is not exactly `administrator`, `poweruser` or `user`.
/// Only `rbac.json` is held to this: the `[rbac]` section embedded in the bootstrap
/// configuration is not read for permissions.
fn refuse_unknown_roles(config: &crate::rbac::RbacConfig) -> Result<()> {
    let mut unknown: Vec<_> = config
        .permissions
        .iter()
        .filter(|(_, role)| crate::auth::types::UserRole::from_config_name(role).is_none())
        .map(|(feature, role)| format!("{feature:?} names unknown role {role:?}"))
        .collect();
    unknown.sort();
    if unknown.is_empty() {
        return Ok(());
    }
    anyhow::bail!("{} (expected administrator, poweruser or user, in lower case)", unknown.join(", "))
}

/// Load `rbac.json`, running on the built-in defaults only when the file does not exist.
/// A file that exists but cannot be read or parsed is an error, so a mistake in it never
/// silently replaces the operator's permissions with the defaults.
pub fn load_rbac_config_or_default<P: AsRef<Path>>(path: P) -> Result<crate::rbac::RbacConfig> {
    let path = path.as_ref();
    match std::fs::symlink_metadata(path) {
        Ok(_) => load_rbac_config(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::warn!("RBAC config {} not found, using the built-in default permissions", path.display());
            Ok(crate::rbac::RbacConfig::default())
        }
        Err(e) => Err(e).with_context(|| format!("Failed to check RBAC config {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_rbac_file_runs_on_the_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let config = load_rbac_config_or_default(dir.path().join("rbac.json")).unwrap();
        assert!(!config.has_permission(&crate::auth::types::UserRole::User, &crate::rbac::Feature::UsersEdit));
    }

    #[test]
    fn an_rbac_file_naming_an_unknown_role_is_an_error_naming_the_permission() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rbac.json");
        std::fs::write(&path, r#"{"permissions": {"users.edit": "Administrator"}}"#).unwrap();
        let err = format!("{:#}", load_rbac_config_or_default(&path).unwrap_err());
        assert!(err.contains(r#""users.edit" names unknown role "Administrator""#), "{err}");
    }

    #[test]
    fn an_embedded_rbac_section_with_a_mis_cased_role_still_parses_and_grants_nothing() {
        let config: crate::rbac::RbacConfig =
            serde_json::from_str(r#"{"permissions": {"users.edit": "Administrator"}}"#).unwrap();
        assert!(!config.has_permission(&crate::auth::types::UserRole::Administrator, &crate::rbac::Feature::UsersEdit));
    }

    #[cfg(unix)]
    #[test]
    fn an_rbac_file_in_a_directory_that_cannot_be_searched_is_an_error_not_a_missing_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("rbac.json"), r#"{"permissions": {}}"#).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let rbac_path = locked.join("rbac.json");
        let locked_out = std::fs::symlink_metadata(&rbac_path).is_err();
        let result = load_rbac_config_or_default(&rbac_path);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if !locked_out {
            return;
        }
        assert!(result.is_err(), "an unreadable rbac.json must not fall back to the defaults");
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_rbac_symlink_is_an_error_not_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("rbac.json");
        std::os::unix::fs::symlink(dir.path().join("gone.json"), &link).unwrap();
        assert!(load_rbac_config_or_default(&link).is_err());
    }

    #[test]
    fn a_role_with_control_characters_is_escaped_in_the_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rbac.json");
        std::fs::write(&path, r#"{"permissions": {"users.edit": "root\nERROR forged line"}}"#).unwrap();
        let err = format!("{:#}", load_rbac_config_or_default(&path).unwrap_err());
        assert!(!err.contains('\n'), "{err}");
        assert!(err.contains(r"root\nERROR forged line"), "{err}");
    }

    #[test]
    fn an_rbac_file_that_is_not_json_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rbac.json");
        std::fs::write(&path, "{not json").unwrap();
        assert!(load_rbac_config_or_default(&path).is_err());
    }

    #[test]
    fn test_parse_rbac_config() {
        let json = r#"{
            "permissions": {
                "users.view": "administrator",
                "users.edit": "administrator",
                "gateways.edit": "poweruser"
            }
        }"#;

        let config: crate::rbac::RbacConfig = serde_json::from_str(json).unwrap();
        assert!(config.permissions.len() >= 3);
        assert_eq!(
            config
                .permissions
                .get("users.view"),
            Some(&"administrator".to_string())
        );
        assert_eq!(
            config
                .permissions
                .get("gateways.edit"),
            Some(&"poweruser".to_string())
        );
    }
}
