use anyhow::{Context, Result};
use reqwest::Client;
use serde::Deserialize;
use std::path::Path;
use tracing::{info, warn};

use crate::auth::auth_config::GraphApiConfig;
use crate::delegation_vault::oauth::token_error_code;

/// OAuth token response from Azure AD
#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[allow(dead_code)]
    expires_in: u64,
}

/// Microsoft Graph API client
pub struct GraphApiClient {
    config: GraphApiConfig,
    client: Client,
}

/// How long one call to Microsoft Graph, the token request or the photo, may take. The avatar is
/// fetched before a SAML sign-in answers the browser, so a provider that hangs must not hold the
/// answer back for longer.
const GRAPH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(crate::http_client::EXTERNAL_TIMEOUT_SECS);

impl GraphApiClient {
    /// A client whose every call gives up after [`GRAPH_TIMEOUT`].
    pub fn new(config: GraphApiConfig) -> Result<Self> {
        let client = Client::builder()
            .timeout(GRAPH_TIMEOUT)
            .build()
            .context("Failed to build the Microsoft Graph HTTP client")?;
        Ok(Self { config, client })
    }

    /// Get an access token for Microsoft Graph API using client credentials flow
    async fn get_access_token(&self) -> Result<String> {
        let token_url = format!("https://login.microsoftonline.com/{}/oauth2/v2.0/token", self.config.tenant_id);

        let params = [
            ("client_id", self.config.client_id.as_str()),
            (
                "client_secret",
                self.config
                    .client_secret
                    .as_str(),
            ),
            ("scope", "https://graph.microsoft.com/.default"),
            ("grant_type", "client_credentials"),
        ];

        let response = self
            .client
            .post(&token_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(
                params
                    .iter()
                    .map(|(k, v)| format!("{}={}", k, v))
                    .collect::<Vec<_>>()
                    .join("&"),
            )
            .send()
            .await
            .context("Failed to request access token")?;

        if !response.status().is_success() {
            let status = response.status();
            let error_code = token_error_code(
                &response
                    .text()
                    .await
                    .unwrap_or_default(),
            );
            warn!("Token request failed - Status: {}, OAuth error: {}", status, error_code);
            anyhow::bail!("Token request failed with status {}: {}", status, error_code);
        }

        let token_response: TokenResponse = response
            .json()
            .await
            .context("Failed to parse token response")?;

        Ok(token_response.access_token)
    }

    /// Fetch user avatar from Microsoft Graph API
    /// Returns the avatar as bytes if found, None if user has no avatar
    pub async fn fetch_user_avatar(
        &self,
        user_email: &str,
    ) -> Result<Option<Vec<u8>>> {
        // Get access token
        let access_token = self
            .get_access_token()
            .await
            .context("Failed to get access token")?;

        // Fetch user's photo
        let photo_url = format!("https://graph.microsoft.com/v1.0/users/{}/photo/$value", user_email);

        info!("Fetching avatar from Microsoft Graph");

        let response = self
            .client
            .get(&photo_url)
            .bearer_auth(&access_token)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("Failed to fetch user photo")?;

        match response.status().as_u16() {
            200 => {
                // Success - user has a photo
                let bytes = response
                    .bytes()
                    .await
                    .map_err(reqwest::Error::without_url)
                    .context("Failed to read photo bytes")?;
                info!("Successfully fetched avatar: {} bytes", bytes.len());
                Ok(Some(bytes.to_vec()))
            }
            404 => {
                // User doesn't have a photo
                info!("User has no avatar in Azure AD");
                Ok(None)
            }
            status => {
                warn!("Failed to fetch avatar: HTTP {}", status);
                Ok(None)
            }
        }
    }

    /// Save avatar to filesystem
    pub async fn save_avatar(
        avatar_bytes: &[u8],
        user_id: &str,
        storage_path: &str,
    ) -> Result<String> {
        use tokio::fs;

        let extension = crate::auth::avatar::image_extension(avatar_bytes)
            .context("the profile photo is not a PNG, JPEG, GIF or WebP image")?;

        // Create avatars directory if it doesn't exist
        fs::create_dir_all(storage_path)
            .await
            .context("Failed to create avatars directory")?;

        let filename = format!("{}.{}", user_id, extension);
        let file_path = Path::new(storage_path).join(&filename);

        // Write avatar to disk
        fs::write(&file_path, avatar_bytes)
            .await
            .context("Failed to write avatar file")?;

        info!("Saved avatar to: {}", file_path.display());

        Ok(filename)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_profile_photo_is_saved_only_as_the_image_it_is() {
        let dir = tempfile::tempdir().expect("tempdir");
        let avatars = dir.path().join("avatars");
        let avatars_path = avatars
            .to_str()
            .expect("utf-8 path");

        let saved = GraphApiClient::save_avatar(b"\xff\xd8\xff\xe0\0\x10JFIF", "user-1", avatars_path)
            .await
            .expect("a JPEG photo is saved");
        assert_eq!(saved, "user-1.jpg");

        for photo in [&b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>"[..], &b"BM\x36\0\0\0\0\0\0\0"[..], &b""[..]] {
            assert!(
                GraphApiClient::save_avatar(photo, "user-2", avatars_path)
                    .await
                    .is_err(),
                "{photo:?}"
            );
        }
        let stored: Vec<_> = std::fs::read_dir(&avatars)
            .expect("avatars")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
            })
            .collect();
        assert_eq!(stored, ["user-1.jpg"]);
    }
}
