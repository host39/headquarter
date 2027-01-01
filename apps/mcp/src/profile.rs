//! The signed-in account on this machine: the server, the session token, and whether the AI
//! client may only read.
//!
//! It lives in `headquarter-mcp/<profile>.json` in the person's configuration folder, readable by
//! their user only (mode 0600 in a 0700 folder on Unix), like the session files of other command
//! line clients. It holds no password: only the session, which `logout` ends on the server.
//!
//! A host that starts the server with nothing but environment variables (Copilot's stdio tool
//! servers) passes the profile in `HEADQUARTER_MCP_SERVER`, `HEADQUARTER_MCP_TOKEN` and
//! `HEADQUARTER_MCP_READ_ONLY` instead ([`Store::environment`]).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{McpError, McpResult};

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    /// The API's base URL.
    pub server: String,
    /// The RSAuth bearer.
    pub token: String,
    /// Only the tools that never change anything are listed and run.
    #[serde(default)]
    pub read_only: bool,
    /// Which upstream endpoint can end the credential. Older profiles hold sessions.
    #[serde(default)]
    pub delegated: bool,
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Profile")
            .field("server", &self.server)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// Whether `HEADQUARTER_MCP_READ_ONLY` asks for read only.
pub fn read_only_environment() -> McpResult<bool> {
    match std::env::var("HEADQUARTER_MCP_READ_ONLY").as_deref() {
        Ok("true") => Ok(true),
        Ok("false") | Err(_) => Ok(false),
        Ok(other) => Err(McpError::Usage(format!(
            "HEADQUARTER_MCP_READ_ONLY must be 'true' or 'false', not '{other}'."
        ))),
    }
}

/// Where one profile is kept.
pub enum Store {
    File(PathBuf),
    /// Given by the environment; never written.
    Environment {
        server: String,
        token: String,
        read_only: bool,
    },
}

impl Store {
    /// The store of profile `name` (`default` unless `--profile` says otherwise).
    pub fn open(name: &str) -> McpResult<Self> {
        if name.is_empty()
            || !name
                .chars()
                .all(|letter| letter.is_ascii_alphanumeric() || letter == '-' || letter == '_')
        {
            return Err(McpError::Usage(
                "A profile name uses letters, digits, '-' and '_' only.".into(),
            ));
        }
        let folder = dirs::config_dir()
            .ok_or_else(|| McpError::Store("no configuration folder".into()))?
            .join("headquarter-mcp");
        Ok(Self::File(folder.join(format!("{name}.json"))))
    }

    /// The profile in `HEADQUARTER_MCP_SERVER` and `HEADQUARTER_MCP_TOKEN` (with
    /// `HEADQUARTER_MCP_READ_ONLY=true` for read only), when both are set.
    pub fn environment() -> McpResult<Option<Self>> {
        let (Ok(server), Ok(token)) = (
            std::env::var("HEADQUARTER_MCP_SERVER"),
            std::env::var("HEADQUARTER_MCP_TOKEN"),
        ) else {
            return Ok(None);
        };
        let read_only = read_only_environment()?;
        Ok(Some(Self::Environment {
            server,
            token,
            read_only,
        }))
    }

    pub fn load(&self) -> McpResult<Option<Profile>> {
        let path = match self {
            Self::File(path) => path,
            Self::Environment {
                server,
                token,
                read_only,
            } => {
                return Ok(Some(Profile {
                    server: server.clone(),
                    token: token.clone(),
                    read_only: *read_only,
                    delegated: *read_only,
                }));
            }
        };
        let mut text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(McpError::Store(error.to_string())),
        };
        let profile = serde_json::from_str(&text)
            .map_err(|_| McpError::Store("the saved profile is damaged".into()));
        text.zeroize();
        profile.map(Some)
    }

    pub fn save(&self, profile: &Profile) -> McpResult<()> {
        let mut text = serde_json::to_string(profile)
            .map_err(|error| McpError::Internal(error.to_string()))?;
        let result = match self {
            Self::File(path) => write_private(path, &text),
            Self::Environment { .. } => Err(fixed()),
        };
        text.zeroize();
        result
    }

    /// Removes the profile; a missing one is fine.
    pub fn remove(&self) -> McpResult<()> {
        let Self::File(path) = self else {
            return Err(fixed());
        };
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(McpError::Store(error.to_string())),
        }
    }
}

fn fixed() -> McpError {
    McpError::Usage(
        "The profile comes from HEADQUARTER_MCP_SERVER and HEADQUARTER_MCP_TOKEN; change those instead."
            .into(),
    )
}

/// Writes `text` to `path` readable by the owner only, through a new temporary file of its own,
/// so a crash never leaves half a profile and a file planted at the temporary name is never
/// followed.
fn write_private(path: &Path, text: &str) -> McpResult<()> {
    use std::io::Write;

    let failed = |error: std::io::Error| McpError::Store(error.to_string());
    if let Some(folder) = path.parent() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(folder).map_err(failed)?;
    }
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|error| McpError::Store(error.to_string()))?;
    let suffix: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
    let temporary = path.with_extension(format!("{suffix}.tmp"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options.open(&temporary).and_then(|mut file| {
        file.write_all(text.as_bytes())?;
        file.sync_all()
    });
    if let Err(error) = written.and_then(|()| std::fs::rename(&temporary, path)) {
        let _ = std::fs::remove_file(&temporary);
        return Err(failed(error));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_the_token() {
        let profile = Profile {
            server: "https://example.com/".into(),
            token: "secret-token".into(),
            read_only: false,
            delegated: false,
        };
        assert!(!format!("{profile:?}").contains("secret-token"));
    }

    #[test]
    fn names_are_plain() {
        assert!(Store::open("work-2").is_ok());
        assert!(Store::open("../etc").is_err());
        assert!(Store::open("").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;

        let folder = std::env::temp_dir().join(format!("headquarter-mcp-{}", std::process::id()));
        let path = folder.join("default.json");
        let store = Store::File(path.clone());
        let profile = Profile {
            server: "https://example.com/".into(),
            token: "token".into(),
            read_only: true,
            delegated: true,
        };
        store.save(&profile).expect("save");
        let mode = std::fs::metadata(&path).expect("file").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let loaded = store.load().expect("load").expect("profile");
        assert_eq!(loaded.token, "token");
        assert!(loaded.read_only);
        store.remove().expect("remove");
        assert!(store.load().expect("load").is_none());
        let _ = std::fs::remove_dir_all(folder);
    }
}
