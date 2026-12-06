//! Copyright (C) 2026 Gaultier HUBERT
//! SPDX-License-Identifier: GPL-3.0-or-later

//! In-process host bridge for embedded lampads (Android APK).
//!
//! Desktop agents talk to GUI helpers over local IPC. Embedded agents (the
//! Android app) instead run the core inside the host application process and
//! register a [`HostBridge`] at startup. The core then routes:
//!
//! - `desktop.*` helper methods to `desktop.<method>` bridge calls (no helper);
//! - `android.*` commands to bridge calls of the same name;
//! - package installs, reboot and privileged shell execution to `host.*` calls.
//!
//! The bridge contract is intentionally stringly-typed (method name + JSON
//! params + optional binary payload) so the host side can be implemented over
//! JNI without sharing Rust types.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{Arc, OnceLock};
use thiserror::Error;

/// Bridge method returning [`HostCapabilities`].
pub const METHOD_CAPABILITIES: &str = "host.capabilities";
/// Bridge method installing a verified package file (`{"path": "..."}`).
pub const METHOD_PACKAGE_INSTALL: &str = "host.package.install";
/// Bridge method rebooting the device (`{}`).
pub const METHOD_REBOOT: &str = "host.reboot";
/// Bridge method running argv with elevated privileges without `su` on PATH
/// (e.g. through Shizuku). Params: `{"argv": [...], "cwd": "...", "env": {...},
/// "timeout_secs": n}`. Result: `{"stdout": "...", "stderr": "...", "exit_code": n}`.
pub const METHOD_PRIVILEGED_EXEC: &str = "host.shell.privileged";

/// Prefix for desktop helper methods routed through the bridge.
pub const DESKTOP_METHOD_PREFIX: &str = "desktop.";
/// Prefix for Android-specific commands routed through the bridge.
pub const ANDROID_COMMAND_PREFIX: &str = "android.";

/// Successful bridge call result.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BridgeResponse {
    pub result: Value,
    /// Optional binary payload (PNG/JPEG frames, clipboard images, files).
    pub payload: Vec<u8>,
}

impl BridgeResponse {
    pub fn json(result: Value) -> Self {
        Self {
            result,
            payload: Vec::new(),
        }
    }
}

/// Bridge call failure reported by the host.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum BridgeError {
    /// The host does not implement the method (or a prerequisite is missing).
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// The host rejected or failed the call; `code` mirrors helper IPC codes
    /// (`no_active_gui_session`, `display_unsupported`, `permission_denied`, ...).
    #[error("{code}: {message}")]
    Failed { code: String, message: String },
}

impl BridgeError {
    pub fn failed(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Failed {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Self::Unsupported(_) => "unsupported",
            Self::Failed { code, .. } => code,
        }
    }
}

/// Privileges and integrations the host currently has.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostCapabilities {
    /// Platform label used for `display:*` tags (e.g. `android`).
    pub display_backend: String,
    /// Screen capture and input injection are usable right now.
    pub gui_ready: bool,
    /// A working `su` binary grants root.
    pub root: bool,
    /// Shizuku is running and permission was granted.
    pub shizuku: bool,
    /// The app is the device owner (Android Enterprise).
    pub device_owner: bool,
    /// Executable used to elevate argv when `root` is true (default `su`).
    pub su_path: Option<String>,
}

impl HostCapabilities {
    /// Namespaced machine tags describing these capabilities.
    pub fn tags(&self) -> Vec<String> {
        let mut tags = Vec::new();
        if self.root {
            tags.push("android:root".to_string());
        }
        if self.shizuku {
            tags.push("android:shizuku".to_string());
        }
        if self.device_owner {
            tags.push("android:device-owner".to_string());
        }
        tags
    }

    /// True when elevated shell execution is available (root or Shizuku).
    pub fn privileged_exec(&self) -> bool {
        self.root || self.shizuku
    }
}

/// Host-side implementation registered by embedding applications.
///
/// Calls are blocking; async callers go through [`call_async`], which moves
/// the call onto the blocking thread pool.
pub trait HostBridge: Send + Sync {
    fn call(&self, method: &str, params: &Value, payload: &[u8])
        -> Result<BridgeResponse, BridgeError>;
}

static BRIDGE: OnceLock<Arc<dyn HostBridge>> = OnceLock::new();

/// Register the process-wide host bridge. Returns `false` when one is already set.
pub fn install(bridge: Arc<dyn HostBridge>) -> bool {
    BRIDGE.set(bridge).is_ok()
}

/// The registered host bridge, if any.
pub fn get() -> Option<Arc<dyn HostBridge>> {
    BRIDGE.get().cloned()
}

/// True when the agent runs embedded inside a host application.
pub fn is_installed() -> bool {
    BRIDGE.get().is_some()
}

/// Blocking call on the registered bridge.
pub fn call(method: &str, params: &Value, payload: &[u8]) -> Result<BridgeResponse, BridgeError> {
    let bridge = get().ok_or_else(|| BridgeError::Unsupported("no host bridge".into()))?;
    bridge.call(method, params, payload)
}

/// Async wrapper that runs the bridge call on the blocking pool.
pub async fn call_async(
    method: &str,
    params: Value,
    payload: Vec<u8>,
) -> Result<BridgeResponse, BridgeError> {
    let bridge = get().ok_or_else(|| BridgeError::Unsupported("no host bridge".into()))?;
    let method = method.to_string();
    match tokio::task::spawn_blocking(move || bridge.call(&method, &params, &payload)).await {
        Ok(result) => result,
        Err(error) => Err(BridgeError::failed("bridge_panic", error.to_string())),
    }
}

/// Current host capabilities (default/empty when no bridge or on error).
pub fn capabilities() -> HostCapabilities {
    match call(METHOD_CAPABILITIES, &Value::Object(Default::default()), &[]) {
        Ok(response) => serde_json::from_value(response.result).unwrap_or_default(),
        Err(_) => HostCapabilities::default(),
    }
}

/// Build argv that runs `program_argv` as root through `su -c`.
pub fn su_argv(su_path: &str, program_argv: &[String]) -> Vec<String> {
    let script = program_argv
        .iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ");
    vec![su_path.to_string(), "-c".to_string(), script]
}

fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:,@%+".contains(c))
    {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn capability_tags_reflect_privileges() {
        let caps = HostCapabilities {
            root: true,
            shizuku: false,
            device_owner: true,
            ..Default::default()
        };
        assert_eq!(caps.tags(), vec!["android:root", "android:device-owner"]);
        assert!(caps.privileged_exec());
        assert!(!HostCapabilities::default().privileged_exec());
    }

    #[test]
    fn capabilities_deserialize_with_defaults() {
        let caps: HostCapabilities =
            serde_json::from_value(json!({"shizuku": true, "display_backend": "android"}))
                .unwrap();
        assert!(caps.shizuku);
        assert!(!caps.root);
        assert_eq!(caps.display_backend, "android");
        assert_eq!(caps.su_path, None);
    }

    #[test]
    fn su_argv_quotes_arguments() {
        let argv = su_argv(
            "su",
            &["ls".into(), "-la".into(), "/data/local/tmp/it's here".into()],
        );
        assert_eq!(argv[0], "su");
        assert_eq!(argv[1], "-c");
        assert_eq!(argv[2], "ls -la '/data/local/tmp/it'\\''s here'");
    }

    #[test]
    fn su_argv_quotes_empty_and_metacharacters() {
        let argv = su_argv("/system/bin/su", &["echo".into(), "".into(), "a;b".into()]);
        assert_eq!(argv[2], "echo '' 'a;b'");
    }

    #[test]
    fn bridge_error_codes() {
        assert_eq!(BridgeError::Unsupported("x".into()).code(), "unsupported");
        assert_eq!(BridgeError::failed("no_active_gui_session", "m").code(), "no_active_gui_session");
    }
}
