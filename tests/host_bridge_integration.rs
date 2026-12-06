//! Copyright (C) 2026 Gaultier HUBERT
//! SPDX-License-Identifier: GPL-3.0-or-later

//! End-to-end routing through an in-process host bridge (embedded/Android mode).
//!
//! The bridge is a process-wide singleton, so this lives in its own test binary
//! and all assertions share one mock whose capabilities can be switched.

use hecate_lampad_core::commands::{AgentCommand, CommandContext, ShellRunCommand};
use hecate_lampad_core::desktop_ipc::client::DesktopIpcClient;
use hecate_lampad_core::desktop_ipc::{self, DesktopIpcError};
use hecate_lampad_core::host_bridge::{
    self, BridgeError, BridgeResponse, HostBridge, HostCapabilities,
};
use hecate_lampad_core::{elevation, package_update, AgentPolicy};
use hecate_protocol::permissions::{ElevationPolicy, ShellPolicy};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};
use uuid::Uuid;

#[derive(Default)]
struct MockBridge {
    caps: Mutex<HostCapabilities>,
    calls: Mutex<Vec<(String, Value)>>,
}

impl HostBridge for MockBridge {
    fn call(
        &self,
        method: &str,
        params: &Value,
        _payload: &[u8],
    ) -> Result<BridgeResponse, BridgeError> {
        self.calls
            .lock()
            .unwrap()
            .push((method.to_string(), params.clone()));
        match method {
            host_bridge::METHOD_CAPABILITIES => Ok(BridgeResponse::json(
                serde_json::to_value(&*self.caps.lock().unwrap()).unwrap(),
            )),
            "desktop.info" => Ok(BridgeResponse::json(json!({
                "helper_version": "android-test",
                "display_backend": "android",
                "session_user": "u0",
                "clipboard_supported": true,
                "monitors": [{"id": 0, "x": 0, "y": 0, "width": 1080, "height": 2400,
                              "scale": 2.625, "primary": true, "name": "builtin"}],
                "virtual_desktop": {"x": 0, "y": 0, "width": 1080, "height": 2400}
            }))),
            "desktop.screenshot" => Ok(BridgeResponse {
                result: json!({"width": 1080, "height": 2400, "filename": "screen.png"}),
                payload: vec![0x89, b'P', b'N', b'G'],
            }),
            "desktop.session.frame" => Ok(BridgeResponse::json(json!({}))),
            "desktop.click" => Err(BridgeError::failed(
                "no_active_gui_session",
                "accessibility service disabled",
            )),
            host_bridge::METHOD_PRIVILEGED_EXEC => Ok(BridgeResponse::json(json!({
                "stdout": "x".repeat(100),
                "stderr": "",
                "exit_code": 0
            }))),
            other => Err(BridgeError::Unsupported(other.to_string())),
        }
    }
}

fn bridge() -> Arc<MockBridge> {
    static MOCK: OnceLock<Arc<MockBridge>> = OnceLock::new();
    MOCK.get_or_init(|| {
        let mock = Arc::new(MockBridge::default());
        assert!(host_bridge::install(mock.clone()));
        mock
    })
    .clone()
}

fn set_caps(caps: HostCapabilities) {
    *bridge().caps.lock().unwrap() = caps;
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

/// Serializes tests that mutate the shared mock capabilities.
fn lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn desktop_calls_route_through_bridge() {
    let _guard = lock();
    bridge();
    assert!(desktop_ipc::helper_package_installed());

    let rt = runtime();
    let client = DesktopIpcClient::default();

    let info = rt.block_on(client.info()).expect("info");
    assert_eq!(info.display_backend, "android");
    assert_eq!(info.monitors.len(), 1);

    let capture = rt.block_on(client.screenshot(json!({}))).expect("screenshot");
    assert_eq!(capture.bytes, vec![0x89, b'P', b'N', b'G']);
    assert_eq!(capture.meta["filename"], "screen.png");

    // Frames without image payload are rejected like helper IPC responses.
    let err = rt
        .block_on(client.session_frame(json!({})))
        .expect_err("empty frame");
    assert!(matches!(err, DesktopIpcError::InvalidResponse(_)));

    // Host error codes map onto helper IPC errors.
    let err = rt
        .block_on(client.call_json("click", json!({"x": 1, "y": 2})))
        .expect_err("click");
    assert!(matches!(err, DesktopIpcError::NoActiveGuiSession(_)));

    let err = rt
        .block_on(client.call_json("window.list", json!({})))
        .expect_err("unsupported");
    assert!(matches!(err, DesktopIpcError::DisplayUnsupported(_)));

    let calls = bridge().calls.lock().unwrap().clone();
    assert!(calls.iter().any(|(m, _)| m == "desktop.info"));
    assert!(calls.iter().any(|(m, p)| m == "desktop.click" && p["x"] == 1));
}

#[test]
fn gui_tags_include_display_and_capabilities() {
    let _guard = lock();
    set_caps(HostCapabilities {
        display_backend: "android".into(),
        gui_ready: true,
        shizuku: true,
        ..Default::default()
    });
    let rt = runtime();
    let info = rt.block_on(DesktopIpcClient::default().try_info());
    let tags = desktop_ipc::collect_gui_tags(info.as_ref());
    assert!(tags.contains(&"gui:ready".to_string()));
    assert!(tags.contains(&"display:android".to_string()));
    assert!(tags.contains(&"android:shizuku".to_string()));

    let default_tags = hecate_lampad_core::collect_default_tags();
    assert!(default_tags.contains(&"android:shizuku".to_string()));
}

#[test]
fn elevation_follows_host_capabilities() {
    let _guard = lock();
    set_caps(HostCapabilities::default());
    assert_eq!(elevation::elevation_method_name(), "none");
    assert!(!elevation::elevation_available());

    set_caps(HostCapabilities {
        root: true,
        su_path: Some("/debug_ramdisk/su".into()),
        ..Default::default()
    });
    assert_eq!(elevation::elevation_method_name(), "su");
    let argv = elevation::build_elevated_argv(&["id".into(), "-u".into()]).unwrap();
    assert_eq!(argv, vec!["/debug_ramdisk/su", "-c", "id -u"]);

    set_caps(HostCapabilities {
        shizuku: true,
        ..Default::default()
    });
    assert_eq!(elevation::elevation_method_name(), "android_host");
    assert!(elevation::uses_host_privileged_exec());
    assert!(elevation::build_elevated_argv(&["id".into()]).is_err());
}

#[test]
fn elevated_shell_run_uses_host_exec_with_shizuku() {
    let _guard = lock();
    set_caps(HostCapabilities {
        shizuku: true,
        ..Default::default()
    });
    let mut policy = AgentPolicy::new_with_elevation(
        vec!["shell.run".into()],
        ShellPolicy {
            allowed_binaries: vec![],
            allowed_cwd: vec!["/".into()],
            allowed_env: vec![],
        },
        ElevationPolicy {
            enabled: true,
            allowed_binaries: vec!["pm".into()],
        },
    );
    policy.max_output_bytes = 10;
    let ctx = CommandContext::new(Uuid::new_v4(), policy);

    let output = ShellRunCommand
        .execute(
            &ctx,
            json!({"argv": ["pm", "list", "packages"], "cwd": "/", "elevated": true}),
        )
        .expect("host exec");
    assert_eq!(output.exit_code, Some(0));
    assert_eq!(output.stdout.len(), 10);
    assert!(output.truncated);

    let calls = bridge().calls.lock().unwrap().clone();
    let (_, params) = calls
        .iter()
        .rev()
        .find(|(m, _)| m == host_bridge::METHOD_PRIVILEGED_EXEC)
        .expect("privileged exec call");
    assert_eq!(params["argv"], json!(["pm", "list", "packages"]));
    assert_eq!(params["cwd"], "/");
}

#[test]
fn package_updates_use_host_installer() {
    let _guard = lock();
    bridge();
    assert!(package_update::uses_installer_packages());
    assert!(package_update::require_package_install_elevation().is_ok());
}
