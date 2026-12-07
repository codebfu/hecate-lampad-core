//! Copyright (C) 2026 Gaultier HUBERT
//! SPDX-License-Identifier: GPL-3.0-or-later

//! Android-specific commands served by the embedded host bridge.
//!
//! Screen capture and input reuse the `desktop.*` commands; this namespace only
//! covers what has no desktop equivalent (global navigation keys, accessibility
//! tree, packages, intents).

use super::desktop::{json_err, json_ok, sync_stub, upload_capture};
use super::{AgentCommand, CommandContext, CommandError, CommandOutput, DefaultCommandRegistry};
use crate::client::HttpPullClient;
use crate::desktop_ipc::CaptureResult;
use crate::host_bridge::{self, BridgeError};
use crate::signing::AgentKeypair;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

/// Static description of one Android command.
pub struct AndroidCommandSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub risk_level: &'static str,
    pub requires_approval: bool,
    pub schema: fn() -> Value,
}

fn empty_schema() -> Value {
    json!({"type": "object", "properties": {}, "additionalProperties": false})
}

fn key_schema() -> Value {
    json!({
        "type": "object",
        "required": ["key"],
        "properties": {
            "key": {
                "type": "string",
                "enum": [
                    "back", "home", "recents", "notifications", "quick_settings",
                    "power_dialog", "lock_screen", "split_screen"
                ]
            }
        },
        "additionalProperties": false
    })
}

fn ui_dump_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "include_invisible": {"type": "boolean"},
            "max_nodes": {"type": "integer", "minimum": 1, "maximum": 5000}
        },
        "additionalProperties": false
    })
}

fn ui_click_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "text": {"type": "string", "description": "Visible text (exact match unless contains=true)"},
            "contains": {"type": "boolean"},
            "resource_id": {"type": "string", "description": "View id, e.g. com.android.settings:id/title"},
            "content_desc": {"type": "string"},
            "index": {"type": "integer", "minimum": 0, "description": "Pick the Nth match (default 0)"},
            "long_press": {"type": "boolean"}
        },
        "additionalProperties": false
    })
}

fn app_list_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "include_system": {"type": "boolean"},
            "launchable_only": {"type": "boolean"}
        },
        "additionalProperties": false
    })
}

fn app_install_schema() -> Value {
    json!({
        "type": "object",
        "required": ["path"],
        "properties": {
            "path": {"type": "string", "description": "APK path on the device (e.g. pushed with file.push)"}
        },
        "additionalProperties": false
    })
}

fn package_schema() -> Value {
    json!({
        "type": "object",
        "required": ["package"],
        "properties": {"package": {"type": "string"}},
        "additionalProperties": false
    })
}

fn intent_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "action": {"type": "string", "description": "e.g. android.intent.action.VIEW"},
            "data": {"type": "string", "description": "URI"},
            "package": {"type": "string"},
            "component": {"type": "string", "description": "package/.Activity"},
            "mime_type": {"type": "string"},
            "categories": {"type": "array", "items": {"type": "string"}},
            "extras": {
                "type": "object",
                "additionalProperties": {"type": ["string", "number", "boolean"]}
            }
        },
        "additionalProperties": false
    })
}

fn point_schema() -> Value {
    json!({
        "type": "object",
        "required": ["x", "y"],
        "properties": {"x": {"type": "number"}, "y": {"type": "number"}},
        "additionalProperties": false
    })
}

fn pinch_schema() -> Value {
    json!({
        "type": "object",
        "required": ["start_distance", "end_distance"],
        "properties": {
            "x": {"type": "number", "description": "Pinch center in screen pixels (default: display center)"},
            "y": {"type": "number"},
            "start_distance": {"type": "number", "minimum": 1, "description": "Distance between the two fingers at the start, in pixels"},
            "end_distance": {"type": "number", "minimum": 1, "description": "Distance at the end: larger than start_distance zooms in, smaller zooms out"},
            "angle": {"type": "number", "description": "Finger axis in degrees, 0 = horizontal (default 0)"},
            "duration_ms": {"type": "integer", "minimum": 50, "maximum": 10000, "description": "Default 400"},
            "display": {"type": "integer", "minimum": 0}
        },
        "additionalProperties": false
    })
}

fn gesture_schema() -> Value {
    json!({
        "type": "object",
        "required": ["strokes"],
        "properties": {
            "strokes": {
                "type": "array",
                "minItems": 1,
                "maxItems": 10,
                "description": "One stroke per finger, dispatched together (multi-touch)",
                "items": {
                    "type": "object",
                    "required": ["points", "duration_ms"],
                    "properties": {
                        "points": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 100,
                            "description": "Finger path in screen pixels; one point = press without moving",
                            "items": point_schema()
                        },
                        "start_ms": {"type": "integer", "minimum": 0, "maximum": 60000, "description": "Delay before this finger touches down (default 0)"},
                        "duration_ms": {"type": "integer", "minimum": 1, "maximum": 60000}
                    },
                    "additionalProperties": false
                }
            },
            "display": {"type": "integer", "minimum": 0}
        },
        "additionalProperties": false
    })
}

/// All Android commands, in manifest order.
pub const ANDROID_COMMANDS: &[AndroidCommandSpec] = &[
    AndroidCommandSpec {
        name: "android.status",
        description: "Android host status: privileges (root/Shizuku/device owner), accessibility, screen, battery",
        risk_level: "low",
        requires_approval: false,
        schema: empty_schema,
    },
    AndroidCommandSpec {
        name: "android.key",
        description: "Press a global navigation key (back, home, recents, notifications, ...)",
        risk_level: "high",
        requires_approval: true,
        schema: key_schema,
    },
    AndroidCommandSpec {
        name: "android.screen.wake",
        description: "Turn the screen on (does not unlock a secure keyguard)",
        risk_level: "high",
        requires_approval: true,
        schema: empty_schema,
    },
    AndroidCommandSpec {
        name: "android.screen.unlock",
        description: "Unlock the secure keyguard with the PIN/password stored on the device (opt-in on the device, one attempt, never retried)",
        risk_level: "high",
        requires_approval: true,
        schema: empty_schema,
    },
    AndroidCommandSpec {
        name: "android.screen.lock",
        description: "Lock the screen immediately",
        risk_level: "low",
        requires_approval: false,
        schema: empty_schema,
    },
    AndroidCommandSpec {
        name: "android.pinch",
        description: "Two-finger pinch around a point (zoom in when end_distance > start_distance, zoom out otherwise); needs the accessibility service",
        risk_level: "high",
        requires_approval: true,
        schema: pinch_schema,
    },
    AndroidCommandSpec {
        name: "android.gesture",
        description: "Multi-touch gesture: up to 10 simultaneous finger strokes (rotate, multi-finger swipe, custom gestures); needs the accessibility service",
        risk_level: "high",
        requires_approval: true,
        schema: gesture_schema,
    },
    AndroidCommandSpec {
        name: "android.ui.dump",
        description: "Dump the accessibility tree of the foreground window (texts, ids, bounds)",
        risk_level: "high",
        requires_approval: true,
        schema: ui_dump_schema,
    },
    AndroidCommandSpec {
        name: "android.ui.click",
        description: "Click an on-screen element found by text, resource id or content description",
        risk_level: "high",
        requires_approval: true,
        schema: ui_click_schema,
    },
    AndroidCommandSpec {
        name: "android.app.list",
        description: "List installed packages",
        risk_level: "low",
        requires_approval: false,
        schema: app_list_schema,
    },
    AndroidCommandSpec {
        name: "android.app.install",
        description: "Install an APK file present on the device (silent with device owner/root/Shizuku, otherwise prompts on the device)",
        risk_level: "high",
        requires_approval: true,
        schema: app_install_schema,
    },
    AndroidCommandSpec {
        name: "android.app.uninstall",
        description: "Uninstall a package (silent with device owner/root/Shizuku, otherwise prompts on the device)",
        risk_level: "high",
        requires_approval: true,
        schema: package_schema,
    },
    AndroidCommandSpec {
        name: "android.app.stop",
        description: "Force-stop a package (requires root or Shizuku)",
        risk_level: "high",
        requires_approval: true,
        schema: package_schema,
    },
    AndroidCommandSpec {
        name: "android.intent.start",
        description: "Start an activity from an explicit or implicit intent",
        risk_level: "high",
        requires_approval: true,
        schema: intent_schema,
    },
];

pub fn find_android_command(name: &str) -> Option<&'static AndroidCommandSpec> {
    ANDROID_COMMANDS.iter().find(|spec| spec.name == name)
}

/// Feature-manifest command entries (`features/*/feature.json` format).
pub fn android_manifest_commands() -> Vec<Value> {
    ANDROID_COMMANDS
        .iter()
        .map(|spec| {
            json!({
                "name": spec.name,
                "description": spec.description,
                "risk_level": spec.risk_level,
                "input_schema": (spec.schema)(),
                "requires_approval": spec.requires_approval,
            })
        })
        .collect()
}

/// Registry entry; execution happens asynchronously in the pull loop.
struct AndroidCommand(&'static AndroidCommandSpec);

impl AgentCommand for AndroidCommand {
    fn name(&self) -> &'static str {
        self.0.name
    }

    fn input_schema(&self) -> Value {
        (self.0.schema)()
    }

    fn execute(&self, _ctx: &CommandContext, _params: Value) -> Result<CommandOutput, CommandError> {
        sync_stub(self.0.name)
    }
}

pub fn register_android_commands(registry: &mut DefaultCommandRegistry) {
    use super::CommandRegistry;
    for spec in ANDROID_COMMANDS {
        registry.register(Arc::new(AndroidCommand(spec)));
    }
}

fn bridge_error(error: BridgeError) -> CommandError {
    match error {
        BridgeError::Unsupported(message) => {
            CommandError::Execution(format!("not supported on this host: {message}"))
        }
        other => CommandError::Execution(other.to_string()),
    }
}

/// Execute an `android.*` command through the host bridge.
///
/// Binary payloads returned by the host are uploaded as command artifacts.
pub async fn run_android_command(
    _ctx: &CommandContext,
    client: &HttpPullClient,
    agent_id: Uuid,
    keypair: &AgentKeypair,
    command_id: Uuid,
    command_name: &str,
    params: Value,
) -> CommandOutput {
    if find_android_command(command_name).is_none() {
        return json_err(CommandError::NotFound(command_name.to_string()));
    }
    if !host_bridge::is_installed() {
        return json_err(CommandError::Execution(format!(
            "{command_name} requires the Android lampad"
        )));
    }
    let params = if params.is_null() { json!({}) } else { params };
    match host_bridge::call_async(command_name, params, Vec::new()).await {
        Ok(response) if response.payload.is_empty() => json_ok(response.result),
        Ok(response) => {
            let capture = CaptureResult {
                meta: response.result,
                bytes: response.payload,
            };
            match upload_capture(
                client,
                agent_id,
                keypair,
                command_id,
                capture,
                "android-output.bin",
            )
            .await
            {
                Ok(output) => output,
                Err(error) => json_err(error),
            }
        }
        Err(error) => json_err(bridge_error(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn command_names_are_unique_and_namespaced() {
        let mut seen = HashSet::new();
        for spec in ANDROID_COMMANDS {
            assert!(spec.name.starts_with(host_bridge::ANDROID_COMMAND_PREFIX));
            assert!(seen.insert(spec.name), "duplicate {}", spec.name);
            // The server only accepts these two risk levels in feature manifests.
            assert!(matches!(spec.risk_level, "low" | "high"), "{}", spec.name);
        }
    }

    #[test]
    fn schemas_are_closed_objects() {
        for spec in ANDROID_COMMANDS {
            let schema = (spec.schema)();
            assert_eq!(schema["type"], "object", "{}", spec.name);
            assert_eq!(schema["additionalProperties"], false, "{}", spec.name);
        }
    }

    #[test]
    fn manifest_entries_match_specs() {
        let entries = android_manifest_commands();
        assert_eq!(entries.len(), ANDROID_COMMANDS.len());
        assert_eq!(entries[0]["name"], "android.status");
        assert_eq!(entries[0]["requires_approval"], false);
    }

    #[test]
    fn remote_unlock_always_requires_approval() {
        let unlock = find_android_command("android.screen.unlock").expect("unlock spec");
        assert_eq!(unlock.risk_level, "high");
        assert!(unlock.requires_approval);
        // Locking only reduces exposure, so it may run without approval.
        let lock = find_android_command("android.screen.lock").expect("lock spec");
        assert_eq!(lock.risk_level, "low");
        assert!(!lock.requires_approval);
    }

    #[test]
    fn multitouch_commands_are_high_risk_and_bounded() {
        let pinch = find_android_command("android.pinch").expect("pinch spec");
        assert_eq!(pinch.risk_level, "high");
        let schema = (pinch.schema)();
        assert_eq!(schema["required"], json!(["start_distance", "end_distance"]));

        let gesture = find_android_command("android.gesture").expect("gesture spec");
        assert_eq!(gesture.risk_level, "high");
        let strokes = &(gesture.schema)()["properties"]["strokes"];
        // Android dispatches at most 10 simultaneous strokes per gesture.
        assert_eq!(strokes["maxItems"], json!(10));
        assert_eq!(strokes["items"]["properties"]["points"]["items"]["required"], json!(["x", "y"]));
    }

    #[test]
    fn low_risk_commands_do_not_require_approval() {
        for spec in ANDROID_COMMANDS {
            if spec.risk_level == "high" {
                assert!(spec.requires_approval, "{}", spec.name);
            }
        }
    }
}
