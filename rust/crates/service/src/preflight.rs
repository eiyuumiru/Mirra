//! Check the configured bridge and host before opening Apple's Mirroring app.
use std::path::{Path, PathBuf};

use mirra_core::{activity, retention, sys};
use mirra_core::state::write_state;
use mirra_core::subprocess::{run, RunOptions};
use serde_json::{json, Value};

use crate::installation::NativeService;
use crate::{logstream, util};

const REJECTION: &str = "platform-rejection.json";

fn adapter_path(home: &Path, path: &str) -> PathBuf {
    match Path::new(path).strip_prefix("~") {
        Ok(relative) => home.join(relative),
        Err(_) => PathBuf::from(path),
    }
}

/// The live log reader can observe a rejection that never reaches the log
/// archive. Only write a fixed diagnostic inside this user's active run.
pub(crate) fn record_platform_rejection(service: &NativeService, path: &str) {
    if util::private_file(&service.state).is_err() { return; }
    let Ok(state) = util::read_json(&service.state) else { return };
    let Some(directory) = state["directory"].as_str().map(Path::new) else { return };
    let Some(name) = directory.file_name().and_then(|s| s.to_str()) else { return };
    let adapter = adapter_path(&service.home, path);
    if state["phase"] != "running"
        || !retention::pattern("native").is_some_and(|pattern| pattern.is_match(name))
        || directory.parent() != Some(service.package.join("runtime").as_path())
        || adapter.parent() != Some(directory)
        || mirra_core::paths::resolve(directory) != directory
        || !sys::lstat(directory).is_ok_and(|info| sys::private_owned(&info, true))
        || util::private_file(&adapter).is_err()
        || !util::alive(&service.hooks.birth, &state["supervisor_birth"]).unwrap_or(false) {
        return;
    }
    // An unavailable diagnostic must not interrupt log capture.
    let _ = write_state(&directory.join(REJECTION), &json!({"platform_rejected": true}));
}

pub(crate) fn recorded_rejection(directory: &Path) -> bool {
    let path = directory.join(REJECTION);
    util::private_file(&path).is_ok()
        && util::read_json(&path).is_ok_and(|value| value["platform_rejected"] == true)
}

/// A previous failure only describes the exact staged libraries of that run.
/// Never send raw kernel output through the activity logger.
pub(crate) fn recent_rejection(directory: &Path) -> bool {
    let command = ["/usr/bin/log", "show", "--last", "2m", "--style", "ndjson",
        "--predicate", logstream::VALIDATION_PREDICATE];
    let options = RunOptions::new().capture().timeout_secs(2.0).check();
    run(&command, &options).is_ok_and(|output| rejected_in(&output.stdout, directory, &NativeService::new()))
}

pub(crate) fn rejected_in(output: &[u8], directory: &Path, service: &NativeService) -> bool {
    let mut rejected = false;
    for line in output.split(|b| *b == b'\n') {
        let Ok(value) = serde_json::from_slice::<Value>(line) else { continue };
        let Some(adapter) = logstream::rejected_adapter(&value) else { continue };
        if adapter_path(&service.home, adapter.path).parent() != Some(directory) {
            continue;
        }
        rejected = true;
        // Status refreshes do not reread the archive. Keep a confirmed
        // platform failure for the same active run as the live reader does.
        if adapter.platform_mismatch {
            record_platform_rejection(service, adapter.path);
            break;
        }
    }
    rejected
}

/// Observe live bridge/launch health without changing the service.
///
/// Apple's app owns target discovery and radio eligibility. Do not query them
/// here: a permission-restricted radio reading can appear to be powered off.
pub fn check(observer: &dyn Fn() -> Value) -> Value {
    let report = observer();
    activity::emit("Connection check", "bridge result", "info", json!({"state": report["state"]}));
    if report.get("state").and_then(Value::as_str) != Some("ready") {
        let title = report.get("title").cloned().unwrap_or_else(|| Value::from("Your setup phone isn’t ready"));
        return json!({"state": "blocked", "title": title, "message": report["detail"], "report": report});
    }
    json!({"state": "ready", "report": report, "mirroring_connection_verified": null})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn only_a_kernel_rejection_of_the_current_mirroring_adapters_counts() {
        let service = NativeService::new();
        let rejected_in = |output: &[u8], directory: &Path| super::rejected_in(output, directory, &service);
        let relative = "Library/Application Support/Mirra/current/runtime/native-20261208-070501";
        let directory = util::home().join(relative);
        let event = format!("Library Validation failed:\nRejecting '~/{relative}/media.dylib'\n\
            (Team ID: none, platform: no) for process 'iPhone Mirroring' (Team ID: N/A, platform: yes)");
        let record = json!({"processID": 0, "processImagePath": "/kernel",
            "subsystem": "com.apple.MobileFileIntegrity", "category": "library_validation_failure",
            "eventMessage": event});
        let line = record.to_string();
        assert!(rejected_in(format!("bad json\n{line}\n").as_bytes(), &directory));
        for library in ["media.dylib", "sockets.dylib"] {
            for process in ["iPhone Mirroring", "iPhone Mirroring(31884)"] {
                let message = line.replace("media.dylib", library).replace("iPhone Mirroring", process);
                assert!(rejected_in(message.as_bytes(), &directory), "{process}");
                assert!(!rejected_in(message.as_bytes(), &directory.with_file_name("native-other")));
                for verbose in [false, true] {
                    let entry = logstream::project(message.as_bytes(), verbose).unwrap();
                    assert_eq!(entry["level"], "error");
                    assert!(!entry.to_string().contains(relative));
                    assert!(!entry.to_string().contains("31884"));
                }
            }
        }
        for suffix in ["()", "(0)", "(-1)", "(+1)", "(1x)", "(１２)", "(1", "(1) Helper", " Helper(1)"] {
            let message = line.replace("iPhone Mirroring", &format!("iPhone Mirroring{suffix}"));
            assert!(!rejected_in(message.as_bytes(), &directory), "{suffix}");
            assert!(logstream::project(message.as_bytes(), true).is_none());
        }
        assert!(!rejected_in(line.as_bytes(), &directory.with_file_name("native-other")));
        let mut absolute = record.clone();
        absolute["eventMessage"] = json!(event.replace('~', &util::text(&util::home())).replace("media.", "sockets."));
        assert!(rejected_in(absolute.to_string().as_bytes(), &directory));
        for (from, to) in [("iPhone Mirroring", "sharingd"), ("media.dylib", "keystore.dylib"),
            ("media.dylib", "media.dylib.old"), ("~/Library", "<private>"), ("Rejecting", "Inspecting"),
            ("library_validation_failure", "unrelated"), ("\"processID\":0", "\"processID\":42")] {
            assert!(!rejected_in(line.replace(from, to).as_bytes(), &directory), "{from}");
        }
        for verbose in [false, true] {
            assert!(logstream::predicate(verbose).contains(logstream::VALIDATION_PREDICATE));
            assert!(logstream::project(line.replace("media.", "private.").as_bytes(), verbose).is_none());
        }
    }

    #[test]
    fn ready_bridge_opens_without_other_queries() {
        let calls = Cell::new(0);
        let report = json!({"state": "ready", "detail": "Bridge answered.", "actions": ["open_mirroring"]});
        let result = check(&|| { calls.set(calls.get() + 1); report.clone() });
        assert_eq!(calls.get(), 1);
        assert_eq!(result, json!({"state": "ready", "report": report, "mirroring_connection_verified": null}));
    }

    #[test]
    fn unavailable_bridge_blocks_and_keeps_app_guidance() {
        for state in ["waiting_for_bridge", "unknown", "recovering", "stopped", "starting", "setup_required", "launch_support_unavailable"] {
            let report = json!({"state": state, "detail": "Check the configured bridge."});
            let result = check(&|| report.clone());
            assert_eq!(result["state"], "blocked");
            assert_eq!(result["message"], report["detail"]);
            assert_eq!(result["title"], "Your setup phone isn’t ready");
            assert_eq!(result["report"], report);
        }
        let report = json!({"state": "waiting_for_mirroring_exit", "title": "Quit iPhone Mirroring", "detail": "Quit."});
        let result = check(&|| report.clone());
        assert_eq!(result["title"], "Quit iPhone Mirroring");
        assert_eq!(result["message"], "Quit.");
        // Key order matches the Python dict literal.
        assert_eq!(result.as_object().unwrap().keys().collect::<Vec<_>>(), ["state", "title", "message", "report"]);
    }
}
