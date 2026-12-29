//! The C entry points, declared in `include/euripos_verify.h`.

use std::ffi::{CStr, CString, c_char, c_void};

use crate::lifecycle::APP;
use crate::{ALL, run_json};

/// Runs a scenario and returns its JSON report.
///
/// `scenario` is a name, or null or `all` for every one; `settings` a JSON
/// object, or null for the defaults. `announce`, when not null, is called
/// with `context` and each instruction, on the calling thread. The report is
/// freed with [`euripos_verify_free`].
///
/// # Safety
///
/// `scenario` and `settings` are null or valid C strings for the call, and
/// `announce` may be called with `context` until it returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn euripos_verify_run(
    scenario: *const c_char,
    settings: *const c_char,
    announce: Option<unsafe extern "C" fn(*mut c_void, *const c_char)>,
    context: *mut c_void,
) -> *mut c_char {
    let text = |pointer: *const c_char, absent: &str| {
        if pointer.is_null() {
            absent.to_owned()
        } else {
            // SAFETY: not null, so a valid C string by the caller's contract.
            unsafe { CStr::from_ptr(pointer) }
                .to_string_lossy()
                .into_owned()
        }
    };
    let scenario = text(scenario, ALL);
    let settings = text(settings, "{}");
    let announce = announce.map(|announce| {
        move |instruction: &str| {
            // No instruction holds a NUL.
            let instruction = CString::new(instruction).unwrap_or_default();
            // SAFETY: `announce` takes `context` by the caller's contract.
            unsafe { announce(context, instruction.as_ptr()) }
        }
    });
    let report = run_json(
        &scenario,
        &settings,
        announce.as_ref().map(|announce| announce as &dyn Fn(&str)),
        None,
    );
    // JSON escapes a NUL, so none is left to refuse.
    CString::new(report).unwrap_or_default().into_raw()
}

/// Frees a report [`euripos_verify_run`] returned; null is ignored.
///
/// # Safety
///
/// `report` is null or a pointer `euripos_verify_run` returned, freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn euripos_verify_free(report: *mut c_char) {
    if !report.is_null() {
        // SAFETY: from `CString::into_raw`, by the caller's contract.
        drop(unsafe { CString::from_raw(report) });
    }
}

/// Tells the suite that the app is in the foreground again, or in the
/// background, from any thread. Returns at once.
#[unsafe(no_mangle)]
pub extern "C" fn euripos_verify_lifecycle(foreground: bool) {
    APP.moved(foreground);
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::ptr;

    use super::{euripos_verify_free, euripos_verify_lifecycle, euripos_verify_run};
    use crate::check::loopback_client;
    use crate::lifecycle::APP;
    use crate::server::serve_ok;

    unsafe extern "C" fn record(context: *mut c_void, instruction: *const c_char) {
        // SAFETY: `context` is the test's vector, and `instruction` a C
        // string.
        let (told, instruction) = unsafe {
            (
                &mut *context.cast::<Vec<CString>>(),
                CStr::from_ptr(instruction),
            )
        };
        told.push(instruction.to_owned());
    }

    #[test]
    fn a_scenario_runs_through_the_c_entry_point() {
        let mut told: Vec<CString> = Vec::new();
        let settings = serde_json::json!({
            "device": "a phone",
            "origin": serve_ok(),
            "step_timeout_secs": 0,
        });
        let settings = CString::new(settings.to_string()).expect("no NUL");
        // SAFETY: C strings that outlive the call, a callback that takes the vector, and
        // the report freed once after its last use.
        let report: serde_json::Value = unsafe {
            let report = euripos_verify_run(
                c"suspend-resume".as_ptr(),
                settings.as_ptr(),
                Some(record),
                ptr::from_mut(&mut told).cast(),
            );
            let parsed = serde_json::from_slice(CStr::from_ptr(report).to_bytes());
            euripos_verify_free(report);
            euripos_verify_free(ptr::null_mut());
            parsed.expect("JSON")
        };
        assert_eq!(report["scenario"], "suspend-resume");
        assert_eq!(report["device"], "a phone");
        assert_eq!(report["outcome"], "failed");
        assert!(told[0].to_bytes().starts_with(b"Suspend"), "{told:?}");
    }

    /// The only test that uses the process's own lifecycle.
    #[test]
    fn an_app_s_events_arrive_through_the_c_entry_point() {
        let watch = APP.watch(loopback_client());
        euripos_verify_lifecycle(false);
        assert!(watch.seen().background.is_some());
        assert!(watch.seen().foreground.is_none());
        euripos_verify_lifecycle(true);
        assert!(watch.seen().foreground.is_some());
    }
}
