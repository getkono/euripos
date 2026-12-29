//! The JNI entry points, bound to this Kotlin declaration:
//!
//! ```kotlin
//! package org.getkono.euripos.verify
//!
//! class Verify {
//!     companion object {
//!         @JvmStatic
//!         external fun run(
//!             context: Context,
//!             scenario: String?,
//!             settings: String?,
//!             announce: Consumer<String>?,
//!         ): String?
//!
//!         @JvmStatic
//!         external fun lifecycle(foreground: Boolean)
//!     }
//! }
//! ```
//!
//! `scenario`, `settings` and `announce` are as in `include/euripos_verify.h`,
//! and `lifecycle` is its `euripos_verify_lifecycle`.

use std::cell::RefCell;
use std::sync::Once;

use jni::errors::{Error, LogErrorAndDefault};
use jni::objects::{JClass, JObject, JString};
use jni::sys::jboolean;
use jni::{Env, EnvUnowned, JValue, jni_sig, jni_str};

use crate::lifecycle::APP;
use crate::scenarios::late_context;
use crate::{ALL, run_json};

/// `Verify.run`. Returns `null` only when a JNI call fails, which is logged.
#[unsafe(no_mangle)]
pub(crate) extern "system" fn Java_org_getkono_euripos_verify_Verify_run<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    context: JObject<'local>,
    scenario: JString<'local>,
    settings: JString<'local>,
    announce: JObject<'local>,
) -> JString<'local> {
    env.with_env(|env| -> Result<_, Error> {
        let scenario = string(env, &scenario, ALL)?;
        let late = scenario == late_context::SCENARIO;
        if !late {
            initialize(env, &context)?;
        }
        let settings = string(env, &settings, "{}")?;
        let report = {
            let env = RefCell::new(&mut *env);
            let tell = |instruction: &str| {
                let mut env = env.borrow_mut();
                if accept(&mut env, &announce, instruction).is_err() {
                    // An exception left pending would fail the next JNI call.
                    // The step then times out, which the report says.
                    env.exception_clear();
                }
            };
            let hand_over =
                || initialize(&mut env.borrow_mut(), &context).map_err(|error| error.to_string());
            run_json(
                &scenario,
                &settings,
                (!announce.is_null()).then_some(&tell as &dyn Fn(&str)),
                late.then_some(&hand_over as &dyn Fn() -> Result<(), String>),
            )
        };
        env.new_string(report)
    })
    .resolve::<LogErrorAndDefault>()
}

/// `Verify.lifecycle`.
#[unsafe(no_mangle)]
pub(crate) extern "system" fn Java_org_getkono_euripos_verify_Verify_lifecycle(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
    foreground: jboolean,
) {
    APP.moved(foreground);
}

/// Gives `ndk-context` the JVM and the application `Context`, once, as an
/// app that embeds euripos does (docs/design/android.md, "Embedding").
fn initialize(env: &mut Env<'_>, context: &JObject<'_>) -> Result<(), Error> {
    static ONCE: Once = Once::new();
    let vm = env.get_java_vm()?;
    // The application's, which outlives the activity that may have called.
    let context = env
        .call_method(
            context,
            jni_str!("getApplicationContext"),
            jni_sig!("()Landroid/content/Context;"),
            &[],
        )?
        .l()?;
    let context = env.new_global_ref(context)?;
    ONCE.call_once(|| {
        // SAFETY: the process's JVM, a global reference that is never
        // deleted, and the only call in the process: the suite's app loads
        // no other library that makes it.
        unsafe {
            ndk_context::initialize_android_context(vm.get_raw().cast(), context.into_raw().cast());
        }
    });
    Ok(())
}

/// `announce.accept(instruction)`.
fn accept(env: &mut Env<'_>, announce: &JObject<'_>, instruction: &str) -> Result<(), Error> {
    let instruction = env.new_string(instruction)?;
    env.call_method(
        announce,
        jni_str!("accept"),
        jni_sig!("(Ljava/lang/Object;)V"),
        &[JValue::Object(&instruction)],
    )?;
    Ok(())
}

/// A Java string, `absent` where it is `null`.
fn string(env: &Env<'_>, string: &JString<'_>, absent: &str) -> Result<String, Error> {
    if string.is_null() {
        Ok(absent.to_owned())
    } else {
        string.try_to_string(env)
    }
}
