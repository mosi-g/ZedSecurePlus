use jni::objects::{JClass, JString};
use jni::sys::jint;
use jni::JNIEnv;
use std::path::Path;
use std::sync::Mutex;

/// The tokio runtime that owns the embedded rakhsh entry.
static RUNTIME: Mutex<Option<tokio::runtime::Runtime>> = Mutex::new(None);

/// Start the embedded rakhsh entry from a TOML config file.
///
/// Returns 0 when the runtime was started, a negative value on failure.
/// The entry runs on a background thread of the runtime; the SOCKS/HTTP
/// inbound becomes reachable once it is up (the app probes 127.0.0.1:1080).
#[no_mangle]
pub extern "system" fn Java_dev_cluvex_zedsecure_core_RakhshNativeBridge_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    config_path: JString,
) -> jint {
    if config_path.is_null() {
        return -2;
    }
    let path: String = match env.get_string(&config_path) {
        Ok(s) => s.into(),
        Err(_) => return -2,
    };

    // Recover from a poisoned mutex instead of failing forever: the
    // guarded value is just an Option<Runtime> and stays consistent.
    let mut guard = RUNTIME.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_some() {
        // Already running (possibly with a stale config after a racy
        // restart). Refuse rather than silently keep the old tunnel.
        return -5;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("rakhsh")
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return -4,
    };

    let handle = rt.handle().clone();
    handle.spawn(async move {
        if rakhsh::cli::run_config_path(Path::new(&path)).await.is_err() {
            // No error detail: engine errors can echo config values,
            // and the config contains secrets. The app surfaces its own
            // status when the local proxy never comes up.
            eprintln!("rakhsh entry exited with an error");
        }
    });

    *guard = Some(rt);
    0
}

/// Stop the embedded entry by shutting its runtime down.
#[no_mangle]
pub extern "system" fn Java_dev_cluvex_zedsecure_core_RakhshNativeBridge_nativeStop(
    _env: JNIEnv,
    _class: JClass,
) -> jint {
    let mut guard = RUNTIME.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(rt) = guard.take() {
        rt.shutdown_background();
    }
    0
}
