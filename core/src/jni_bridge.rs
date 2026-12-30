//! JNI bridge for the Android app (`dev.nyx.app.core.NativeCore`).
//!
//! All functions are thin wrappers over [`crate::net::Node`]. Errors are surfaced as
//! `java.lang.RuntimeException` with a human-readable message; event polling returns a JSON
//! string per call (or null when the timeout elapses).

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use jni::objects::{JByteArray, JClass, JObject, JString};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;

use crate::net::{Node, OpenParams};

static NODES: OnceLock<Mutex<HashMap<i64, Arc<Node>>>> = OnceLock::new();
static NEXT_ID: AtomicI64 = AtomicI64::new(1);

fn nodes() -> &'static Mutex<HashMap<i64, Arc<Node>>> {
    NODES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn node_of(id: jlong) -> Result<Arc<Node>, String> {
    let map = nodes().lock().map_err(|_| "node registry poisoned".to_string())?;
    map.get(&(id as i64))
        .cloned()
        .ok_or_else(|| format!("unknown node id {id}"))
}

fn throw(env: &mut JNIEnv<'_>, msg: &str) {
    let _ = env.throw_new("java/lang/RuntimeException", msg);
}

fn read_jstr(env: &mut JNIEnv<'_>, s: &JString<'_>) -> Result<String, String> {
    env.get_string(s)
        .map(|js| js.into())
        .map_err(|e| format!("jni string: {e}"))
}

fn read_bytes(env: &mut JNIEnv<'_>, arr: &JByteArray<'_>) -> Result<Vec<u8>, String> {
    env.convert_byte_array(arr)
        .map_err(|e| format!("jni bytes: {e}"))
}

fn new_jstr(env: &JNIEnv<'_>, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(js) => js.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn new_jbytes(env: &JNIEnv<'_>, bytes: &[u8]) -> jbyteArray {
    match env.byte_array_from_slice(bytes) {
        Ok(a) => a.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

// ---------------------------------------------------------------------------
// Android JNI context for iroh's DNS resolver
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
fn install_android_context(env: &mut JNIEnv<'_>, context: &JObject<'_>) -> Result<(), String> {
    use std::ffi::c_void;
    use std::sync::OnceLock;

    use jni::objects::GlobalRef;

    static INSTALLED: OnceLock<()> = OnceLock::new();
    static CONTEXT_REF: OnceLock<GlobalRef> = OnceLock::new();

    if INSTALLED.get().is_some() {
        return Ok(());
    }
    let vm = env
        .get_java_vm()
        .map_err(|e| format!("get_java_vm: {e}"))?;
    let global = env
        .new_global_ref(context)
        .map_err(|e| format!("new_global_ref: {e}"))?;
    let stored = CONTEXT_REF.get_or_init(|| global);
    let vm_ptr = vm.get_java_vm_pointer() as *mut c_void;
    let ctx_ptr = stored.as_obj().as_raw() as *mut c_void;
    // Safety: the global ref keeps the application Context alive for the process lifetime,
    // and the JavaVM pointer is process-wide.
    unsafe {
        iroh::dns::install_android_jni_context(vm_ptr, ctx_ptr);
    }
    let _ = INSTALLED.set(());
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn install_android_context(_env: &mut JNIEnv<'_>, _context: &JObject<'_>) -> Result<(), String> {
    Ok(())
}

// ---------------------------------------------------------------------------
// Native methods (class dev.nyx.app.core.NativeCore)
// ---------------------------------------------------------------------------

/// Must be called once from `Application.onCreate` before opening a node.
#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeInstallContext(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    context: JObject<'_>,
) -> jboolean {
    match install_android_context(&mut env, &context) {
        Ok(()) => JNI_TRUE,
        Err(e) => {
            throw(&mut env, &e);
            JNI_FALSE
        }
    }
}

/// Open a node. Returns a positive handle, or 0 with a Java exception on failure.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeOpen(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    data_dir: JString<'_>,
    seed: JByteArray<'_>,
    name: JString<'_>,
    persisted: JByteArray<'_>,
    enable_tor: jboolean,
    cover_interval_secs: jlong,
    max_route_hops: jint,
    hop_delay_mean_ms: jint,
) -> jlong {
    let result = (|| -> Result<jlong, String> {
        let dir = read_jstr(&mut env, &data_dir)?;
        let nm = read_jstr(&mut env, &name)?;
        let seed_bytes = read_bytes(&mut env, &seed)?;
        if seed_bytes.len() != 32 {
            return Err("identity seed must be 32 bytes".to_string());
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&seed_bytes);
        let persisted_state = if persisted.is_null() {
            None
        } else {
            Some(read_bytes(&mut env, &persisted)?)
        };
        let params = OpenParams {
            data_dir: dir.into(),
            seed,
            name: nm,
            persisted: persisted_state,
            enable_tor: enable_tor != 0,
            cover_interval_secs: cover_interval_secs.max(0) as u64,
            max_route_hops: max_route_hops.max(1) as usize,
            hop_delay_mean_ms: hop_delay_mean_ms.max(0) as u32,
        };
        let node = Node::start(params)?;
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let mut map = nodes().lock().map_err(|_| "node registry poisoned".to_string())?;
        map.insert(id, node);
        Ok(id)
    })();
    match result {
        Ok(id) => id,
        Err(e) => {
            throw(&mut env, &e);
            0
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeClose(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    id: jlong,
) {
    let removed = match nodes().lock() {
        Ok(mut map) => map.remove(&(id as i64)),
        Err(_) => None,
    };
    if let Some(node) = removed {
        node.close();
    } else {
        let _ = &mut env;
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeMyCard(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    let result = (|| -> Result<String, String> {
        let node = node_of(id)?;
        Ok(node.my_card())
    })();
    match result {
        Ok(s) => new_jstr(&env, &s),
        Err(e) => {
            throw(&mut env, &e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativePeerId(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    let result = (|| -> Result<String, String> {
        let node = node_of(id)?;
        Ok(node.peer_id_hex())
    })();
    match result {
        Ok(s) => new_jstr(&env, &s),
        Err(e) => {
            throw(&mut env, &e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeAddContact(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    id: jlong,
    invite: JString<'_>,
) {
    let result = (|| -> Result<(), String> {
        let inv = read_jstr(&mut env, &invite)?;
        let node = node_of(id)?;
        node.add_contact(&inv)
    })();
    if let Err(e) = result {
        throw(&mut env, &e);
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeRemoveContact(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    id: jlong,
    peer: JString<'_>,
) -> jboolean {
    let result = (|| -> Result<bool, String> {
        let p = read_jstr(&mut env, &peer)?;
        let node = node_of(id)?;
        node.remove_contact(&p)
    })();
    match result {
        Ok(true) => JNI_TRUE,
        Ok(false) => JNI_FALSE,
        Err(e) => {
            throw(&mut env, &e);
            JNI_FALSE
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeSendText(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    id: jlong,
    peer: JString<'_>,
    text: JString<'_>,
) -> jstring {
    let result = (|| -> Result<String, String> {
        let p = read_jstr(&mut env, &peer)?;
        let t = read_jstr(&mut env, &text)?;
        let node = node_of(id)?;
        node.send_text(&p, &t)
    })();
    match result {
        Ok(s) => new_jstr(&env, &s),
        Err(e) => {
            throw(&mut env, &e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeNextEvent(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    id: jlong,
    timeout_ms: jlong,
) -> jstring {
    let result = (|| -> Result<Option<String>, String> {
        let node = node_of(id)?;
        Ok(node.next_event(timeout_ms))
    })();
    match result {
        Ok(Some(s)) => new_jstr(&env, &s),
        Ok(None) => std::ptr::null_mut(),
        Err(e) => {
            throw(&mut env, &e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeExportState(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jbyteArray {
    let result = (|| -> Result<Vec<u8>, String> {
        let node = node_of(id)?;
        Ok(node.export_state())
    })();
    match result {
        Ok(bytes) => new_jbytes(&env, &bytes),
        Err(e) => {
            throw(&mut env, &e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeContacts(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    let result = (|| -> Result<String, String> {
        let node = node_of(id)?;
        Ok(node.contacts_json())
    })();
    match result {
        Ok(s) => new_jstr(&env, &s),
        Err(e) => {
            throw(&mut env, &e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeStatus(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    let result = (|| -> Result<String, String> {
        let node = node_of(id)?;
        Ok(node.status_json())
    })();
    match result {
        Ok(s) => new_jstr(&env, &s),
        Err(e) => {
            throw(&mut env, &e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_nyx_app_core_NativeCore_nativeUpdateName(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    id: jlong,
    name: JString<'_>,
) {
    let result = (|| -> Result<(), String> {
        let n = read_jstr(&mut env, &name)?;
        let node = node_of(id)?;
        node.update_name(&n)
    })();
    if let Err(e) = result {
        throw(&mut env, &e);
    }
}
