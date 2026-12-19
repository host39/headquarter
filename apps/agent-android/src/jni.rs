//! The JNI entry point of `com.host39.headquarter.Native.call(ByteArray): ByteArray`. Bytes,
//! not Java strings, so UTF-8 passes unchanged (JNI's string functions use modified UTF-8).
#![expect(
    unsafe_code,
    reason = "a JNI entry point calls the JVM through raw function pointers"
)]

use std::ptr;

use jni_sys::{JNIEnv, jbyte, jbyteArray, jclass, jsize};

/// Returns `null` only when the JVM failed (an exception is then pending in Kotlin).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_host39_headquarter_Native_call(
    env: *mut JNIEnv,
    _class: jclass,
    request: jbyteArray,
) -> jbyteArray {
    // SAFETY: the JVM calls this on an attached thread with its `JNIEnv` and a live, non-null
    // `byte[]` (the Kotlin parameter is not nullable). Each buffer handed to the JVM is exactly
    // as long as the length passed with it.
    unsafe {
        let functions = &**env;
        let length = (functions.v1_1.GetArrayLength)(env, request);
        let mut bytes = vec![0_u8; usize::try_from(length).unwrap_or(0)];
        (functions.v1_1.GetByteArrayRegion)(
            env,
            request,
            0,
            length,
            bytes.as_mut_ptr().cast::<jbyte>(),
        );
        if (functions.v1_2.ExceptionCheck)(env) {
            return ptr::null_mut();
        }
        let answer = crate::call(&bytes);
        let Ok(size) = jsize::try_from(answer.len()) else {
            return ptr::null_mut();
        };
        let array = (functions.v1_1.NewByteArray)(env, size);
        if array.is_null() {
            return ptr::null_mut();
        }
        (functions.v1_1.SetByteArrayRegion)(env, array, 0, size, answer.as_ptr().cast::<jbyte>());
        array
    }
}
