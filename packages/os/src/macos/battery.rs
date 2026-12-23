//! The charge of the built-in battery, from IOKit's list of power sources.
#![expect(unsafe_code, reason = "calls into IOKit and Core Foundation")]

use std::ffi::{CStr, c_char, c_void};
use std::ptr;

type Ref = *const c_void;

/// `kCFStringEncodingUTF8` and `kCFNumberSInt64Type`.
const UTF8: u32 = 0x0800_0100;
const NUMBER: isize = 4;

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOPSCopyPowerSourcesInfo() -> Ref;
    fn IOPSCopyPowerSourcesList(info: Ref) -> Ref;
    fn IOPSGetPowerSourceDescription(info: Ref, source: Ref) -> Ref;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(object: Ref);
    fn CFEqual(one: Ref, other: Ref) -> u8;
    fn CFArrayGetCount(array: Ref) -> isize;
    fn CFArrayGetValueAtIndex(array: Ref, index: isize) -> Ref;
    fn CFDictionaryGetValue(dictionary: Ref, key: Ref) -> Ref;
    fn CFNumberGetValue(number: Ref, kind: isize, value: *mut c_void) -> u8;
    fn CFStringCreateWithCString(allocator: Ref, text: *const c_char, encoding: u32) -> Ref;
}

/// An object this module owns, released when dropped.
struct Owned(Ref);

impl Owned {
    fn new(object: Ref) -> Option<Self> {
        (!object.is_null()).then_some(Self(object))
    }

    fn text(text: &CStr) -> Option<Self> {
        // SAFETY: a NUL-terminated text and the default allocator.
        Self::new(unsafe { CFStringCreateWithCString(ptr::null(), text.as_ptr(), UTF8) })
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: not null, and released once.
        unsafe { CFRelease(self.0) }
    }
}

/// Charge of the built-in battery in percent; `None` without one. A UPS or the battery of a mouse
/// does not count.
pub fn battery() -> Option<u8> {
    // SAFETY: takes nothing; the caller owns the result.
    let info = Owned::new(unsafe { IOPSCopyPowerSourcesInfo() })?;
    // SAFETY: `info` is the snapshot from above; the caller owns the result.
    let sources = Owned::new(unsafe { IOPSCopyPowerSourcesList(info.0) })?;
    let (kind, internal) = (Owned::text(c"Type")?, Owned::text(c"InternalBattery")?);
    let (current, max) = (
        Owned::text(c"Current Capacity")?,
        Owned::text(c"Max Capacity")?,
    );
    // SAFETY: `sources` is an array.
    let count = unsafe { CFArrayGetCount(sources.0) };
    (0..count).find_map(|index| {
        // SAFETY: the index is in range, and the source belongs to the snapshot, which lives on.
        let source = unsafe {
            IOPSGetPowerSourceDescription(info.0, CFArrayGetValueAtIndex(sources.0, index))
        };
        if source.is_null() {
            return None;
        }
        // SAFETY: `source` is a dictionary and `kind` a key; a missing value is null.
        let found = unsafe { CFDictionaryGetValue(source, kind.0) };
        // SAFETY: neither is null.
        if found.is_null() || unsafe { CFEqual(found, internal.0) } == 0 {
            return None;
        }
        // SAFETY: `source` is a dictionary.
        let (current, max) = unsafe { (number(source, &current)?, number(source, &max)?) };
        let percent = current.checked_mul(100)?.checked_div(max)?;
        u8::try_from(percent.clamp(0, 100)).ok()
    })
}

/// # Safety
///
/// `dictionary` is a dictionary whose value for `key` is a number, if there is one.
unsafe fn number(dictionary: Ref, key: &Owned) -> Option<i64> {
    let mut value = 0_i64;
    // SAFETY: as the caller promises; `NUMBER` names the type of `value`.
    unsafe {
        let number = CFDictionaryGetValue(dictionary, key.0);
        (!number.is_null() && CFNumberGetValue(number, NUMBER, (&raw mut value).cast()) != 0)
            .then_some(value)
    }
}
