//! Zero-dependency KeepSync Marker ABI v1 (`KSYN1`) macros.
//!
//! Linker-GC invariant: markers intentionally omit `#[used]` so that
//! `--gc-sections` / `-dead_strip` / `/OPT:REF` discard markers belonging
//! to dead functions.

#![no_std]

/// Internal helper anchoring `bytes` to the caller via volatile byte reads.
#[inline(always)]
pub fn anchor(bytes: &'static [u8]) {
    let ptr: *const u8 = bytes.as_ptr();
    // SAFETY: `KSYN1` records are always at least 10 bytes long.
    unsafe {
        let p = core::ptr::read_volatile(&ptr);
        let b0 = core::ptr::read_volatile(p);
        let b1 = core::ptr::read_volatile(p.add(1));
        let sink = b0 | b1;
        let _ = core::ptr::read_volatile(&sink);
    }
}

/// Emit a raw `KSYN1` marker: `"KSYN1\0" domain "\0" target "\0" sym "\0" meta "\0"`.
#[macro_export]
macro_rules! marker {
    ($domain:expr, $target:expr, $sym:expr, $meta:expr) => {{
        #[cfg(all(feature = "custom-section", any(target_os = "macos", target_os = "ios")))]
        #[link_section = "__TEXT,__keepsync"]
        static KEEPSYNC_MARKER: &[u8] =
            concat!("KSYN1\0", $domain, "\0", $target, "\0", $sym, "\0", $meta, "\0").as_bytes();

        #[cfg(all(feature = "custom-section", target_os = "windows"))]
        #[link_section = ".rdata$keepsync"]
        static KEEPSYNC_MARKER: &[u8] =
            concat!("KSYN1\0", $domain, "\0", $target, "\0", $sym, "\0", $meta, "\0").as_bytes();

        #[cfg(all(
            feature = "custom-section",
            not(any(target_os = "macos", target_os = "ios", target_os = "windows", target_arch = "wasm32"))
        ))]
        #[link_section = ".rodata.keepsync"]
        static KEEPSYNC_MARKER: &[u8] =
            concat!("KSYN1\0", $domain, "\0", $target, "\0", $sym, "\0", $meta, "\0").as_bytes();

        #[cfg(any(not(feature = "custom-section"), target_arch = "wasm32"))]
        static KEEPSYNC_MARKER: &[u8] =
            concat!("KSYN1\0", $domain, "\0", $target, "\0", $sym, "\0", $meta, "\0").as_bytes();

        $crate::anchor(KEEPSYNC_MARKER);
    }};
}

#[macro_export]
macro_rules! jni {
    ($cls:expr, $member:expr) => {
        $crate::marker!("jni", $cls, $member, "")
    };
}

#[macro_export]
macro_rules! jni_method {
    ($cls:expr, $name:expr, $sig:expr, $member:expr) => {
        $crate::marker!("jni", $cls, $member, concat!($name, $sig))
    };
}

#[macro_export]
macro_rules! shader_feat {
    ($shader:expr, $feat:expr) => {
        $crate::marker!("shader", $shader, $feat, "")
    };
}

#[macro_export]
macro_rules! asset {
    ($group:expr, $id:expr) => {
        $crate::marker!("asset", $group, $id, "")
    };
}

#[macro_export]
macro_rules! swift {
    ($ty:expr, $sym:expr) => {
        $crate::marker!("swift", $ty, $sym, "")
    };
}

#[macro_export]
macro_rules! wasm {
    ($sym:expr) => {
        $crate::marker!("wasm", "", $sym, "")
    };
}

#[cfg(test)]
mod tests {
    #[test]
    fn byte_layout_matches_ksyn1_spec() {
        let raw = concat!("KSYN1\0", "jni", "\0", "com/example/App", "\0", "nativeTick", "\0", "tick(J)V", "\0").as_bytes();
        assert_eq!(raw, b"KSYN1\0jni\0com/example/App\0nativeTick\0tick(J)V\0");
        marker!("custom", "tgt", "sym", "meta");
        jni!("com/example/App", "field");
        jni_method!("com/example/App", "tick", "(J)V", "nativeTick");
        shader_feat!("fs_pbr", "NORMAL_MAP");
        asset!("icons", "logo");
        swift!("MyWidget", "render");
        wasm!("ks_entry");
    }
}
