//! Zero-dependency KeepSync Marker ABI v1 (`KSYN1`) helpers for Zig.
//!
//! Linker-GC invariant: markers are emitted without forced-retention linkage
//! so dead-stripping removes markers attached to unreachable functions.

pub fn recordBytes(
    comptime domain: []const u8,
    comptime target: []const u8,
    comptime sym: []const u8,
    comptime meta: []const u8,
) []const u8 {
    return "KSYN1\x00" ++ domain ++ "\x00" ++ target ++ "\x00" ++ sym ++ "\x00" ++ meta ++ "\x00";
}

pub inline fn anchor(comptime bytes: []const u8) void {
    const holder = struct {
        const data: [bytes.len]u8 = bytes[0..bytes.len].*;
    };
    const p_init: [*]const u8 = &holder.data;
    var p: [*]const u8 = undefined;
    const p_vol: *volatile [*]const u8 = &p;
    p_vol.* = p_init;
    const cur: [*]const u8 = p_vol.*;
    const b0: u8 = @as(*const volatile u8, @ptrCast(&cur[0])).*;
    const b1: u8 = @as(*const volatile u8, @ptrCast(&cur[1])).*;
    var sink: u8 = undefined;
    const sink_vol: *volatile u8 = &sink;
    sink_vol.* = b0 | b1;
}

pub inline fn marker(
    comptime domain: []const u8,
    comptime target: []const u8,
    comptime sym: []const u8,
    comptime meta: []const u8,
) void {
    anchor(recordBytes(domain, target, sym, meta));
}

pub inline fn jni(comptime cls: []const u8, comptime member: []const u8) void {
    marker("jni", cls, member, "");
}

pub inline fn jniMethod(
    comptime cls: []const u8,
    comptime name: []const u8,
    comptime sig: []const u8,
    comptime member: []const u8,
) void {
    marker("jni", cls, member, name ++ sig);
}

pub inline fn shaderFeat(comptime shader: []const u8, comptime feat: []const u8) void {
    marker("shader", shader, feat, "");
}

pub inline fn asset(comptime group: []const u8, comptime id: []const u8) void {
    marker("asset", group, id, "");
}

pub inline fn swift(comptime ty: []const u8, comptime sym: []const u8) void {
    marker("swift", ty, sym, "");
}

pub inline fn wasm(comptime sym: []const u8) void {
    marker("wasm", "", sym, "");
}
