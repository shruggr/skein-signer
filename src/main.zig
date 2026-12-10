//! signer: who may sign what in a skein, as an app (shruggr/skein-signer).
//!
//! The kernel keeps key work out of the skein (the key never enters it): a
//! step's key work is a SIGNING THREAD the kernel launches and the host answers
//! (skein next, design section 6). The kernel serves the `sign` import (a BRC-100
//! request frame → the signing thread's identity) only to an app holding the
//! granted kernel service `signer`. This app holds it. Every other program calls
//! it with the kernel's NAMED in-VM call; the kernel checks the name against the
//! caller's root-approved names and puts the checked name in this program's
//! input as the top-level `as`. This app never learns who called; the kernel
//! never learns what a name means.
//!
//! The rule, all of it (a name is the purpose: level + protocol):
//!   level 0     open: served with no name;
//!   level 1     served only under `1/<protocol>`;
//!   level 2     served only under `2/<protocol>` (the other party is not part
//!               of the name);
//!   admin       a caller approved for any name calls under `*`: any purpose.
//! The identity key needs no name (the kernel answers it from the input's
//! `self.identity`, not as key work). A privileged request is refused. Nothing
//! prompts: a request is served or refused.
//!
//! Called: fn `sign`, argument dag-cbor `{frame: bytes}` (a BRC-100 request
//! frame) → `{thread: cid}` (the signing thread the kernel launched for the
//! calling step: the step names it in its wait, and its continuation gets the
//! thread's outcome) or `{error: text}`
//! (refused, by this app or by the kernel's `sign`). The frame is decoded
//! strictly, checked, and handed to `sign` RE-ENCODED from what was checked
//! (the protocol as the derivation reads it, BRC-43; a protocol BRC-43 refuses
//! is refused here, before anything is launched), so the host derives exactly
//! the key the rule allowed. Only the kernel-written `as` counts; nothing in the
//! argument widens it. A thread step (launched, a request, an `on` handler), a
//! check (a check's call, input `check: true`) and a read (a read row's call,
//! input `read: true`) launch nothing.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const signer = @import("signer");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub const NAME = "signer";

pub fn main() u8 {
    return sk.program(.{ .calls = .{ .sign = signCall } });
}

/// The call `sign` (the whole call input): its answer.
fn signCall(a: Allocator, in: Value) anyerror!Value {
    return serve(a, in, launchSign);
}

/// The kernel's `sign` import: a frame → the signing thread's identity (a CID).
pub const Launch = *const fn (Allocator, []const u8) anyerror![]u8;

fn launchSign(a: Allocator, frame: []const u8) anyerror![]u8 {
    return sk.sign(a, frame);
}

pub const Verdict = union(enum) { serve, refuse: []const u8 };

/// The four lines: whether `q`, called under `as` (the kernel's checked name; null: none), is served.
pub fn decide(a: Allocator, q: signer.Request, as: ?[]const u8) !Verdict {
    if (q.privileged == true) return .{ .refuse = "privileged requests are refused" };
    if (signer.open(q)) return .serve;
    if (as) |n| if (eql(u8, n, signer.ANY)) return .serve;
    const want = (try signer.nameFor(a, q)).?;
    const name = as orelse return .{ .refuse = try std.fmt.allocPrint(a, "level {d} is served only under a name: this request needs \"{s}\"", .{ q.level, want }) };
    const got = (try signer.normalName(a, name)) orelse
        return .{ .refuse = try std.fmt.allocPrint(a, "called as \"{s}\", which is no signer name", .{name}) };
    if (eql(u8, got, want)) return .serve;
    return .{ .refuse = try std.fmt.allocPrint(a, "called as \"{s}\": this request needs \"{s}\"", .{ name, want }) };
}

fn refused(a: Allocator, msg: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("error", cbor.string(msg));
    return m.value();
}

fn flag(in: Value, name: []const u8) bool {
    const f = in.get(name) orelse return false;
    return f == .bool and f.bool;
}

/// One call: the answer to write.
pub fn serve(a: Allocator, in: Value, launch: Launch) !Value {
    if (!eql(u8, Value.str(in.get("kind")) orelse "", "call"))
        return sk.report("the signer app is called (fn sign) and launches nothing otherwise");
    if (flag(in, "read")) return sk.report("the signer app is no read and launches nothing in one");
    if (flag(in, "check")) return sk.report("the signer app launches nothing in a check (key work is a signing thread, launched by a step)");
    if (!eql(u8, Value.str(in.get("fn")) orelse "", signer.FN)) return sk.report("the signer app answers the fn sign");
    const arg = cbor.decode(a, Value.bytesOf(in.get("arg")) orelse "") catch return refused(a, "the argument is not dag-cbor {frame: bytes}");
    const frame = Value.bytesOf(arg.get("frame")) orelse return refused(a, "the argument is not dag-cbor {frame: bytes}");
    var q = signer.decode(frame) catch |e| return refused(a, switch (e) {
        error.UnknownCall => "the frame's call is not a key operation",
        error.BadFrame => "the request frame does not decode",
    });
    // The protocol as the derivation reads it (BRC-43); one BRC-43 refuses is no protocol: refused
    // before anything is launched.
    if (!q.identity) q.protocol = signer.protocolName(a, q.protocol) catch |e| {
        if (e == error.OutOfMemory) return e;
        return refused(a, try std.fmt.allocPrint(a, "the protocol \"{s}\" is not a BRC-43 protocol name ({s})", .{ q.protocol, @errorName(e) }));
    };
    // Only the kernel writes the top-level `as` (a text); anything else is no name.
    switch (try decide(a, q, sk.asName(in))) {
        .refuse => |msg| return refused(a, msg),
        .serve => {},
    }
    const thread = launch(a, try signer.encode(a, q)) catch |e| {
        if (e == error.OutOfMemory) return e;
        return refused(a, try a.dupe(u8, sk.errorText(e)));
    };
    var m = cbor.MapBuilder.init(a);
    try m.put("thread", cbor.cidv(thread));
    return m.value();
}

// ---------------------------------------------------------------- tests
//
// Named by the guarantee each proves (skein plan-signing-thread.md, H; the rule above).

const testing = std.testing;

const ID: [33]u8 = hexT("03efe24af16da45a3e3ce3503b7b7172d64b16b28922011f8df970dd5bf6cc6be7");
const OTHER: [33]u8 = hexT("025e941cf6293fc6ef61a841166a3dc3f402e4728cf7e9aace1a530a954dbdce9e");
const THIRD: [33]u8 = hexT("02ad6efffb187ed2fb6f3b8ceba06ed8160774666f9f2dff8e720154a90f8c8d87");
/// The CID the mock `sign` answers (a dag-cbor sha2-256 CID).
const THREAD = [_]u8{ 0x01, 0x71, 0x12, 0x20 } ++ [_]u8{0xab} ** 32;

fn hexT(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

/// The mock `sign`: records what reached it; answers THREAD, or (refuse_next) the kernel's refusal.
var seen: std.ArrayList([]const u8) = .empty;
var seen_alloc: Allocator = undefined;
var refuse_next: ?[]const u8 = null;
fn mockSign(a: Allocator, frame: []const u8) anyerror![]u8 {
    try seen.append(seen_alloc, try seen_alloc.dupe(u8, frame));
    if (refuse_next) |why| {
        refuse_next = null;
        return sk.report(why);
    }
    return a.dupe(u8, &THREAD);
}

const T = struct {
    arena: std.heap.ArenaAllocator,
    fn init() T {
        return .{ .arena = std.heap.ArenaAllocator.init(testing.allocator) };
    }
    fn deinit(t: *T) void {
        seen = .empty;
        refuse_next = null;
        t.arena.deinit();
    }
    fn a(t: *T) Allocator {
        return t.arena.allocator();
    }
    /// A call input: kind, fn, arg {frame}, self.identity, as (if given), the check/read flags.
    const In = struct { kind: []const u8 = "call", func: []const u8 = "sign", frame: []const u8, as: ?[]const u8 = null, read: bool = false, check: bool = false, arg_as: bool = false };
    fn input(t: *T, opts: In) !Value {
        const al = t.a();
        var arg = cbor.MapBuilder.init(al);
        try arg.put("frame", .{ .bytes = opts.frame });
        if (opts.arg_as) try arg.put("as", cbor.string("*"));
        var m = cbor.MapBuilder.init(al);
        try m.put("kind", cbor.string(opts.kind));
        try m.put("fn", cbor.string(opts.func));
        try m.put("arg", .{ .bytes = try cbor.encode(al, arg.value()) });
        var self = cbor.MapBuilder.init(al);
        try self.put("identity", .{ .bytes = &ID });
        try m.put("self", self.value());
        if (opts.as) |n| try m.put("as", cbor.string(n));
        if (opts.read) try m.put("read", .{ .bool = true });
        if (opts.check) try m.put("check", .{ .bool = true });
        // A round trip through dag-cbor, as the kernel hands it over.
        return cbor.decode(al, try cbor.encode(al, m.value()));
    }
    fn run(t: *T, opts: In) !Value {
        seen_alloc = t.a();
        return serve(t.a(), try t.input(opts), mockSign);
    }
    fn frame(t: *T, q: signer.Request) ![]u8 {
        return signer.encode(t.a(), q);
    }
};

fn expectServed(v: Value) !void {
    if (Value.str(v.get("error"))) |e| {
        std.debug.print("refused: {s}\n", .{e});
        return error.TestUnexpectedRefusal;
    }
    try testing.expectEqualSlices(u8, &THREAD, Value.cidOf(v.get("thread")).?);
}
fn expectRefused(v: Value) !void {
    try testing.expect(Value.str(v.get("error")) != null);
    try testing.expect(v.get("thread") == null);
}

fn sig(level: u8, protocol: []const u8, cp: signer.Counterparty) signer.Request {
    return .{ .op = .create_signature, .level = level, .protocol = protocol, .key_id = "k", .counterparty = cp, .privileged = false, .hash = [_]u8{1} ** 32, .seek_permission = false };
}

test "a served request launches a signing thread: the answer is {thread}, never a frame" {
    var t = T.init();
    defer t.deinit();
    const f = try t.frame(sig(1, "amm pool", .anyone));
    const v = try t.run(.{ .frame = f, .as = "1/amm pool" });
    try expectServed(v);
    try testing.expect(v.get("frame") == null);
    try testing.expectEqual(@as(usize, 1), seen.items.len);
    try testing.expectEqualSlices(u8, f, seen.items[0]);
}

test "the kernel's refusal of `sign` is the answer's error" {
    var t = T.init();
    defer t.deinit();
    refuse_next = "sign: call 16 is not served";
    const v = try t.run(.{ .frame = try t.frame(sig(0, "open stuff", .anyone)) });
    try expectRefused(v);
    try testing.expectEqualStrings("sign: call 16 is not served", Value.str(v.get("error")).?);
}

test "level 0 is open: served with no name, and under any name" {
    var t = T.init();
    defer t.deinit();
    const f = try t.frame(sig(0, "open stuff", .anyone));
    try expectServed(try t.run(.{ .frame = f }));
    try expectServed(try t.run(.{ .frame = f, .as = "1/whatever" }));
    try testing.expectEqual(@as(usize, 2), seen.items.len);
}

test "the identity key needs no name (the kernel answers it); a privileged identity key is refused" {
    var t = T.init();
    defer t.deinit();
    try expectServed(try t.run(.{ .frame = &.{ 8, 0, 1, 0, 0xff, 0 } }));
    try testing.expectEqualSlices(u8, &.{ 8, 0, 1, 0, 0xff, 0 }, seen.items[0]);
    try expectRefused(try t.run(.{ .frame = &.{ 8, 0, 1, 1, 0xff, 0 }, .as = "*" }));
    try testing.expectEqual(@as(usize, 1), seen.items.len);
}

test "level 1: only under 1/<protocol>" {
    var t = T.init();
    defer t.deinit();
    const f = try t.frame(sig(1, "amm pool", .anyone));
    try expectRefused(try t.run(.{ .frame = f }));
    try testing.expectEqual(@as(usize, 0), seen.items.len);
    try expectServed(try t.run(.{ .frame = f, .as = "1/amm pool" }));
    try expectRefused(try t.run(.{ .frame = f, .as = "1/amm commission" }));
    try expectRefused(try t.run(.{ .frame = f, .as = "2/amm pool" }));
    try expectRefused(try t.run(.{ .frame = f, .as = "amm pool" }));
    // Any counterparty at level 1.
    try expectServed(try t.run(.{ .frame = try t.frame(sig(1, "amm pool", .{ .key = OTHER })), .as = "1/amm pool" }));
    try testing.expectEqual(@as(usize, 2), seen.items.len);
}

test "the protocol as the derivation reads it, in the name and in what `sign` gets" {
    var t = T.init();
    defer t.deinit();
    try expectServed(try t.run(.{ .frame = try t.frame(sig(1, " AMM Pool", .anyone)), .as = "1/amm pool" }));
    try expectServed(try t.run(.{ .frame = try t.frame(sig(2, "Certificate Signature ", .anyone)), .as = "2/ certificate signature" }));
    try testing.expectEqualStrings("amm pool", (try signer.decode(seen.items[0])).protocol);
    try testing.expectEqualStrings("certificate signature", (try signer.decode(seen.items[1])).protocol);
}

test "E \"a name BRC-43 refuses is no name\": a protocol BRC-43 refuses is refused before anything is launched, at every level and under `*`" {
    var t = T.init();
    defer t.deinit();
    for ([_][]const u8{ "x", "amm_pool", "amm  pool", "amm pool protocol", "a/b/c d" }) |p| {
        for ([_]u8{ 0, 1, 2 }) |level| {
            try expectRefused(try t.run(.{ .frame = try t.frame(sig(level, p, .anyone)) }));
            try expectRefused(try t.run(.{ .frame = try t.frame(sig(level, p, .anyone)), .as = "*" }));
        }
    }
    try expectRefused(try t.run(.{ .frame = try t.frame(sig(1, "x", .anyone)), .as = "1/x" }));
    try testing.expectEqual(@as(usize, 0), seen.items.len);
    const v = try t.run(.{ .frame = try t.frame(sig(2, "amm_pool", .anyone)), .as = "2/amm pool" });
    try testing.expectEqualStrings("the protocol \"amm_pool\" is not a BRC-43 protocol name (InvalidProtocolCharacter)", Value.str(v.get("error")).?);
}

test "S4 \"names are level + protocol; the other party is not checked\": one 2/certificate field encryption serves two different registrants, self and anyone" {
    var t = T.init();
    defer t.deinit();
    const name = "2/certificate field encryption";
    for ([_]signer.Counterparty{ .{ .key = OTHER }, .{ .key = THIRD }, .self, .anyone, .{ .key = ID }, .none }) |cp| {
        const q: signer.Request = .{ .op = .encrypt, .level = 2, .protocol = "certificate field encryption", .key_id = "f", .counterparty = cp, .data = "x" };
        try expectServed(try t.run(.{ .frame = try t.frame(q), .as = name }));
        try expectRefused(try t.run(.{ .frame = try t.frame(q) }));
        try expectRefused(try t.run(.{ .frame = try t.frame(q), .as = "2/certificate signature" }));
        try expectRefused(try t.run(.{ .frame = try t.frame(q), .as = "1/certificate field encryption" }));
    }
    // The counterparty reaches `sign` as the caller wrote it.
    try testing.expectEqualDeep(signer.Counterparty{ .key = OTHER }, (try signer.decode(seen.items[0])).counterparty);
    try testing.expectEqualDeep(signer.Counterparty{ .key = THIRD }, (try signer.decode(seen.items[1])).counterparty);
}

test "a name naming another party (the form before skein next) is no name" {
    var t = T.init();
    defer t.deinit();
    const f = try t.frame(sig(2, "auth message signature", .{ .key = OTHER }));
    try expectRefused(try t.run(.{ .frame = f, .as = "2/auth message signature/025e941cf6293fc6ef61a841166a3dc3f402e4728cf7e9aace1a530a954dbdce9e" }));
    try expectRefused(try t.run(.{ .frame = f, .as = "2/auth message signature/anyone" }));
    try expectRefused(try t.run(.{ .frame = f, .as = "2/auth message signature/self" }));
    try testing.expectEqual(@as(usize, 0), seen.items.len);
    try expectServed(try t.run(.{ .frame = f, .as = "2/auth message signature" }));
}

test "admin: `*` serves any purpose, never a privileged one" {
    var t = T.init();
    defer t.deinit();
    for ([_]signer.Request{ sig(1, "amm pool", .anyone), sig(2, "auth message signature", .{ .key = THIRD }), sig(2, "server hmac", .self) }) |q| {
        try expectServed(try t.run(.{ .frame = try t.frame(q), .as = "*" }));
    }
    var p = sig(2, "auth message signature", .{ .key = THIRD });
    p.privileged = true;
    try expectRefused(try t.run(.{ .frame = try t.frame(p), .as = "*" }));
    var l1 = sig(1, "amm pool", .anyone);
    l1.privileged = true;
    try expectRefused(try t.run(.{ .frame = try t.frame(l1), .as = "1/amm pool" }));
    try testing.expectEqual(@as(usize, 3), seen.items.len);
}

test "every key operation is gated the same way" {
    var t = T.init();
    defer t.deinit();
    const ops = [_]signer.Request{
        .{ .op = .get_public_key, .level = 1, .protocol = "amm commission", .key_id = "relay", .counterparty = .anyone, .for_self = true },
        .{ .op = .encrypt, .level = 1, .protocol = "amm commission", .key_id = "k", .counterparty = .self, .data = "p" },
        .{ .op = .decrypt, .level = 1, .protocol = "amm commission", .key_id = "k", .counterparty = .self, .data = "c" },
        .{ .op = .create_hmac, .level = 1, .protocol = "amm commission", .key_id = "k", .counterparty = .self, .data = "d" },
        sig(1, "amm commission", .anyone),
    };
    for (ops) |q| {
        const f = try t.frame(q);
        try expectRefused(try t.run(.{ .frame = f }));
        try expectRefused(try t.run(.{ .frame = f, .as = "1/amm pool" }));
        try expectServed(try t.run(.{ .frame = f, .as = "1/amm commission" }));
    }
    try testing.expectEqual(ops.len, seen.items.len);
    for (seen.items, ops) |s, q| try testing.expectEqual(q.op, (try signer.decode(s)).op);
}

test "a name in the argument is not a name" {
    var t = T.init();
    defer t.deinit();
    try expectRefused(try t.run(.{ .frame = try t.frame(sig(1, "amm pool", .anyone)), .arg_as = true }));
    try testing.expectEqual(@as(usize, 0), seen.items.len);
}

test "E \"no key work in a check or a read\": a call from a check or a read, a step, or another fn launches nothing" {
    var t = T.init();
    defer t.deinit();
    const f = try t.frame(sig(1, "amm pool", .anyone));
    try testing.expectError(error.Reported, t.run(.{ .frame = f, .as = "1/amm pool", .check = true }));
    try testing.expectError(error.Reported, t.run(.{ .frame = try t.frame(sig(0, "open stuff", .anyone)), .check = true }));
    try testing.expectError(error.Reported, t.run(.{ .frame = f, .as = "1/amm pool", .read = true }));
    try testing.expectError(error.Reported, t.run(.{ .kind = "step", .frame = f, .as = "1/amm pool" }));
    try testing.expectError(error.Reported, t.run(.{ .func = "wallet", .frame = f, .as = "1/amm pool" }));
    try testing.expectEqual(@as(usize, 0), seen.items.len);
}

test "frames that are no key operation, and names that are no names" {
    var t = T.init();
    defer t.deinit();
    try expectRefused(try t.run(.{ .frame = &.{ 9, 0 }, .as = "*" })); // revealCounterpartyKeyLinkage
    try expectRefused(try t.run(.{ .frame = &.{ 1, 0, 0 }, .as = "*" })); // createAction
    try expectRefused(try t.run(.{ .frame = &.{ 15, 0, 1 }, .as = "*" })); // short
    const f = try t.frame(sig(2, "x proto", .self));
    try expectRefused(try t.run(.{ .frame = f, .as = "2/" }));
    try expectRefused(try t.run(.{ .frame = f, .as = "3/x proto" }));
    try expectRefused(try t.run(.{ .frame = f, .as = "" }));
    try expectRefused(try t.run(.{ .frame = f, .as = "**" }));
    try testing.expectEqual(@as(usize, 0), seen.items.len);
}
