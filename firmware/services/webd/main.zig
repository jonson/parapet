//! parapet-webd: authenticated LAN camera dashboard (Zig 0.15).
//!
//!   parapet-webd -r ROMDIR -t RUNDIR -a APPDIR -x HOOK [-l ADDR] [-p PORT]
//!
//! Links libc (+ firmware/services/webd/c_bridge.c) for firmware/common/pwfile.h (crypt() SHA-512 $6$ + RTSP_HA1)
//! and ABI/macro-sensitive POSIX glue (SCM_RIGHTS, getifaddrs, fork/exec hook, accept4).

const std = @import("std");
const c = std.c;
const mem = std.mem;
const fmt = std.fmt;
const ascii = std.ascii;

// Embedded assets
const STYLE_CSS = @embedFile("assets/style.css");
const PASSWORD_JS = @embedFile("assets/passwords.js");
const LIVE_JS = @embedFile("assets/live.js");
const OTA_JS = @embedFile("assets/ota.js");

pub const design = struct {
    pub const tokens_css = @embedFile("tokens.css");
    pub const logo_svg = @embedFile("logo.svg");
    pub const favicon_svg = @embedFile("favicon.svg");
};

comptime {
    std.debug.assert(design.tokens_css.len > 0);
    std.debug.assert(design.logo_svg.len > 0);
    std.debug.assert(design.favicon_svg.len > 0);
}

// C bridge (firmware/services/webd/c_bridge.c -> firmware/common/pwfile.h + POSIX helpers)
extern "c" fn webd_pw_ok(pw: [*:0]const u8) c_int;
extern "c" fn webd_rtsp_password_ok(pw: [*:0]const u8) c_int;
extern "c" fn webd_rtsp_user_ok(u: [*:0]const u8) c_int;
extern "c" fn webd_pw_file(pw: [*:0]const u8, out: [*]u8, cap: usize) c_int;
extern "c" fn webd_pw_update_admin(old_file: [*:0]const u8, new_pw: [*:0]const u8, out: [*]u8, cap: usize) c_int;
extern "c" fn webd_pw_update_rtsp(old_file: [*:0]const u8, user: ?[*:0]const u8, pw: ?[*:0]const u8, out: [*]u8, cap: usize) c_int;
extern "c" fn webd_pw_check(file: [*:0]const u8, pw: [*:0]const u8) c_int;
extern "c" fn webd_setup_signals() void;
extern "c" fn webd_get_ipv4(out: [*]u8, cap: usize) c_int;
extern "c" fn webd_get_netmask(out: [*]u8, cap: usize) c_int;
extern "c" fn webd_live_send(sock_path: [*:0]const u8, fd: c_int, msg: [*]const u8, msg_len: usize) c_int;
extern "c" fn webd_hook(hook_path: [*:0]const u8, action: [*:0]const u8, arg: ?[*:0]const u8) c_int;
extern "c" fn webd_listen(addr: [*:0]const u8, port: c_int) c_int;
extern "c" fn webd_accept(ls: c_int, ip_out: *[16]u8) c_int;
extern "c" fn webd_statvfs(path: [*:0]const u8, total_kb: *u64, used_kb: *u64) c_int;
extern "c" fn webd_read_tail(path: [*:0]const u8, out: [*]u8, cap: usize) c_long;
extern "c" fn webd_dmesg(out: [*]u8, cap: usize) c_long;
extern "c" fn webd_time_fmt(utc_out: [*]u8, utc_cap: usize, local_out: [*]u8, local_cap: usize) void;

const REQ_MAX: usize = 16384;
const PAGE_MAX: usize = 98304; // the dashboard is ~64 KB (v36); dashPage refuses to send a cut-off page
const NSESS: usize = 4;
const MAX_KEYS: usize = 8;
const KEYS_MAX: usize = 8192;
const OTA_MAX: usize = 18 * 65536 - 3 * 256 + 144; // slot minus reserved pages plus signed header

var g_rom: []const u8 = "";
var g_run: []const u8 = "";
var g_app: []const u8 = "";
var g_hook: [:0]const u8 = "";
var g_idle: u64 = 1800;
const MAXAGE: u64 = 12 * 3600;

var g_page: [PAGE_MAX]u8 = undefined;
var g_reqbuf: [REQ_MAX + 1]u8 = undefined;

fn log(comptime format: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    w.writeAll("webd: ") catch {};
    w.print(format, args) catch {};
    w.writeByte('\n') catch {};
    _ = writeAll(c.STDERR_FILENO, w.buffered());
}

fn monoSec() u64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(.MONOTONIC, &ts);
    return if (ts.sec > 0) @intCast(ts.sec) else 0;
}

fn cStrSlice(buf: []const u8) []const u8 {
    return mem.sliceTo(buf, 0);
}

fn writeAll(fd: c_int, data: []const u8) bool {
    var off: usize = 0;
    while (off < data.len) {
        const rc = c.write(fd, data.ptr + off, data.len - off);
        if (rc < 0) {
            if (c._errno().* == @intFromEnum(c.E.INTR)) continue;
            return false;
        }
        if (rc == 0) return false;
        off += @intCast(rc);
    }
    return true;
}

fn readSome(fd: c_int, buf: []u8) isize {
    while (true) {
        const rc = c.read(fd, buf.ptr, buf.len);
        if (rc < 0 and c._errno().* == @intFromEnum(c.E.INTR)) continue;
        return rc;
    }
}

fn pathJoinZ(buf: []u8, dir: []const u8, name: []const u8) ?[:0]const u8 {
    return fmt.bufPrintZ(buf, "{s}/{s}", .{ dir, name }) catch null;
}

/// Whole file into buf (must fit strictly under buf.len - 1 so NUL-termination is guaranteed).
fn readFileBounded(path: [:0]const u8, buf: []u8) ?[]u8 {
    if (buf.len < 2) return null;
    const fd = c.open(path.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true });
    if (fd < 0) return null;
    defer _ = c.close(fd);
    var n: usize = 0;
    while (true) {
        const r = readSome(fd, buf[n .. buf.len - 1]);
        if (r < 0) return null;
        if (r == 0) break;
        n += @intCast(r);
        if (n == buf.len - 1) return null;
    }
    buf[n] = 0;
    return buf[0..n];
}

fn writeAtomic(path: [:0]const u8, data: []const u8, mode: c.mode_t) bool {
    var tmp_buf: [600]u8 = undefined;
    const tmp = fmt.bufPrintZ(&tmp_buf, "{s}.tmp", .{path}) catch return false;
    const fd = c.open(tmp.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, mode);
    if (fd < 0) return false;
    var ok_w = (c.fchmod(fd, mode) == 0);
    if (ok_w) ok_w = writeAll(fd, data);
    if (ok_w) ok_w = (c.fsync(fd) == 0);
    const closed = (c.close(fd) == 0);
    if (!ok_w or !closed) {
        _ = c.unlink(tmp.ptr);
        return false;
    }
    return c.rename(tmp.ptr, path.ptr) == 0;
}

fn kvGet(buf: []const u8, key: []const u8) ?[]const u8 {
    var it = mem.splitScalar(u8, buf, '\n');
    while (it.next()) |raw_line| {
        const line = mem.trimRight(u8, raw_line, "\r");
        if (line.len > key.len and mem.startsWith(u8, line, key) and line[key.len] == '=') {
            return line[key.len + 1 ..];
        }
    }
    return null;
}

fn copyTrunc(dst: []u8, src: []const u8) []const u8 {
    const n = @min(dst.len, src.len);
    @memcpy(dst[0..n], src[0..n]);
    return dst[0..n];
}

// ---------------------------------------------------------------- output & escaping
fn writeHtmlEsc(w: *std.Io.Writer, s: []const u8) void {
    for (s) |ch| {
        switch (ch) {
            '&' => w.writeAll("&amp;") catch {},
            '<' => w.writeAll("&lt;") catch {},
            '>' => w.writeAll("&gt;") catch {},
            '"' => w.writeAll("&quot;") catch {},
            '\'' => w.writeAll("&#39;") catch {},
            else => {
                const out_ch: u8 = if (ch < 0x20 or ch == 0x7f) '?' else ch;
                w.writeByte(out_ch) catch {};
            },
        }
    }
}

const SEC_HDRS =
    "Cache-Control: no-store\r\n" ++
    "X-Frame-Options: DENY\r\n" ++
    "X-Content-Type-Options: nosniff\r\n" ++
    "Referrer-Policy: same-origin\r\n" ++
    "Connection: close\r\n";

const CSP_HDR =
    "Content-Security-Policy: default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; " ++
    "script-src 'unsafe-inline'; connect-src 'self'; media-src blob:; form-action 'self'; frame-ancestors 'none'; " ++
    "base-uri 'none'\r\n";

fn respond(fd: c_int, status: []const u8, ctype: []const u8, extra: ?[]const u8, body: []const u8, head: bool) void {
    var hbuf: [1024]u8 = undefined;
    var hw = std.Io.Writer.fixed(&hbuf);
    hw.print("HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\n{s}{s}{s}\r\n", .{
        status,
        ctype,
        body.len,
        SEC_HDRS,
        if (mem.indexOf(u8, ctype, "html") != null) CSP_HDR else "",
        extra orelse "",
    }) catch return;
    if (writeAll(fd, hw.buffered()) and !head and body.len > 0) {
        _ = writeAll(fd, body);
    }
}

fn redirect(fd: c_int, to: []const u8, extra: ?[]const u8) void {
    var hbuf: [512]u8 = undefined;
    var hw = std.Io.Writer.fixed(&hbuf);
    hw.print("Location: {s}\r\n{s}", .{ to, extra orelse "" }) catch return;
    respond(fd, "303 See Other", "text/plain", hw.buffered(), "", false);
}

// ---------------------------------------------------------------- sessions & lockout
const Session = struct {
    active: bool = false,
    id: [32]u8 = undefined,
    tok: [32]u8 = undefined,
    born: u64 = 0,
    last: u64 = 0,
    use: u64 = 0,

    fn clear(self: *Session) void {
        @memset(mem.asBytes(self), 0);
    }
};

var g_sessions: [NSESS]Session = [_]Session{.{}} ** NSESS;
var g_uses: u64 = 0;

fn randHex32(out: *[32]u8) bool {
    var r: [16]u8 = undefined;
    const fd = c.open("/dev/urandom", .{ .ACCMODE = .RDONLY, .CLOEXEC = true });
    if (fd < 0) return false;
    defer _ = c.close(fd);
    var got: usize = 0;
    while (got < r.len) {
        const n = readSome(fd, r[got..]);
        if (n <= 0) return false;
        got += @intCast(n);
    }
    const hex = "0123456789abcdef";
    for (r, 0..) |b, i| {
        out[2 * i] = hex[b >> 4];
        out[2 * i + 1] = hex[b & 0xf];
    }
    return true;
}

fn ctEq32(a: []const u8, b: *const [32]u8) bool {
    if (a.len != 32) return false;
    return std.crypto.timing_safe.eql([32]u8, a[0..32].*, b.*);
}

fn sessExpire() void {
    const t = monoSec();
    for (&g_sessions) |*s| {
        if (s.active and (t -| s.last > g_idle or t -| s.born > MAXAGE)) {
            s.clear();
        }
    }
}

fn isLowerHex(s: []const u8) bool {
    for (s) |ch| {
        if (!((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'))) return false;
    }
    return true;
}

fn sessFind(cookie: []const u8) ?*Session {
    sessExpire();
    var pos: usize = 0;
    while (mem.indexOfPos(u8, cookie, pos, "psid=")) |idx| {
        pos = idx + 5;
        if (idx > 0 and cookie[idx - 1] != ' ' and cookie[idx - 1] != ';') continue;
        const rest = cookie[pos..];
        var vlen: usize = 0;
        while (vlen < rest.len and ((rest[vlen] >= '0' and rest[vlen] <= '9') or (rest[vlen] >= 'a' and rest[vlen] <= 'f'))) : (vlen += 1) {}
        if (vlen != 32) continue;
        const v = rest[0..32];
        for (&g_sessions) |*s| {
            if (s.active and ctEq32(v, &s.id)) {
                s.last = monoSec();
                g_uses += 1;
                s.use = g_uses;
                return s;
            }
        }
    }
    return null;
}

fn sessNew() ?*Session {
    sessExpire();
    var target: *Session = &g_sessions[0];
    for (&g_sessions) |*s| {
        if (!s.active) {
            target = s;
            break;
        }
        if (s.use < target.use) target = s;
    }
    target.clear();
    if (!randHex32(&target.id) or !randHex32(&target.tok)) {
        target.clear();
        return null;
    }
    const now = monoSec();
    target.active = true;
    target.born = now;
    target.last = now;
    g_uses += 1;
    target.use = g_uses;
    return target;
}

var g_fails: [10]u64 = [_]u64{0} ** 10;
var g_locked_until: u64 = 0;

fn loginLocked() bool {
    return g_locked_until != 0 and monoSec() < g_locked_until;
}

fn loginFailed() void {
    var i: usize = g_fails.len - 1;
    while (i > 0) : (i -= 1) {
        g_fails[i] = g_fails[i - 1];
    }
    g_fails[0] = monoSec() + 1; // +1: 0 means no failure
    if (g_fails[9] != 0 and g_fails[0] -| g_fails[9] < 60) {
        g_locked_until = monoSec() + 60;
        @memset(&g_fails, 0);
        log("10 wrong passwords within a minute: logins locked for 60 s", .{});
    }
}

// ---------------------------------------------------------------- requests
const Req = struct {
    method: []const u8 = "",
    path: []const u8 = "",
    query: []const u8 = "",
    peer: []const u8 = "",
    cookie: []const u8 = "",
    origin: []const u8 = "",
    host: []const u8 = "",
    accept: []const u8 = "",
    auth: []const u8 = "",
    body: []const u8 = "",
    blen: usize = 0,
    received: usize = 0,
    upload_token: []const u8 = "",
};

fn isAjax(r: *const Req) bool {
    return mem.indexOf(u8, r.accept, "application/json") != null;
}

fn hdrGet(head: []const u8, name: []const u8) []const u8 {
    var pos: usize = 0;
    while (mem.indexOfPos(u8, head, pos, "\r\n")) |idx| {
        const line_start = idx + 2;
        if (line_start >= head.len) break;
        const line_end = mem.indexOfPos(u8, head, line_start, "\r\n") orelse head.len;
        const line = head[line_start..line_end];
        pos = line_end;
        if (line.len > name.len and ascii.eqlIgnoreCase(line[0..name.len], name) and line[name.len] == ':') {
            return mem.trimLeft(u8, line[name.len + 1 ..], " \t");
        }
    }
    return "";
}

fn readReq(fd: c_int, r: *Req) u16 {
    var n: usize = 0;
    var hdr_end: ?usize = null;
    while (hdr_end == null) {
        if (n == REQ_MAX) return 413;
        const k = readSome(fd, g_reqbuf[n..REQ_MAX]);
        if (k <= 0) return 408;
        n += @intCast(k);
        hdr_end = mem.indexOf(u8, g_reqbuf[0..n], "\r\n\r\n");
    }
    const hend = hdr_end.?;
    const hl = hend + 4;
    const head = g_reqbuf[0..hend];

    // Request line: METHOD TARGET HTTP/1.x
    const rl_end = mem.indexOf(u8, head, "\r\n") orelse head.len;
    const rline = head[0..rl_end];
    var parts = mem.tokenizeScalar(u8, rline, ' ');
    const method = parts.next() orelse return 400;
    const target = parts.next() orelse return 400;
    const version = parts.next() orelse return 400;
    if (method.len > 7 or target.len == 0 or target.len > 255 or target[0] != '/') return 400;
    if (!mem.startsWith(u8, version, "HTTP/1.") or version.len != 8) return 400;

    r.method = method;
    if (mem.indexOfScalar(u8, target, '?')) |qidx| {
        const p = target[0..qidx];
        if (p.len >= 96) return 400;
        r.path = p;
        const q = target[qidx + 1 ..];
        r.query = q[0..@min(q.len, 127)];
    } else {
        if (target.len >= 96) return 400;
        r.path = target;
        r.query = "";
    }

    r.cookie = hdrGet(head, "Cookie");
    if (r.cookie.len > 511) r.cookie = r.cookie[0..511];
    r.origin = hdrGet(head, "Origin");
    if (r.origin.len > 127) r.origin = r.origin[0..127];
    r.host = hdrGet(head, "Host");
    if (r.host.len > 127) r.host = r.host[0..127];
    r.accept = hdrGet(head, "Accept");
    if (r.accept.len > 127) r.accept = r.accept[0..127];
    r.auth = hdrGet(head, "Authorization");
    if (r.auth.len > 127) r.auth = r.auth[0..127];
    const cl = hdrGet(head, "Content-Length");

    if (mem.eql(u8, r.path, "/firmware") and mem.eql(u8, r.method, "POST")) {
        const te = hdrGet(head, "Transfer-Encoding");
        if (te.len > 0 or cl.len == 0) return 400;
        for (cl) |ch| {
            if (ch < '0' or ch > '9') return 400;
        }
        const length = fmt.parseInt(usize, cl, 10) catch return 413;
        if (length > OTA_MAX) return 413;
        if (length < 1028 or n - hl > length) return 400;
        r.upload_token = hdrGet(head, "X-CSRF-Token");
        r.body = g_reqbuf[hl..n];
        r.received = n - hl;
        r.blen = length;
        return 0;
    }

    var want: usize = 0;
    if (cl.len > 0) {
        const signed_want = fmt.parseInt(isize, cl, 10) catch return 413;
        if (signed_want < 0) return 413;
        want = @intCast(signed_want);
    }
    if (want > REQ_MAX - hl) return 413;
    while (n < hl + want) {
        const k = readSome(fd, g_reqbuf[n .. hl + want]);
        if (k <= 0) return 408;
        n += @intCast(k);
    }
    r.body = g_reqbuf[hl .. hl + want];
    r.blen = want;
    r.received = want;
    return 0;
}

fn hexVal(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}

const FormResult = union(enum) {
    absent,
    invalid,
    found: [:0]const u8,
};

fn formGet(r: *const Req, key: []const u8, out: []u8) FormResult {
    if (out.len == 0) return .invalid;
    var it = mem.splitScalar(u8, r.body, '&');
    while (it.next()) |pair| {
        if (pair.len > key.len and mem.startsWith(u8, pair, key) and pair[key.len] == '=') {
            const v = pair[key.len + 1 ..];
            var o: usize = 0;
            var i: usize = 0;
            while (i < v.len) : (i += 1) {
                var ch = v[i];
                if (ch == '+') {
                    ch = ' ';
                } else if (ch == '%') {
                    if (i + 2 >= v.len) return .invalid;
                    const hi = hexVal(v[i + 1]) orelse return .invalid;
                    const lo = hexVal(v[i + 2]) orelse return .invalid;
                    ch = (hi << 4) | lo;
                    i += 2;
                }
                if (ch == 0 or o + 1 >= out.len) return .invalid;
                out[o] = ch;
                o += 1;
            }
            out[o] = 0;
            return .{ .found = out[0..o :0] };
        }
    }
    out[0] = 0;
    return .absent;
}

// ---------------------------------------------------------------- hook
fn runHook(action: [:0]const u8, arg: ?[:0]const u8) c_int {
    const rc = webd_hook(g_hook.ptr, action.ptr, if (arg) |a| a.ptr else null);
    if (arg) |a| {
        log("hook {s} {s} -> {d}", .{ action, a, rc });
    } else {
        log("hook {s} -> {d}", .{ action, rc });
    }
    return rc;
}

// ---------------------------------------------------------------- settings
const Setting = struct {
    key: []const u8,
    title: []const u8,
    vals: []const []const u8,
    labels: []const []const u8,
    def: []const u8,
    hint: []const u8,
};

const SETTINGS = [_]Setting{
    .{
        .key = "DAYNIGHT",
        .title = "Day / night",
        .vals = &.{ "auto", "day", "night" },
        .labels = &.{ "Auto", "Day", "Night" },
        .def = "auto",
        .hint = "Auto switches to night after about 8 seconds of darkness and back when real light returns.",
    },
    .{
        .key = "DNSENS",
        .title = "Switch to night",
        .vals = &.{ "early", "normal", "late" },
        .labels = &.{ "Early (70%)", "Normal (85%)", "Late (95%)" },
        .def = "normal",
        .hint = "Auto-Exposure (AE) measures how hard the sensor works to brighten the image: 0% is bright daylight, 100% is pitch dark. In Auto mode, night mode activates when AE stays above this threshold (Early 70% favours night near porch lights).",
    },
    .{
        .key = "IRLED",
        .title = "Infrared at night",
        .vals = &.{ "auto", "off" },
        .labels = &.{ "On", "Off" },
        .def = "auto",
        .hint = "Off: at night the camera sees only the light already there.",
    },
    .{
        .key = "NIGHTPICTURE",
        .title = "Night image",
        .vals = &.{ "mono", "colour" },
        .labels = &.{ "Black and white", "Colour" },
        .def = "mono",
        .hint = "Infrared light makes colours look pink: black and white is usually clearer.",
    },
    .{
        .key = "ORIENTATION",
        .title = "Orientation",
        .vals = &.{ "normal", "180", "mirror", "flip" },
        .labels = &.{ "Normal", "180°", "Mirror", "Flip" },
        .def = "normal",
        .hint = "SC3336P sensor orientation (updates live without reboot).",
    },
    .{
        .key = "FLICKER",
        .title = "Anti-flicker",
        .vals = &.{ "60hz", "50hz", "off" },
        .labels = &.{ "60 Hz", "50 Hz", "Off" },
        .def = "60hz",
        .hint = "Match AC mains frequency to prevent indoor banding.",
    },
    .{
        .key = "WHITELIGHT",
        .title = "Spotlight",
        .vals = &.{ "off", "on" },
        .labels = &.{ "Off", "On" },
        .def = "off",
        .hint = "Built-in front white LEDs (GPIO27). While on, infrared LEDs stay off.",
    },
    .{
        .key = "LED",
        .title = "Status light",
        .vals = &.{ "off", "on" },
        .labels = &.{ "Off", "On" },
        .def = "off",
        .hint = "",
    },
    .{
        .key = "SSHPW",
        .title = "SSH password login",
        .vals = &.{ "off", "on" },
        .labels = &.{ "Off", "On" },
        .def = "off",
        .hint = "Off: SSH takes only the keys below. On: also root with the camera password.",
    },
};

fn confVal(s: *const Setting) []const u8 {
    var pbuf: [512]u8 = undefined;
    var cbuf: [1024]u8 = undefined;
    const p = pathJoinZ(&pbuf, g_rom, "dashboard.conf") orelse return s.def;
    const data = readFileBounded(p, &cbuf) orelse return s.def;
    if (kvGet(data, s.key)) |v| {
        for (s.vals) |allowed| {
            if (mem.eql(u8, v, allowed)) return allowed;
        }
    }
    return s.def;
}

fn setFind(key: []const u8) ?*const Setting {
    for (&SETTINGS) |*s| {
        if (mem.eql(u8, s.key, key)) return s;
    }
    return null;
}

// ---------------------------------------------------------------- SSH keys
const ED25519_HDR = "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20";

const KeyInfo = struct {
    ok: bool = false,
    fp_buf: [64]u8 = undefined,
    fp_len: usize = 0,
    comment_buf: [128]u8 = undefined,
    comment_len: usize = 0,

    fn fp(self: *const KeyInfo) []const u8 {
        return self.fp_buf[0..self.fp_len];
    }
    fn comment(self: *const KeyInfo) []const u8 {
        return self.comment_buf[0..self.comment_len];
    }
};

fn keyParse(line: []const u8, blob_out: ?*[51]u8) KeyInfo {
    var k: KeyInfo = .{};
    if (!mem.startsWith(u8, line, "ssh-ed25519 ")) return k;
    const rest = line[12..];
    const b64_end = mem.indexOfAny(u8, rest, " \t\r\n") orelse rest.len;
    const b64_slice = rest[0..b64_end];
    if (b64_slice.len == 0 or b64_slice.len % 4 != 0) return k;
    const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(b64_slice) catch return k;
    if (decoded_len != 51) return k;
    var blob: [51]u8 = undefined;
    std.base64.standard.Decoder.decode(&blob, b64_slice) catch return k;
    if (!mem.eql(u8, blob[0..19], ED25519_HDR)) return k;

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&blob, &digest, .{});
    const prefix = "SHA256:";
    @memcpy(k.fp_buf[0..prefix.len], prefix);
    const enc = std.base64.standard_no_pad.Encoder.encode(k.fp_buf[prefix.len..], &digest);
    k.fp_len = prefix.len + enc.len;

    const cm = mem.trimLeft(u8, rest[b64_end..], " \t");
    const cl = @min(cm.len, k.comment_buf.len - 1);
    @memcpy(k.comment_buf[0..cl], cm[0..cl]);
    k.comment_len = cl;

    if (blob_out) |bo| bo.* = blob;
    k.ok = true;
    return k;
}

const KeysList = struct {
    buf: [KEYS_MAX]u8 = undefined,
    lines: [32][]const u8 = undefined,
    count: usize = 0,
};

fn keysLoad(kl: *KeysList) void {
    kl.count = 0;
    var pbuf: [512]u8 = undefined;
    const p = pathJoinZ(&pbuf, g_rom, "authorized_keys") orelse return;
    const data = readFileBounded(p, &kl.buf) orelse return;
    var it = mem.splitScalar(u8, data, '\n');
    while (it.next()) |raw| {
        if (kl.count >= kl.lines.len) break;
        const trimmed_end = mem.trimRight(u8, raw, "\r \t");
        if (trimmed_end.len == 0) continue;
        const first_non_ws = mem.trimLeft(u8, trimmed_end, " \t");
        if (first_non_ws.len == 0 or first_non_ws[0] == '#') continue;
        kl.lines[kl.count] = trimmed_end;
        kl.count += 1;
    }
}

fn keysSave(kl: *const KeysList, skip: ?usize, add: ?[]const u8) bool {
    var out: [KEYS_MAX]u8 = undefined;
    var w = std.Io.Writer.fixed(&out);
    for (kl.lines[0..kl.count], 0..) |line, i| {
        if (skip != null and skip.? == i) continue;
        w.writeAll(line) catch return false;
        w.writeByte('\n') catch return false;
    }
    if (add) |a| {
        w.writeAll(a) catch return false;
        w.writeByte('\n') catch return false;
    }
    var pbuf: [512]u8 = undefined;
    const p = pathJoinZ(&pbuf, g_rom, "authorized_keys") orelse return false;
    return writeAtomic(p, w.buffered(), 0o600);
}

fn keyCount() usize {
    var kl: KeysList = .{};
    keysLoad(&kl);
    var count: usize = 0;
    for (kl.lines[0..kl.count]) |line| {
        if (keyParse(line, null).ok) count += 1;
    }
    return count;
}

// ---------------------------------------------------------------- status
const Status = struct {
    name_buf: [64]u8 = undefined,
    name_len: usize = 0,
    addr_buf: [16]u8 = undefined,
    addr_len: usize = 0,
    mask_buf: [16]u8 = undefined,
    mask_len: usize = 0,
    gw_buf: [16]u8 = undefined,
    gw_len: usize = 0,
    dns_buf: [64]u8 = undefined,
    dns_len: usize = 0,
    mac_buf: [20]u8 = undefined,
    mac_len: usize = 0,
    bssid_buf: [20]u8 = undefined,
    bssid_len: usize = 0,
    wifi_state_buf: [96]u8 = undefined,
    wifi_state_len: usize = 0,
    net_mode_buf: [8]u8 = undefined,
    net_mode_len: usize = 0,
    static_ip_buf: [16]u8 = undefined,
    static_ip_len: usize = 0,
    static_mask_buf: [16]u8 = undefined,
    static_mask_len: usize = 0,
    static_gw_buf: [16]u8 = undefined,
    static_gw_len: usize = 0,
    static_dns_buf: [64]u8 = undefined,
    static_dns_len: usize = 0,
    tz_buf: [48]u8 = undefined,
    tz_len: usize = 0,
    ntp_cfg_buf: [128]u8 = undefined,
    ntp_cfg_len: usize = 0,
    time_utc_buf: [32]u8 = undefined,
    time_utc_len: usize = 0,
    time_local_buf: [40]u8 = undefined,
    time_local_len: usize = 0,
    ntp_state_buf: [16]u8 = undefined,
    ntp_state_len: usize = 0,
    ntp_srv_buf: [64]u8 = undefined,
    ntp_srv_len: usize = 0,
    ntp_off_buf: [20]u8 = undefined,
    ntp_off_len: usize = 0,
    ntp_rtt_buf: [20]u8 = undefined,
    ntp_rtt_len: usize = 0,
    ntp_synced_buf: [32]u8 = undefined,
    ntp_synced_len: usize = 0,
    ntp_err_buf: [96]u8 = undefined,
    ntp_err_len: usize = 0,
    wd_wdt_buf: [16]u8 = undefined,
    wd_wdt_len: usize = 0,
    wd_timeout: i32 = 0,
    wd_stream_buf: [16]u8 = undefined,
    wd_stream_len: usize = 0,
    wd_wifi_buf: [16]u8 = undefined,
    wd_wifi_len: usize = 0,
    wd_restarts: i32 = 0,
    wd_recovers: i32 = 0,
    wd_nw_fails: i32 = 0,
    nw_enabled: bool = false,
    nw_target_buf: [64]u8 = undefined,
    nw_target_len: usize = 0,
    nw_interval: i32 = 60,
    nw_fails: i32 = 5,
    syslog_on: bool = false,
    syslog_host_buf: [64]u8 = undefined,
    syslog_host_len: usize = 0,
    syslog_port: i32 = 514,
    ssid_buf: [96]u8 = undefined,
    ssid_len: usize = 0,
    version_buf: [128]u8 = undefined,
    version_len: usize = 0,
    daynight_buf: [8]u8 = undefined,
    daynight_len: usize = 0,
    mode_buf: [24]u8 = undefined,
    mode_len: usize = 0,
    picture_buf: [8]u8 = undefined,
    picture_len: usize = 0,
    irled_buf: [8]u8 = undefined,
    irled_len: usize = 0,
    whitelight_buf: [8]u8 = undefined,
    whitelight_len: usize = 0,
    ae_buf: [16]u8 = undefined,
    ae_len: usize = 0,
    orient_buf: [12]u8 = undefined,
    orient_len: usize = 0,
    flicker_buf: [12]u8 = undefined,
    flicker_len: usize = 0,
    dnsens_buf: [12]u8 = undefined,
    dnsens_len: usize = 0,
    encoder_buf: [16]u8 = undefined,
    encoder_len: usize = 0,
    fps_buf: [16]u8 = undefined,
    fps_len: usize = 0,
    kbps_buf: [16]u8 = undefined,
    kbps_len: usize = 0,
    ch1_fps_buf: [16]u8 = undefined,
    ch1_fps_len: usize = 0,
    ch1_kbps_buf: [16]u8 = undefined,
    ch1_kbps_len: usize = 0,
    clients_buf: [12][64]u8 = undefined,
    clients_len: [12]usize = [_]usize{0} ** 12,
    nclients: usize = 0,
    signal: i32 = 0,
    rtsp: i32 = 0,
    rtsp_pending: i32 = 0,
    rtsp_idle: i32 = 0,
    rtsp_rejections: u64 = 0,
    ch0_rtsp: i32 = 0,
    ch1_rtsp: i32 = 0,
    raw: i32 = 0,
    uptime: i64 = 0,
    mem_kb: i64 = 0,
    mem_total_kb: i64 = 0,
    mem_free_kb: i64 = 0,
    mem_cache_kb: i64 = 0,
    rom_total_kb: u64 = 0,
    rom_used_kb: u64 = 0,
    tmp_total_kb: u64 = 0,
    tmp_used_kb: u64 = 0,

    fn name(self: *const Status) []const u8 {
        return self.name_buf[0..self.name_len];
    }
    fn addr(self: *const Status) []const u8 {
        return self.addr_buf[0..self.addr_len];
    }
    fn netmask(self: *const Status) []const u8 {
        return self.mask_buf[0..self.mask_len];
    }
    fn gateway(self: *const Status) []const u8 {
        return self.gw_buf[0..self.gw_len];
    }
    fn dns(self: *const Status) []const u8 {
        return self.dns_buf[0..self.dns_len];
    }
    fn mac(self: *const Status) []const u8 {
        return self.mac_buf[0..self.mac_len];
    }
    fn bssid(self: *const Status) []const u8 {
        return self.bssid_buf[0..self.bssid_len];
    }
    fn wifiState(self: *const Status) []const u8 {
        return self.wifi_state_buf[0..self.wifi_state_len];
    }
    fn netMode(self: *const Status) []const u8 {
        return if (self.net_mode_len > 0) self.net_mode_buf[0..self.net_mode_len] else "dhcp";
    }
    fn staticIp(self: *const Status) []const u8 {
        return self.static_ip_buf[0..self.static_ip_len];
    }
    fn staticMask(self: *const Status) []const u8 {
        return self.static_mask_buf[0..self.static_mask_len];
    }
    fn staticGw(self: *const Status) []const u8 {
        return self.static_gw_buf[0..self.static_gw_len];
    }
    fn staticDns(self: *const Status) []const u8 {
        return self.static_dns_buf[0..self.static_dns_len];
    }
    fn timezone(self: *const Status) []const u8 {
        return if (self.tz_len > 0) self.tz_buf[0..self.tz_len] else "UTC";
    }
    fn ntpServers(self: *const Status) []const u8 {
        return self.ntp_cfg_buf[0..self.ntp_cfg_len];
    }
    fn timeUtc(self: *const Status) []const u8 {
        return self.time_utc_buf[0..self.time_utc_len];
    }
    fn timeLocal(self: *const Status) []const u8 {
        return self.time_local_buf[0..self.time_local_len];
    }
    fn ntpState(self: *const Status) []const u8 {
        return if (self.ntp_state_len > 0) self.ntp_state_buf[0..self.ntp_state_len] else "unsynced";
    }
    fn ntpServer(self: *const Status) []const u8 {
        return self.ntp_srv_buf[0..self.ntp_srv_len];
    }
    fn ntpOffsetMs(self: *const Status) []const u8 {
        return self.ntp_off_buf[0..self.ntp_off_len];
    }
    fn ntpRttMs(self: *const Status) []const u8 {
        return self.ntp_rtt_buf[0..self.ntp_rtt_len];
    }
    fn ntpSyncedUtc(self: *const Status) []const u8 {
        return self.ntp_synced_buf[0..self.ntp_synced_len];
    }
    fn ntpError(self: *const Status) []const u8 {
        return self.ntp_err_buf[0..self.ntp_err_len];
    }
    fn wdWdt(self: *const Status) []const u8 {
        return if (self.wd_wdt_len > 0) self.wd_wdt_buf[0..self.wd_wdt_len] else "inactive";
    }
    fn wdStream(self: *const Status) []const u8 {
        return if (self.wd_stream_len > 0) self.wd_stream_buf[0..self.wd_stream_len] else "?";
    }
    fn wdWifi(self: *const Status) []const u8 {
        return if (self.wd_wifi_len > 0) self.wd_wifi_buf[0..self.wd_wifi_len] else "?";
    }
    fn nwTarget(self: *const Status) []const u8 {
        return self.nw_target_buf[0..self.nw_target_len];
    }
    fn syslogHost(self: *const Status) []const u8 {
        return self.syslog_host_buf[0..self.syslog_host_len];
    }
    fn ssid(self: *const Status) []const u8 {
        return self.ssid_buf[0..self.ssid_len];
    }
    fn version(self: *const Status) []const u8 {
        return self.version_buf[0..self.version_len];
    }
    fn daynight(self: *const Status) []const u8 {
        return self.daynight_buf[0..self.daynight_len];
    }
    fn mode(self: *const Status) []const u8 {
        return self.mode_buf[0..self.mode_len];
    }
    fn picture(self: *const Status) []const u8 {
        return self.picture_buf[0..self.picture_len];
    }
    fn irled(self: *const Status) []const u8 {
        return self.irled_buf[0..self.irled_len];
    }
    fn whitelight(self: *const Status) []const u8 {
        return if (self.whitelight_len > 0) self.whitelight_buf[0..self.whitelight_len] else "off";
    }
    fn ae(self: *const Status) []const u8 {
        return self.ae_buf[0..self.ae_len];
    }
    fn orientation(self: *const Status) []const u8 {
        return self.orient_buf[0..self.orient_len];
    }
    fn flicker(self: *const Status) []const u8 {
        return self.flicker_buf[0..self.flicker_len];
    }
    fn dnsens(self: *const Status) []const u8 {
        return self.dnsens_buf[0..self.dnsens_len];
    }
    fn encoder(self: *const Status) []const u8 {
        return self.encoder_buf[0..self.encoder_len];
    }
    fn fps(self: *const Status) []const u8 {
        return self.fps_buf[0..self.fps_len];
    }
    fn kbps(self: *const Status) []const u8 {
        return self.kbps_buf[0..self.kbps_len];
    }
    fn ch1_fps(self: *const Status) []const u8 {
        return self.ch1_fps_buf[0..self.ch1_fps_len];
    }
    fn ch1_kbps(self: *const Status) []const u8 {
        return self.ch1_kbps_buf[0..self.ch1_kbps_len];
    }
    fn client(self: *const Status, i: usize) []const u8 {
        return self.clients_buf[i][0..self.clients_len[i]];
    }
};

fn setField(dst: []u8, len_out: *usize, src: []const u8) void {
    const n = @min(dst.len, src.len);
    @memcpy(dst[0..n], src[0..n]);
    len_out.* = n;
}

fn wifiSsid(dst: []u8, len_out: *usize) void {
    len_out.* = 0;
    var pbuf: [512]u8 = undefined;
    var buf: [2048]u8 = undefined;
    const p = pathJoinZ(&pbuf, g_rom, "wpa_supplicant.conf") orelse return;
    const data = readFileBounded(p, &buf) orelse return;
    var pos: usize = 0;
    while (mem.indexOfPos(u8, data, pos, "ssid=")) |idx| {
        pos = idx + 5;
        if (idx > 0 and data[idx - 1] != '\n' and data[idx - 1] != '\t' and data[idx - 1] != ' ') continue;
        const v = data[pos..];
        if (v.len == 0) return;
        var o: usize = 0;
        if (v[0] == '"') {
            var i: usize = 1;
            while (i < v.len and v[i] != '"' and v[i] != '\n' and o < dst.len) : (i += 1) {
                dst[o] = v[i];
                o += 1;
            }
        } else {
            var i: usize = 0;
            while (i + 1 < v.len and o < dst.len) : (i += 2) {
                const hi = hexVal(v[i]) orelse break;
                const lo = hexVal(v[i + 1]) orelse break;
                dst[o] = (hi << 4) | lo;
                o += 1;
            }
        }
        len_out.* = o;
        return;
    }
}

fn parseLeadingInt(comptime T: type, s: []const u8) ?T {
    const t = mem.trimLeft(u8, s, " \t");
    var end: usize = 0;
    if (end < t.len and (t[end] == '-' or t[end] == '+')) end += 1;
    const start_digits = end;
    while (end < t.len and t[end] >= '0' and t[end] <= '9') : (end += 1) {}
    if (end == start_digits) return null;
    return fmt.parseInt(T, t[0..end], 10) catch null;
}

fn roundHalfEven(x: f64) i64 {
    const f = @floor(x);
    const diff = x - f;
    const fi: i64 = @intFromFloat(f);
    if (diff > 0.5) return fi + 1;
    if (diff < 0.5) return fi;
    return if (@mod(fi, 2) == 0) fi else fi + 1;
}

fn meminfoVal(data: []const u8, key: []const u8) ?i64 {
    const idx = mem.indexOf(u8, data, key) orelse return null;
    const after = data[idx + key.len ..];
    return parseLeadingInt(i64, after);
}

fn statusGet(s: *Status) void {
    s.* = .{};
    var hbuf: [64]u8 = [_]u8{0} ** 64;
    if (c.gethostname(&hbuf, hbuf.len - 1) == 0) {
        setField(&s.name_buf, &s.name_len, cStrSlice(&hbuf));
    }
    var ipbuf: [16]u8 = [_]u8{0} ** 16;
    if (webd_get_ipv4(&ipbuf, ipbuf.len) == 0) {
        setField(&s.addr_buf, &s.addr_len, cStrSlice(&ipbuf));
    }
    var mkbuf: [16]u8 = [_]u8{0} ** 16;
    if (webd_get_netmask(&mkbuf, mkbuf.len) == 0) {
        setField(&s.mask_buf, &s.mask_len, cStrSlice(&mkbuf));
    }
    wifiSsid(&s.ssid_buf, &s.ssid_len);

    var buf: [4096]u8 = undefined;
    var pbuf: [512]u8 = undefined;

    if (readFileBounded("/proc/net/route", &buf)) |data| {
        var it = mem.splitScalar(u8, data, '\n');
        _ = it.next(); // header
        while (it.next()) |raw_line| {
            var toks = mem.tokenizeAny(u8, mem.trimRight(u8, raw_line, "\r"), " \t");
            const iface = toks.next() orelse continue;
            const dest = toks.next() orelse continue;
            const gw_hex = toks.next() orelse continue;
            const fl_hex = toks.next() orelse continue;
            if (!mem.eql(u8, dest, "00000000")) continue;
            const fl = fmt.parseInt(u32, fl_hex, 16) catch continue;
            if ((fl & 0x2) == 0) continue;
            const gwu = fmt.parseInt(u32, gw_hex, 16) catch continue;
            var gstr: [16]u8 = undefined;
            const gs = fmt.bufPrint(&gstr, "{d}.{d}.{d}.{d}", .{
                gwu & 0xff, (gwu >> 8) & 0xff, (gwu >> 16) & 0xff, (gwu >> 24) & 0xff,
            }) catch continue;
            setField(&s.gw_buf, &s.gw_len, gs);
            if (mem.eql(u8, iface, "wlan0")) break;
        }
    }
    if (readFileBounded("/etc/resolv.conf", &buf)) |data| {
        var dw = std.Io.Writer.fixed(&s.dns_buf);
        var it = mem.splitScalar(u8, data, '\n');
        var cnt: usize = 0;
        while (it.next()) |raw_line| {
            const line = mem.trim(u8, raw_line, " \t\r");
            if (!mem.startsWith(u8, line, "nameserver")) continue;
            var toks = mem.tokenizeAny(u8, line, " \t");
            _ = toks.next();
            const ip = toks.next() orelse continue;
            if (cnt > 0) dw.writeAll(", ") catch break;
            dw.writeAll(ip) catch break;
            cnt += 1;
        }
        s.dns_len = dw.buffered().len;
    }
    if (readFileBounded("/sys/class/net/wlan0/address", &buf)) |data| {
        setField(&s.mac_buf, &s.mac_len, mem.trim(u8, data, " \t\r\n"));
    }
    if (pathJoinZ(&pbuf, g_run, "wifi-status.txt")) |p| {
        if (readFileBounded(p, &buf)) |data| {
            if (kvGet(data, "bssid")) |v| setField(&s.bssid_buf, &s.bssid_len, v);
        }
    }
    if (pathJoinZ(&pbuf, g_run, "wifi-apply.state")) |p| {
        if (readFileBounded(p, &buf)) |data| {
            setField(&s.wifi_state_buf, &s.wifi_state_len, mem.trim(u8, data, " \t\r\n"));
        }
    }
    if (pathJoinZ(&pbuf, g_rom, "network.conf")) |p| {
        if (readFileBounded(p, &buf)) |data| {
            if (kvGet(data, "MODE")) |v| setField(&s.net_mode_buf, &s.net_mode_len, v);
            if (kvGet(data, "IP")) |v| setField(&s.static_ip_buf, &s.static_ip_len, v);
            if (kvGet(data, "NETMASK")) |v| setField(&s.static_mask_buf, &s.static_mask_len, v);
            if (kvGet(data, "GATEWAY")) |v| setField(&s.static_gw_buf, &s.static_gw_len, v);
            if (kvGet(data, "DNS")) |v| setField(&s.static_dns_buf, &s.static_dns_len, v);
            if (kvGet(data, "NETWATCH")) |v| s.nw_enabled = mem.eql(u8, v, "on");
            if (kvGet(data, "NETWATCH_TARGET")) |v| setField(&s.nw_target_buf, &s.nw_target_len, v);
            if (kvGet(data, "NETWATCH_INTERVAL")) |v| s.nw_interval = parseLeadingInt(i32, v) orelse 60;
            if (kvGet(data, "NETWATCH_FAILS")) |v| s.nw_fails = parseLeadingInt(i32, v) orelse 5;
        }
    }
    if (pathJoinZ(&pbuf, g_run, "wd.status")) |p| {
        if (readFileBounded(p, &buf)) |data| {
            if (kvGet(data, "WDT")) |v| setField(&s.wd_wdt_buf, &s.wd_wdt_len, v);
            if (kvGet(data, "WDT_TIMEOUT")) |v| s.wd_timeout = parseLeadingInt(i32, v) orelse 0;
            if (kvGet(data, "STREAM")) |v| setField(&s.wd_stream_buf, &s.wd_stream_len, v);
            if (kvGet(data, "WIFI")) |v| setField(&s.wd_wifi_buf, &s.wd_wifi_len, v);
            if (kvGet(data, "STREAM_RESTARTS")) |v| s.wd_restarts = parseLeadingInt(i32, v) orelse 0;
            if (kvGet(data, "WIFI_RECOVERS")) |v| s.wd_recovers = parseLeadingInt(i32, v) orelse 0;
            if (kvGet(data, "NETWATCH_FAILS")) |v| s.wd_nw_fails = parseLeadingInt(i32, v) orelse 0;
        }
    }
    if (pathJoinZ(&pbuf, g_rom, "camera.conf")) |p| {
        if (readFileBounded(p, &buf)) |data| {
            if (kvGet(data, "TIMEZONE")) |v| setField(&s.tz_buf, &s.tz_len, v);
            if (kvGet(data, "NTP")) |v| setField(&s.ntp_cfg_buf, &s.ntp_cfg_len, v);
            if (kvGet(data, "SYSLOG")) |v| s.syslog_on = mem.eql(u8, v, "on");
            if (kvGet(data, "SYSLOG_HOST")) |v| setField(&s.syslog_host_buf, &s.syslog_host_len, v);
            if (kvGet(data, "SYSLOG_PORT")) |v| s.syslog_port = parseLeadingInt(i32, v) orelse 514;
        }
    }
    {
        var ub: [32]u8 = [_]u8{0} ** 32;
        var lb: [40]u8 = [_]u8{0} ** 40;
        webd_time_fmt(&ub, ub.len, &lb, lb.len);
        setField(&s.time_utc_buf, &s.time_utc_len, cStrSlice(&ub));
        setField(&s.time_local_buf, &s.time_local_len, cStrSlice(&lb));
    }
    if (pathJoinZ(&pbuf, g_run, "ntp.status")) |p| {
        if (readFileBounded(p, &buf)) |data| {
            if (kvGet(data, "STATE")) |v| setField(&s.ntp_state_buf, &s.ntp_state_len, v);
            if (kvGet(data, "SERVER")) |v| setField(&s.ntp_srv_buf, &s.ntp_srv_len, v);
            if (kvGet(data, "OFFSET_MS")) |v| setField(&s.ntp_off_buf, &s.ntp_off_len, v);
            if (kvGet(data, "RTT_MS")) |v| setField(&s.ntp_rtt_buf, &s.ntp_rtt_len, v);
            if (kvGet(data, "SYNCED_UTC")) |v| setField(&s.ntp_synced_buf, &s.ntp_synced_len, v);
            if (kvGet(data, "ERROR")) |v| setField(&s.ntp_err_buf, &s.ntp_err_len, v);
        }
    }

    if (readFileBounded("/proc/net/wireless", &buf)) |data| {
        if (mem.indexOf(u8, data, "wlan0:")) |idx| {
            const rest = data[idx + 6 ..];
            const line_end = mem.indexOfScalar(u8, rest, '\n') orelse rest.len;
            var toks = mem.tokenizeAny(u8, rest[0..line_end], " \t");
            _ = toks.next(); // status
            _ = toks.next(); // link
            if (toks.next()) |lvl| {
                const lvl_clean = mem.trimRight(u8, lvl, ".");
                if (fmt.parseFloat(f64, lvl_clean)) |f| {
                    s.signal = @intFromFloat(f);
                } else |_| {}
            }
        }
    }
    if (readFileBounded("/proc/uptime", &buf)) |data| {
        s.uptime = parseLeadingInt(i64, data) orelse 0;
    }
    if (readFileBounded("/proc/meminfo", &buf)) |data| {
        s.mem_total_kb = meminfoVal(data, "MemTotal:") orelse 0;
        s.mem_free_kb = meminfoVal(data, "MemFree:") orelse 0;
        s.mem_cache_kb = meminfoVal(data, "Cached:") orelse 0;
        s.mem_kb = meminfoVal(data, "MemAvailable:") orelse s.mem_free_kb;
    }
    if (fmt.bufPrintZ(&pbuf, "{s}", .{g_rom}) catch null) |rp| {
        _ = webd_statvfs(rp.ptr, &s.rom_total_kb, &s.rom_used_kb);
    }
    if (fmt.bufPrintZ(&pbuf, "{s}", .{g_run}) catch null) |tp| {
        _ = webd_statvfs(tp.ptr, &s.tmp_total_kb, &s.tmp_used_kb);
    }
    if (pathJoinZ(&pbuf, g_app, "VERSION")) |p| {
        if (readFileBounded(p, &buf)) |data| {
            const line = mem.trimRight(u8, data[0..(mem.indexOfAny(u8, data, "\r\n") orelse data.len)], "\r\n");
            setField(&s.version_buf, &s.version_len, line);
        }
    }
    if (setFind("WHITELIGHT")) |ws| setField(&s.whitelight_buf, &s.whitelight_len, confVal(ws));
    if (pathJoinZ(&pbuf, g_run, "replay.status")) |p| {
        if (readFileBounded(p, &buf)) |data| {
            if (kvGet(data, "DAYNIGHT")) |v| setField(&s.daynight_buf, &s.daynight_len, v);
            if (kvGet(data, "MODE")) |v| setField(&s.mode_buf, &s.mode_len, v);
            if (kvGet(data, "PICTURE")) |v| setField(&s.picture_buf, &s.picture_len, v);
            if (kvGet(data, "IRLED")) |v| setField(&s.irled_buf, &s.irled_len, v);
            if (kvGet(data, "WHITELIGHT")) |v| setField(&s.whitelight_buf, &s.whitelight_len, v);
            if (kvGet(data, "AE_PCT")) |v| setField(&s.ae_buf, &s.ae_len, v);
            if (kvGet(data, "ORIENTATION")) |v| setField(&s.orient_buf, &s.orient_len, v);
            if (kvGet(data, "FLICKER")) |v| setField(&s.flicker_buf, &s.flicker_len, v);
            if (kvGet(data, "DNSENS")) |v| setField(&s.dnsens_buf, &s.dnsens_len, v);
        }
    }
    if (pathJoinZ(&pbuf, g_run, "streamd.status")) |p| {
        if (readFileBounded(p, &buf)) |data| {
            if (kvGet(data, "encoder")) |v| setField(&s.encoder_buf, &s.encoder_len, v);
            if (kvGet(data, "fps")) |v| setField(&s.fps_buf, &s.fps_len, v);
            if (kvGet(data, "kbps")) |v| setField(&s.kbps_buf, &s.kbps_len, v);
            if (kvGet(data, "ch1_fps")) |v| setField(&s.ch1_fps_buf, &s.ch1_fps_len, v);
            if (kvGet(data, "ch1_kbps")) |v| setField(&s.ch1_kbps_buf, &s.ch1_kbps_len, v);
            if (kvGet(data, "rtsp_clients")) |v| s.rtsp = parseLeadingInt(i32, v) orelse 0;
            if (kvGet(data, "rtsp_pending")) |v| s.rtsp_pending = parseLeadingInt(i32, v) orelse 0;
            if (kvGet(data, "rtsp_idle")) |v| s.rtsp_idle = parseLeadingInt(i32, v) orelse 0;
            if (kvGet(data, "rtsp_rejections")) |v| s.rtsp_rejections = parseLeadingInt(u64, v) orelse 0;
            if (kvGet(data, "ch0_rtsp_clients")) |v| s.ch0_rtsp = parseLeadingInt(i32, v) orelse 0;
            if (kvGet(data, "ch1_rtsp_clients")) |v| s.ch1_rtsp = parseLeadingInt(i32, v) orelse 0;
            if (kvGet(data, "raw_clients")) |v| s.raw = parseLeadingInt(i32, v) orelse 0;

            var it = mem.splitScalar(u8, data, '\n');
            while (it.next()) |raw_line| {
                if (s.nclients >= s.clients_buf.len) break;
                const line = mem.trimRight(u8, raw_line, "\r");
                if (!mem.startsWith(u8, line, "client=")) continue;
                var toks = mem.tokenizeAny(u8, line[7..], " \t");
                const kind = toks.next() orelse continue;
                const ip = toks.next() orelse continue;
                const age_s = toks.next() orelse continue;
                const age = fmt.parseFloat(f64, age_s) catch continue;
                const mins: i64 = roundHalfEven(age / 60.0);
                const formatted = fmt.bufPrint(&s.clients_buf[s.nclients], "{s} {s}, {d} min", .{
                    kind[0..@min(kind.len, 15)],
                    ip[0..@min(ip.len, 19)],
                    mins,
                }) catch continue;
                s.clients_len[s.nclients] = formatted.len;
                s.nclients += 1;
            }
        }
    }
}

fn fmtUptime(buf: []u8, t: i64) []const u8 {
    if (t >= 86400) {
        return fmt.bufPrint(buf, "{d} d {d} h", .{ @divTrunc(t, 86400), @divTrunc(@rem(t, 86400), 3600) }) catch "";
    } else if (t >= 3600) {
        return fmt.bufPrint(buf, "{d} h {d} min", .{ @divTrunc(t, 3600), @divTrunc(@rem(t, 3600), 60) }) catch "";
    } else {
        return fmt.bufPrint(buf, "{d} min", .{@divTrunc(t, 60)}) catch "";
    }
}

fn buildStatusJson() []const u8 {
    var s: Status = .{};
    statusGet(&s);
    var up_buf: [32]u8 = undefined;
    var mem_buf: [32]u8 = undefined;
    const up_str = fmtUptime(&up_buf, s.uptime);
    const mem_str = fmt.bufPrint(&mem_buf, "{d} MB", .{@divTrunc(s.mem_kb, 1024)}) catch "0 MB";

    var client_slices: [12][]const u8 = undefined;
    for (0..s.nclients) |i| client_slices[i] = s.client(i);

    const Payload = struct {
        name: []const u8,
        addr: []const u8,
        netmask: []const u8,
        gateway: []const u8,
        dns: []const u8,
        mac: []const u8,
        bssid: []const u8,
        wifi_state: []const u8,
        net_mode: []const u8,
        timezone: []const u8,
        ntp_servers: []const u8,
        time_utc: []const u8,
        time_local: []const u8,
        ntp_state: []const u8,
        ntp_server: []const u8,
        ntp_offset_ms: []const u8,
        ntp_rtt_ms: []const u8,
        ntp_synced_utc: []const u8,
        ntp_error: []const u8,
        wd_wdt: []const u8,
        wd_timeout: i32,
        wd_stream: []const u8,
        wd_wifi: []const u8,
        wd_restarts: i32,
        wd_recovers: i32,
        netwatch: []const u8,
        netwatch_target: []const u8,
        netwatch_interval: i32,
        netwatch_fails: i32,
        wd_nw_fails: i32,
        syslog: []const u8,
        syslog_host: []const u8,
        syslog_port: i32,
        ssid: []const u8,
        signal: i32,
        uptime: []const u8,
        mem: []const u8,
        version: []const u8,
        daynight: []const u8,
        mode: []const u8,
        picture: []const u8,
        irled: []const u8,
        whitelight: []const u8,
        ae: []const u8,
        orientation: []const u8,
        flicker: []const u8,
        dnsens: []const u8,
        encoder: []const u8,
        fps: []const u8,
        kbps: []const u8,
        ch1_fps: []const u8,
        ch1_kbps: []const u8,
        rtsp: i32,
        rtsp_playing: i32,
        rtsp_pending: i32,
        rtsp_idle: i32,
        rtsp_rejections: u64,
        ch0_rtsp: i32,
        ch1_rtsp: i32,
        raw: i32,
        clients: []const []const u8,
        mem_total_kb: i64,
        mem_used_kb: i64,
        mem_avail_kb: i64,
        mem_cache_kb: i64,
        rom_total_kb: u64,
        rom_used_kb: u64,
        tmp_total_kb: u64,
        tmp_used_kb: u64,
    };

    const mem_used_kb: i64 = if (s.mem_total_kb >= s.mem_kb) s.mem_total_kb - s.mem_kb else 0;
    var w = std.Io.Writer.fixed(&g_page);
    std.json.Stringify.value(Payload{
        .name = s.name(),
        .addr = s.addr(),
        .netmask = s.netmask(),
        .gateway = s.gateway(),
        .dns = s.dns(),
        .mac = s.mac(),
        .bssid = s.bssid(),
        .wifi_state = s.wifiState(),
        .net_mode = s.netMode(),
        .timezone = s.timezone(),
        .ntp_servers = s.ntpServers(),
        .time_utc = s.timeUtc(),
        .time_local = s.timeLocal(),
        .ntp_state = s.ntpState(),
        .ntp_server = s.ntpServer(),
        .ntp_offset_ms = s.ntpOffsetMs(),
        .ntp_rtt_ms = s.ntpRttMs(),
        .ntp_synced_utc = s.ntpSyncedUtc(),
        .ntp_error = s.ntpError(),
        .wd_wdt = s.wdWdt(),
        .wd_timeout = s.wd_timeout,
        .wd_stream = s.wdStream(),
        .wd_wifi = s.wdWifi(),
        .wd_restarts = s.wd_restarts,
        .wd_recovers = s.wd_recovers,
        .netwatch = if (s.nw_enabled) "on" else "off",
        .netwatch_target = s.nwTarget(),
        .netwatch_interval = s.nw_interval,
        .netwatch_fails = s.nw_fails,
        .wd_nw_fails = s.wd_nw_fails,
        .syslog = if (s.syslog_on) "on" else "off",
        .syslog_host = s.syslogHost(),
        .syslog_port = s.syslog_port,
        .ssid = s.ssid(),
        .signal = s.signal,
        .uptime = up_str,
        .mem = mem_str,
        .version = s.version(),
        .daynight = s.daynight(),
        .mode = s.mode(),
        .picture = s.picture(),
        .irled = s.irled(),
        .whitelight = s.whitelight(),
        .ae = s.ae(),
        .orientation = s.orientation(),
        .flicker = s.flicker(),
        .dnsens = s.dnsens(),
        .encoder = s.encoder(),
        .fps = s.fps(),
        .kbps = s.kbps(),
        .ch1_fps = s.ch1_fps(),
        .ch1_kbps = s.ch1_kbps(),
        .rtsp = s.rtsp,
        .rtsp_playing = s.ch0_rtsp + s.ch1_rtsp,
        .rtsp_pending = s.rtsp_pending,
        .rtsp_idle = s.rtsp_idle,
        .rtsp_rejections = s.rtsp_rejections,
        .ch0_rtsp = s.ch0_rtsp,
        .ch1_rtsp = s.ch1_rtsp,
        .raw = s.raw,
        .clients = client_slices[0..s.nclients],
        .mem_total_kb = s.mem_total_kb,
        .mem_used_kb = mem_used_kb,
        .mem_avail_kb = s.mem_kb,
        .mem_cache_kb = s.mem_cache_kb,
        .rom_total_kb = s.rom_total_kb,
        .rom_used_kb = s.rom_used_kb,
        .tmp_total_kb = s.tmp_total_kb,
        .tmp_used_kb = s.tmp_used_kb,
    }, .{}, &w) catch {};
    w.writeByte('\n') catch {};
    return w.buffered();
}

// ---------------------------------------------------------------- logs & diagnostics
var g_logbuf: [16385]u8 = undefined;

const LogSource = struct {
    id: []const u8,
    label: []const u8,
    filename: ?[]const u8, // null => dmesg
};

const LOG_SOURCES = [_]LogSource{
    .{ .id = "boot", .label = "boot.log", .filename = "boot.log" },
    .{ .id = "replay", .label = "replay.log", .filename = "replay.log" },
    .{ .id = "serve", .label = "serve.log", .filename = "serve.log" },
    .{ .id = "webd", .label = "webd.log", .filename = "webd.log" },
    .{ .id = "udhcpc", .label = "udhcpc.log", .filename = "udhcpc.log" },
    .{ .id = "ntp", .label = "ntp.log", .filename = "ntp.log" },
    .{ .id = "wd", .label = "wd.log", .filename = "wd.log" },
    .{ .id = "dmesg", .label = "dmesg", .filename = null },
};

fn logSourceFind(id: []const u8) ?*const LogSource {
    for (&LOG_SOURCES) |*ls| {
        if (mem.eql(u8, id, ls.id)) return ls;
    }
    return null;
}

fn lineHasSecret(line: []const u8) bool {
    const needles = [_][]const u8{ "SHADOW=", "RTSP_HA1=", "RTSP_PASS=", "psk=", "wpa_passphrase", "PRIVATE KEY", "$6$", "Bearer ", "token=" };
    for (needles) |nd| {
        if (mem.indexOf(u8, line, nd) != null) return true;
    }
    return false;
}

fn writeRedactedText(w: *std.Io.Writer, raw: []const u8, html_esc: bool) void {
    var it = mem.splitScalar(u8, raw, '\n');
    var first = true;
    while (it.next()) |raw_line| {
        if (!first) w.writeByte('\n') catch {};
        first = false;
        const line = mem.trimRight(u8, raw_line, "\r");
        if (lineHasSecret(line)) {
            w.writeAll("[redacted]") catch {};
            continue;
        }
        for (line) |ch| {
            if (html_esc) {
                switch (ch) {
                    '&' => w.writeAll("&amp;") catch {},
                    '<' => w.writeAll("&lt;") catch {},
                    '>' => w.writeAll("&gt;") catch {},
                    '"' => w.writeAll("&quot;") catch {},
                    '\'' => w.writeAll("&#39;") catch {},
                    else => {
                        const out_ch: u8 = if (ch == '\t' or (ch >= 0x20 and ch < 0x7f)) ch else ' ';
                        w.writeByte(out_ch) catch {};
                    },
                }
            } else {
                const out_ch: u8 = if (ch == '\t' or (ch >= 0x20 and ch < 0x7f)) ch else ' ';
                w.writeByte(out_ch) catch {};
            }
        }
    }
}

fn readLogRaw(src: *const LogSource, cap: usize) []const u8 {
    const lim = @min(cap, g_logbuf.len);
    var pbuf: [512]u8 = undefined;
    if (src.filename) |fname| {
        const p = pathJoinZ(&pbuf, g_run, fname) orelse return "(unavailable)\n";
        const n = webd_read_tail(p.ptr, &g_logbuf, lim);
        if (n < 0) return "(not present)\n";
        if (n == 0) return "(empty)\n";
        return g_logbuf[0..@intCast(n)];
    }
    // dmesg via klogctl, with RUN/dmesg.txt fallback for unprivileged host tests
    const n = webd_dmesg(&g_logbuf, lim);
    if (n > 0) return g_logbuf[0..@intCast(n)];
    if (pathJoinZ(&pbuf, g_run, "dmesg.txt")) |dp| {
        const tn = webd_read_tail(dp.ptr, &g_logbuf, lim);
        if (tn > 0) return g_logbuf[0..@intCast(tn)];
    }
    return "(kernel log unavailable)\n";
}

fn serveLogs(fd: c_int, query: []const u8, head: bool) void {
    const src_id = queryParam(query, "src") orelse "boot";
    const src = logSourceFind(src_id) orelse {
        respond(fd, "400 Bad Request", "text/plain; charset=utf-8", null, "unknown log source\n", head);
        return;
    };
    const raw = readLogRaw(src, g_logbuf.len);
    var w = std.Io.Writer.fixed(&g_page);
    writeRedactedText(&w, raw, false);
    if (w.buffered().len == 0 or w.buffered()[w.buffered().len - 1] != '\n') {
        w.writeByte('\n') catch {};
    }
    respond(fd, "200 OK", "text/plain; charset=utf-8", null, w.buffered(), head);
}

fn serveDiagnostics(fd: c_int, head: bool) void {
    var s: Status = .{};
    statusGet(&s);
    var up_buf: [32]u8 = undefined;
    const up_str = fmtUptime(&up_buf, s.uptime);
    const mem_used_kb: i64 = if (s.mem_total_kb >= s.mem_kb) s.mem_total_kb - s.mem_kb else 0;

    var w = std.Io.Writer.fixed(&g_page);
    w.writeAll("=== PARAPET DIAGNOSTICS (LOCAL ONLY, SECRETS EXCLUDED) ===\n") catch {};
    w.print("hostname: {s}\nversion: {s}\nuptime: {s}\nipv4: {s}\nwifi_ssid: {s}\nwifi_rssi_dbm: {d}\n", .{
        s.name(), s.version(), up_str, s.addr(), s.ssid(), s.signal,
    }) catch {};
    w.print("ram_kb: total={d} used={d} avail={d} free={d} cache={d}\n", .{
        s.mem_total_kb, mem_used_kb, s.mem_kb, s.mem_free_kb, s.mem_cache_kb,
    }) catch {};
    w.print("rom_kb: used={d} total={d}\ntmp_kb: used={d} total={d}\n", .{
        s.rom_used_kb, s.rom_total_kb, s.tmp_used_kb, s.tmp_total_kb,
    }) catch {};

    // Non-secret config files only (NEVER password, wpa_supplicant.conf, or host keys)
    var pbuf: [512]u8 = undefined;
    var fbuf: [2048]u8 = undefined;
    const safe_rom_files = [_][]const u8{ "camera.conf", "dashboard.conf", "network.conf", "stream.conf" };
    for (safe_rom_files) |fname| {
        w.print("\n=== CONFIG: {s} ===\n", .{fname}) catch {};
        if (pathJoinZ(&pbuf, g_rom, fname)) |p| {
            if (readFileBounded(p, &fbuf)) |data| {
                writeRedactedText(&w, data, false);
                if (data.len == 0 or data[data.len - 1] != '\n') w.writeByte('\n') catch {};
            } else {
                w.writeAll("(not present)\n") catch {};
            }
        }
    }

    const status_files = [_][]const u8{ "replay.status", "streamd.status", "ntp.status", "wd.status" };
    for (status_files) |fname| {
        w.print("\n=== STATUS: {s} ===\n", .{fname}) catch {};
        if (pathJoinZ(&pbuf, g_run, fname)) |p| {
            if (readFileBounded(p, &fbuf)) |data| {
                writeRedactedText(&w, data, false);
                if (data.len == 0 or data[data.len - 1] != '\n') w.writeByte('\n') catch {};
            } else {
                w.writeAll("(not present)\n") catch {};
            }
        }
    }

    for (&LOG_SOURCES) |*ls| {
        w.print("\n=== LOG: {s} ===\n", .{ls.label}) catch {};
        const raw = readLogRaw(ls, 4096);
        writeRedactedText(&w, raw, false);
        if (raw.len == 0 or raw[raw.len - 1] != '\n') w.writeByte('\n') catch {};
    }

    respond(
        fd,
        "200 OK",
        "text/plain; charset=utf-8",
        "Content-Disposition: attachment; filename=\"parapet-diagnostics.txt\"\r\n",
        w.buffered(),
        head,
    );
}

fn putMeter(w: *std.Io.Writer, id: []const u8, label: []const u8, used_kb: u64, total_kb: u64, as_mb: bool) void {
    const pct: u64 = if (total_kb > 0) @min(100, (used_kb * 100) / total_kb) else 0;
    const cls: []const u8 = if (pct >= 90) " dng" else if (pct >= 70) " wrn" else " ok";
    w.print("<div class=\"mr\"><div class=\"mh f sb\"><span>{s}</span><span class=\"mono muted\" id=\"{s}-txt\">", .{ label, id }) catch {};
    if (as_mb) {
        const u_mb = @as(f64, @floatFromInt(used_kb)) / 1024.0;
        const t_mb = @as(f64, @floatFromInt(total_kb)) / 1024.0;
        w.print("{d:.1} / {d:.1} MB ({d}%)", .{ u_mb, t_mb, pct }) catch {};
    } else {
        w.print("{d} / {d} KB ({d}%)", .{ used_kb, total_kb, pct }) catch {};
    }
    w.print("</span></div><div class=\"mt\"><div class=\"mf{s}\" id=\"{s}-bar\" style=\"width:{d}%\"></div></div></div>", .{ cls, id, pct }) catch {};
}

// ---------------------------------------------------------------- read-only API token & Prometheus /metrics
fn apiTokenRead(out: *[64]u8) bool {
    var pbuf: [512]u8 = undefined;
    var fbuf: [96]u8 = undefined;
    const p = pathJoinZ(&pbuf, g_rom, "api_token") orelse return false;
    const data = readFileBounded(p, &fbuf) orelse return false;
    const trimmed = mem.trim(u8, data, " \t\r\n");
    if (trimmed.len != 64 or !isLowerHex(trimmed)) return false;
    @memcpy(out, trimmed[0..64]);
    return true;
}

fn apiTokenMatches(r: *const Req) bool {
    var stored: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &stored);
    if (!apiTokenRead(&stored)) return false;
    var cand: []const u8 = "";
    if (r.auth.len > 7 and ascii.eqlIgnoreCase(r.auth[0..7], "Bearer ")) {
        cand = mem.trim(u8, r.auth[7..], " \t");
    } else if (queryParam(r.query, "token")) |qt| {
        cand = qt;
    }
    if (cand.len != 64) return false;
    return std.crypto.timing_safe.eql([64]u8, cand[0..64].*, stored);
}

fn doTokenGen() []const u8 {
    var a: [32]u8 = undefined;
    var b: [32]u8 = undefined;
    var out: [65]u8 = undefined;
    defer {
        std.crypto.secureZero(u8, &a);
        std.crypto.secureZero(u8, &b);
        std.crypto.secureZero(u8, &out);
    }
    if (!randHex32(&a) or !randHex32(&b)) return "write";
    @memcpy(out[0..32], &a);
    @memcpy(out[32..64], &b);
    out[64] = '\n';
    var pbuf: [512]u8 = undefined;
    const p = pathJoinZ(&pbuf, g_rom, "api_token") orelse return "write";
    if (!writeAtomic(p, &out, 0o600)) return "write";
    log("read-only API token generated", .{});
    return "tokgen";
}

fn doTokenRevoke() []const u8 {
    var pbuf: [512]u8 = undefined;
    const p = pathJoinZ(&pbuf, g_rom, "api_token") orelse return "write";
    _ = c.unlink(p.ptr);
    log("read-only API token revoked", .{});
    return "tokrev";
}

fn writePromLabel(w: *std.Io.Writer, s: []const u8) void {
    for (s) |ch| {
        switch (ch) {
            '\\' => w.writeAll("\\\\") catch {},
            '"' => w.writeAll("\\\"") catch {},
            '\n' => w.writeAll("\\n") catch {},
            else => {
                if (ch >= 0x20 and ch < 0x7f) w.writeByte(ch) catch {};
            },
        }
    }
}

fn parseF64Or0(s: []const u8) f64 {
    if (s.len == 0) return 0;
    return fmt.parseFloat(f64, s) catch 0;
}

fn serveMetrics(fd: c_int, head: bool) void {
    var s: Status = .{};
    statusGet(&s);
    const enc_up: u8 = if (mem.eql(u8, s.encoder(), "running")) 1 else 0;
    const is_night: u8 = if (mem.eql(u8, s.daynight(), "night")) 1 else 0;
    const ir_on: u8 = if (mem.eql(u8, s.irled(), "on")) 1 else 0;
    const wl_on: u8 = if (mem.eql(u8, s.whitelight(), "on")) 1 else 0;
    const ntp_ok: u8 = if (mem.eql(u8, s.ntpState(), "synced")) 1 else 0;
    const wdt_ok: u8 = if (mem.eql(u8, s.wdWdt(), "active")) 1 else 0;
    const mem_used_kb: i64 = if (s.mem_total_kb >= s.mem_kb) s.mem_total_kb - s.mem_kb else 0;
    const rom_free_kb: u64 = if (s.rom_total_kb >= s.rom_used_kb) s.rom_total_kb - s.rom_used_kb else 0;
    const tmp_free_kb: u64 = if (s.tmp_total_kb >= s.tmp_used_kb) s.tmp_total_kb - s.tmp_used_kb else 0;

    var w = std.Io.Writer.fixed(&g_page);
    w.writeAll("# HELP parapet_info Firmware build and hostname metadata.\n# TYPE parapet_info gauge\nparapet_info{hostname=\"") catch {};
    writePromLabel(&w, s.name());
    w.writeAll("\",version=\"") catch {};
    writePromLabel(&w, s.version());
    w.writeAll("\"} 1\n") catch {};

    w.print(
        "# HELP parapet_encoder_running Whether the hardware H.264 encoder is running (1=running, 0=stopped).\n" ++
            "# TYPE parapet_encoder_running gauge\nparapet_encoder_running {d}\n" ++
            "# HELP parapet_stream_fps Measured H.264 stream frame rate per channel.\n" ++
            "# TYPE parapet_stream_fps gauge\nparapet_stream_fps{{channel=\"ch0\"}} {d:.2}\nparapet_stream_fps{{channel=\"ch1\"}} {d:.2}\n" ++
            "# HELP parapet_stream_bitrate_kbps Measured H.264 stream bitrate in kbit/s per channel.\n" ++
            "# TYPE parapet_stream_bitrate_kbps gauge\nparapet_stream_bitrate_kbps{{channel=\"ch0\"}} {d:.1}\nparapet_stream_bitrate_kbps{{channel=\"ch1\"}} {d:.1}\n" ++
            "# HELP parapet_rtsp_clients Open RTSP connections in total and playing sessions per channel.\n" ++
            "# TYPE parapet_rtsp_clients gauge\nparapet_rtsp_clients{{channel=\"total\"}} {d}\nparapet_rtsp_clients{{channel=\"ch0\"}} {d}\nparapet_rtsp_clients{{channel=\"ch1\"}} {d}\n" ++
            "# HELP parapet_rtsp_connections Open RTSP connections by state.\n" ++
            "# TYPE parapet_rtsp_connections gauge\nparapet_rtsp_connections{{state=\"playing\"}} {d}\nparapet_rtsp_connections{{state=\"idle\"}} {d}\nparapet_rtsp_connections{{state=\"pending\"}} {d}\n" ++
            "# HELP parapet_rtsp_rejections_total Rejected RTSP logins since streamd started.\n" ++
            "# TYPE parapet_rtsp_rejections_total counter\nparapet_rtsp_rejections_total {d}\n" ++
            "# HELP parapet_uptime_seconds System uptime in seconds.\n" ++
            "# TYPE parapet_uptime_seconds counter\nparapet_uptime_seconds {d}\n" ++
            "# HELP parapet_memory_total_bytes Total system RAM in bytes.\n" ++
            "# TYPE parapet_memory_total_bytes gauge\nparapet_memory_total_bytes {d}\n" ++
            "# HELP parapet_memory_available_bytes Available system RAM in bytes.\n" ++
            "# TYPE parapet_memory_available_bytes gauge\nparapet_memory_available_bytes {d}\n" ++
            "# HELP parapet_memory_used_bytes Used system RAM in bytes.\n" ++
            "# TYPE parapet_memory_used_bytes gauge\nparapet_memory_used_bytes {d}\n" ++
            "# HELP parapet_memory_cache_bytes Page cache RAM in bytes.\n" ++
            "# TYPE parapet_memory_cache_bytes gauge\nparapet_memory_cache_bytes {d}\n" ++
            "# HELP parapet_storage_total_bytes Total filesystem capacity in bytes.\n" ++
            "# TYPE parapet_storage_total_bytes gauge\nparapet_storage_total_bytes{{mount=\"rom\"}} {d}\nparapet_storage_total_bytes{{mount=\"tmp\"}} {d}\n" ++
            "# HELP parapet_storage_used_bytes Used filesystem space in bytes.\n" ++
            "# TYPE parapet_storage_used_bytes gauge\nparapet_storage_used_bytes{{mount=\"rom\"}} {d}\nparapet_storage_used_bytes{{mount=\"tmp\"}} {d}\n" ++
            "# HELP parapet_storage_free_bytes Free filesystem space in bytes.\n" ++
            "# TYPE parapet_storage_free_bytes gauge\nparapet_storage_free_bytes{{mount=\"rom\"}} {d}\nparapet_storage_free_bytes{{mount=\"tmp\"}} {d}\n" ++
            "# HELP parapet_wifi_signal_dbm Wi-Fi received signal strength in dBm.\n" ++
            "# TYPE parapet_wifi_signal_dbm gauge\nparapet_wifi_signal_dbm {d}\n" ++
            "# HELP parapet_night_mode Night mode state (1=night, 0=day).\n" ++
            "# TYPE parapet_night_mode gauge\nparapet_night_mode {d}\n" ++
            "# HELP parapet_ir_led_on Infrared illuminator state (1=on, 0=off).\n" ++
            "# TYPE parapet_ir_led_on gauge\nparapet_ir_led_on {d}\n" ++
            "# HELP parapet_white_light_on Built-in white spotlight state (1=on, 0=off).\n" ++
            "# TYPE parapet_white_light_on gauge\nparapet_white_light_on {d}\n" ++
            "# HELP parapet_ae_percent Auto-exposure luminance level percent.\n" ++
            "# TYPE parapet_ae_percent gauge\nparapet_ae_percent {d:.1}\n" ++
            "# HELP parapet_ntp_synced NTP wall-clock sync state (1=synced, 0=unsynced).\n" ++
            "# TYPE parapet_ntp_synced gauge\nparapet_ntp_synced {d}\n" ++
            "# HELP parapet_watchdog_active Hardware watchdog state (1=active, 0=inactive).\n" ++
            "# TYPE parapet_watchdog_active gauge\nparapet_watchdog_active {d}\n" ++
            "# HELP parapet_stream_restarts_total Watchdog streamd restarts since boot.\n" ++
            "# TYPE parapet_stream_restarts_total counter\nparapet_stream_restarts_total {d}\n" ++
            "# HELP parapet_wifi_recovers_total Watchdog Wi-Fi recovery attempts since boot.\n" ++
            "# TYPE parapet_wifi_recovers_total counter\nparapet_wifi_recovers_total {d}\n",
        .{
            enc_up,
            parseF64Or0(s.fps()),
            parseF64Or0(s.ch1_fps()),
            parseF64Or0(s.kbps()),
            parseF64Or0(s.ch1_kbps()),
            s.rtsp,
            s.ch0_rtsp,
            s.ch1_rtsp,
            s.ch0_rtsp + s.ch1_rtsp,
            s.rtsp_idle,
            s.rtsp_pending,
            s.rtsp_rejections,
            s.uptime,
            s.mem_total_kb * 1024,
            s.mem_kb * 1024,
            mem_used_kb * 1024,
            s.mem_cache_kb * 1024,
            s.rom_total_kb * 1024,
            s.tmp_total_kb * 1024,
            s.rom_used_kb * 1024,
            s.tmp_used_kb * 1024,
            rom_free_kb * 1024,
            tmp_free_kb * 1024,
            s.signal,
            is_night,
            ir_on,
            wl_on,
            parseF64Or0(s.ae()),
            ntp_ok,
            wdt_ok,
            s.wd_restarts,
            s.wd_recovers,
        },
    ) catch {};

    respond(fd, "200 OK", "text/plain; version=0.0.4; charset=utf-8", null, w.buffered(), head);
}

// ---------------------------------------------------------------- pages
fn queryParam(query: []const u8, key: []const u8) ?[]const u8 {
    var it = mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        if (pair.len > key.len and mem.startsWith(u8, pair, key) and pair[key.len] == '=') {
            return pair[key.len + 1 ..];
        }
    }
    return null;
}

fn msgFind(code: []const u8) ?*const Msg {
    for (&MSGS) |*msg| {
        if (mem.eql(u8, code, msg.code)) return msg;
    }
    return null;
}

fn subForMsg(code: []const u8) ?[]const u8 {
    if (mem.startsWith(u8, code, "trust")) return "acc-fw";
    if (mem.eql(u8, code, "hostsaved") or mem.eql(u8, code, "badhost") or
        mem.eql(u8, code, "netsaved") or mem.eql(u8, code, "badnet")) return "network";
    if (mem.eql(u8, code, "wifitry") or mem.eql(u8, code, "badwifi")) return "network";
    if (mem.eql(u8, code, "timesaved") or mem.eql(u8, code, "badtime") or
        mem.eql(u8, code, "ntpsynced") or mem.eql(u8, code, "ntpfail")) return "net-time";
    if (mem.eql(u8, code, "wdsaved") or mem.eql(u8, code, "badwd")) return "net-wdt";
    if (mem.eql(u8, code, "syslogsaved") or mem.eql(u8, code, "badsyslog")) return "net-syslog";
    if (mem.eql(u8, code, "rtspgen") or mem.eql(u8, code, "rtspsaved") or mem.eql(u8, code, "badrtsp")) return "acc-rtsp";
    if (mem.eql(u8, code, "pwchanged") or mem.eql(u8, code, "badpw") or mem.eql(u8, code, "pwmatch") or
        mem.eql(u8, code, "pwrules") or mem.eql(u8, code, "locked")) return "acc-pw";
    if (mem.eql(u8, code, "keyadded") or mem.eql(u8, code, "keyremoved") or mem.eql(u8, code, "badkey") or
        mem.eql(u8, code, "dupkey") or mem.eql(u8, code, "fullkeys") or mem.eql(u8, code, "lastkey") or
        mem.eql(u8, code, "nokeys")) return "acc-ssh";
    if (mem.eql(u8, code, "tokgen") or mem.eql(u8, code, "tokrev")) return "acc-api";
    if (mem.eql(u8, code, "resetpw") or mem.eql(u8, code, "resetlocked") or mem.eql(u8, code, "resetfail")) return "acc-reset";
    return null;
}

// Mirrors struct rtsp_credentials in pwfile.h.
const RtspAuth = extern struct {
    user_buf: [33]u8 = @splat(0),
    pass_buf: [64]u8 = @splat(0),
    ha1: [33]u8 = @splat(0),

    fn user(self: *const RtspAuth) []const u8 {
        return mem.sliceTo(&self.user_buf, 0);
    }
    fn pass(self: *const RtspAuth) []const u8 {
        return mem.sliceTo(&self.pass_buf, 0);
    }
    fn zero(self: *RtspAuth) void {
        std.crypto.secureZero(u8, mem.asBytes(self));
    }
};

extern "c" fn webd_rtsp_read(file: [*:0]const u8, r: *RtspAuth) c_int;

fn rtspAuthLoad() RtspAuth {
    var ra: RtspAuth = .{};
    var pwbuf: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &pwbuf);
    const data = pwLoad(&pwbuf) orelse return .{};
    if (webd_rtsp_read(data.ptr, &ra) == 0) ra.zero();
    return ra;
}

fn writeUrlUserInfoEsc(w: *std.Io.Writer, s: []const u8) void {
    for (s) |ch| {
        const unreserved = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or ch == '-' or ch == '.' or ch == '_' or ch == '~';
        if (unreserved) {
            w.writeByte(ch) catch {};
        } else {
            w.print("%{X:0>2}", .{ch}) catch {};
        }
    }
}

fn pageHead(w: *std.Io.Writer, title: []const u8, query: []const u8) void {
    const init_mode: []const u8 = if (queryParam(query, "mode")) |m|
        (if (mem.eql(u8, m, "light")) "light" else "dark")
    else
        "dark";
    w.print("<!doctype html><html lang=\"en\" data-mode=\"{s}\"><head><meta charset=\"utf-8\">" ++
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>", .{init_mode}) catch {};
    writeHtmlEsc(w, title);
    w.writeAll(" — Parapet</title><link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">" ++
        "<script>(function(){try{var q=location.search.match(/[?&]mode=(light|dark)/);if(q){document.documentElement.dataset.mode=q[1];return}" ++
        "var m=localStorage.getItem('parapet-mode');if(m==='light'||m==='dark')document.documentElement.dataset.mode=m}catch(e){}})()</script>" ++
        "<style>") catch {};
    w.writeAll(design.tokens_css) catch {};
    w.writeByte('\n') catch {};
    w.writeAll(STYLE_CSS) catch {};
    w.writeAll("</style><script>") catch {};
    w.writeAll(PASSWORD_JS) catch {};
    w.writeAll("</script></head><body>") catch {};
}

fn loginPage(fd: c_int, status: []const u8, err_msg: ?[]const u8, query: []const u8, head: bool) void {
    var hbuf: [64]u8 = [_]u8{0} ** 64;
    const hname = if (c.gethostname(&hbuf, hbuf.len - 1) == 0) cStrSlice(&hbuf) else "";
    const title = if (hname.len > 0) hname else "Parapet camera";

    var w = std.Io.Writer.fixed(&g_page);
    pageHead(&w, title, query);
    w.writeAll("<div class=\"ls f\"><div class=\"lb\"><div class=\"lh f\"><span class=\"bm bm-lg\">") catch {};
    w.writeAll(design.logo_svg) catch {};
    w.writeAll("</span><div class=\"bn\">Parapet</div><div class=\"bh\">") catch {};
    writeHtmlEsc(&w, title);
    w.writeAll("</div></div><div class=\"card\">") catch {};
    if (err_msg) |em| {
        w.writeAll("<div class=\"al dng\">") catch {};
        writeHtmlEsc(&w, em);
        w.writeAll("</div>") catch {};
    }
    w.writeAll("<form method=\"post\" action=\"/login\"><div class=\"fld\"><label for=\"pw\">Camera password</label>" ++
        "<input type=\"password\" id=\"pw\" name=\"pw\" autocomplete=\"current-password\" autofocus required></div>" ++
        "<button class=\"btn bp wide\">Log in</button></form></div>" ++
        "</div></div></body></html>\n") catch {};
    respond(fd, status, "text/html; charset=utf-8", null, w.buffered(), head);
}

const Msg = struct { code: []const u8, text: []const u8, ok: bool };
const MSGS = [_]Msg{
    .{ .code = "saved", .text = "Saved.", .ok = true },
    .{ .code = "keyadded", .text = "SSH key added.", .ok = true },
    .{ .code = "keyremoved", .text = "SSH key removed.", .ok = true },
    .{ .code = "pwchanged", .text = "Admin password changed.", .ok = true },
    .{ .code = "rtspgen", .text = "New random RTSP stream password generated. Update VLC, Frigate, or go2rtc.", .ok = true },
    .{ .code = "rtspsaved", .text = "RTSP stream credentials saved. Update VLC, Frigate, or go2rtc.", .ok = true },
    .{ .code = "badrtsp", .text = "Use 1-32 letters, digits, dots, underscores or hyphens for the stream username. Choose a name other than root and a password of 1-63 printable ASCII characters.", .ok = false },
    .{ .code = "badkey", .text = "That is not an SSH key this camera accepts: paste one line starting with ssh-ed25519 (the contents of a .pub file).", .ok = false },
    .{ .code = "dupkey", .text = "That key is already there.", .ok = false },
    .{ .code = "fullkeys", .text = "There are already 8 keys: remove one first.", .ok = false },
    .{ .code = "lastkey", .text = "That is the last SSH key and SSH password login is off: SSH would be closed. Add another key or turn password login on first.", .ok = false },
    .{ .code = "nokeys", .text = "SSH password login stays on until an SSH key is added: otherwise SSH would be closed.", .ok = false },
    .{ .code = "badpw", .text = "The current password is wrong.", .ok = false },
    .{ .code = "pwmatch", .text = "The two new passwords are not the same.", .ok = false },
    .{ .code = "pwrules", .text = "The new password must be 8 to 63 characters (letters, digits, spaces and symbols on a standard keyboard).", .ok = false },
    .{ .code = "locked", .text = "Too many wrong passwords: wait a minute and try again.", .ok = false },
    .{ .code = "hook", .text = "Saved, but applying it failed: it takes effect after a reboot.", .ok = false },
    .{ .code = "write", .text = "The camera could not save that.", .ok = false },
    .{ .code = "hostsaved", .text = "Hostname saved and applied.", .ok = true },
    .{ .code = "badhost", .text = "Hostname must be 1 to 63 letters, digits, or dashes (not starting or ending with a dash).", .ok = false },
    .{ .code = "wifitry", .text = "Testing new Wi-Fi credentials. If connection or DHCP fails within 30 s, the camera automatically rolls back to the previous Wi-Fi.", .ok = true },
    .{ .code = "badwifi", .text = "Enter a Wi-Fi network name (1-32 bytes) and WPA2 password (8-63 characters, or 64-hex PSK).", .ok = false },
    .{ .code = "netsaved", .text = "IPv4 addressing settings saved and applied.", .ok = true },
    .{ .code = "badnet", .text = "Enter valid dotted-quad IPv4 addresses (e.g. 198.51.100.50 / 255.255.255.0).", .ok = false },
    .{ .code = "timesaved", .text = "Time zone and NTP settings saved.", .ok = true },
    .{ .code = "badtime", .text = "Enter a valid time zone (e.g. America/New_York or UTC) and NTP server hostnames or IPv4 addresses.", .ok = false },
    .{ .code = "ntpsynced", .text = "Clock synchronized via NTP.", .ok = true },
    .{ .code = "ntpfail", .text = "NTP sync failed. Check your NTP servers and logs.", .ok = false },
    .{ .code = "wdsaved", .text = "Watchdog settings saved (applied on next check).", .ok = true },
    .{ .code = "badwd", .text = "Invalid watchdog settings (interval 30-3600 s, failures 2-30, valid IPv4/hostname target).", .ok = false },
    .{ .code = "tokgen", .text = "Read-only API token generated. Update any Prometheus or script scrapers.", .ok = true },
    .{ .code = "tokrev", .text = "Read-only API token revoked.", .ok = true },
    .{ .code = "syslogsaved", .text = "Remote syslog settings saved and applied.", .ok = true },
    .{ .code = "osdsaved", .text = "On-screen text saved and applied.", .ok = true },
    .{ .code = "encsaved", .text = "Stream encoding saved; the streams restarted with it.", .ok = true },
    .{ .code = "badenc", .text = "Choose a bitrate, keyframe interval, rate control and frame rate from the lists.", .ok = false },
    .{ .code = "badosd", .text = "Choose valid on-screen text settings, with the time or the camera name (or both) shown.", .ok = false },
    .{ .code = "badsyslog", .text = "Enter a valid LAN syslog host (IPv4 or hostname) and UDP port (1-65535).", .ok = false },
    .{ .code = "resetpw", .text = "The current password is wrong: nothing was changed.", .ok = false },
    .{ .code = "resetlocked", .text = "Too many wrong passwords: wait a minute and try again. Nothing was changed.", .ok = false },
    .{ .code = "trustsaved", .text = "Firmware security settings saved.", .ok = true },
    .{ .code = "trustunsafe", .text = "Install and confirm a newer trusted build first. Factory reset requires an official build.", .ok = false },
    .{ .code = "trustbusy", .text = "Trust settings are busy. Wait for the current operation to finish.", .ok = false },
    .{ .code = "trustfailed", .text = "Could not verify the saved firmware security settings. Check the camera status and retry.", .ok = false },
    .{ .code = "trustbad", .text = "Use a unique Ed25519 public PEM and a unique short label with letters, digits, spaces, dots, dashes or underscores. Up to four owner keys are allowed.", .ok = false },
    .{ .code = "resetfail", .text = "The camera could not do that: nothing was changed.", .ok = false },
};

fn putTip(w: *std.Io.Writer, text: []const u8) void {
    if (text.len == 0) return;
    w.writeAll("<span class=\"tip\" tabindex=\"0\" aria-label=\"Help\">?<span class=\"tipt\" role=\"tooltip\">") catch {};
    writeHtmlEsc(w, text);
    w.writeAll("</span></span>") catch {};
}

fn putSetting(w: *std.Io.Writer, ss: *const Session, s: *const Setting, cur: []const u8, ae_str: []const u8) void {
    const choice = mem.eql(u8, s.key, "ORIENTATION") or mem.eql(u8, s.key, "DNSENS");
    const binary = s.vals.len == 2 and !mem.eql(u8, s.key, "NIGHTPICTURE");
    w.print("<form class=\"set\" method=\"post\" action=\"/set\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<input type=\"hidden\" name=\"k\" value=\"{s}\"><div class=\"lhdr f g6\"><span class=\"sl\">{s}</span>", .{ ss.tok[0..], s.key, s.title }) catch {};
    putTip(w, s.hint);
    w.writeAll("</div>") catch {};
    if (choice) {
        w.print("<select name=\"v\" aria-label=\"{s}\">", .{s.title}) catch {};
        for (s.vals, s.labels) |val, lbl| w.print("<option value=\"{s}\"{s}>{s}</option>", .{ val, if (mem.eql(u8, cur, val)) " selected" else "", lbl }) catch {};
        w.writeAll("</select>") catch {};
    } else if (binary) {
        const off = mem.eql(u8, cur, "off");
        const enabled = if (mem.eql(u8, s.key, "IRLED")) "auto" else "on";
        w.print("<button class=\"switch\" role=\"switch\" aria-label=\"{s}\" aria-checked=\"{s}\" name=\"v\" data-enabled=\"{s}\" value=\"{s}\"></button>", .{ s.title, if (off) "false" else "true", enabled, if (off) enabled else "off" }) catch {};
    } else {
        w.writeAll("<div class=\"seg\">") catch {};
        for (s.vals, s.labels) |val, lbl| {
            const on = mem.eql(u8, cur, val);
            w.print("<button name=\"v\" aria-pressed=\"{s}\" value=\"{s}\"{s}>{s}</button>", .{ if (on) "true" else "false", val, if (on) " class=\"on\"" else "", if (mem.eql(u8, val, "mono")) "Mono" else lbl }) catch {};
        }
        w.writeAll("</div>") catch {};
    }
    w.writeAll("</form>") catch {};
    if (mem.eql(u8, s.key, "DNSENS")) w.print("<small class=\"shn\" id=\"ae-pic\">Auto-exposure (AE): {s}%</small>", .{orQ(ae_str)}) catch {};
}
fn orQ(s: []const u8) []const u8 {
    return if (s.len > 0) s else "?";
}

const Pane = struct { id: []const u8, label: []const u8, group: []const u8 = "" };
const settings = [_]Pane{
    .{ .id = "network", .label = "Network", .group = "Device" },
    .{ .id = "net-time", .label = "Time &amp; date" },
    .{ .id = "acc-pw", .label = "Camera password", .group = "Access" },
    .{ .id = "acc-rtsp", .label = "RTSP credentials" },
    .{ .id = "acc-api", .label = "API token &amp; metrics" },
    .{ .id = "acc-ssh", .label = "SSH access" },
    .{ .id = "net-wdt", .label = "Watchdog", .group = "System" },
    .{ .id = "net-syslog", .label = "Remote syslog" },
    .{ .id = "acc-fw", .label = "Firmware" },
    .{ .id = "acc-reset", .label = "Restart &amp; reset" },
};
const diagnostics = [_]Pane{
    .{ .id = "net-overview", .label = "Overview", .group = "Diagnostics" },
    .{ .id = "viewers", .label = "Stream viewers" },
    .{ .id = "net-logs", .label = "Logs" },
};
fn eq(a: []const u8, b: []const u8) bool {
    return mem.eql(u8, a, b);
}
fn active(a: []const u8, b: []const u8) []const u8 {
    return if (eq(a, b)) " on" else "";
}
const View = struct {
    tab: []const u8 = "live",
    sub: []const u8 = "",
    fn parse(query: []const u8) View {
        const msg = queryParam(query, "m") orelse "";
        const tab = queryParam(query, "tab") orelse "";
        const sub = queryParam(query, "sub") orelse subForMsg(msg) orelse "";
        for (settings) |p| if (eq(sub, p.id)) return .{ .tab = "settings", .sub = p.id };
        for (diagnostics) |p| if (eq(sub, p.id)) return .{ .tab = "status", .sub = p.id };
        if (eq(tab, "settings")) return .{ .tab = "settings" };
        if (eq(tab, "status")) return .{ .tab = "status" };
        if (eq(tab, "streams") or eq(msg, "encsaved") or eq(msg, "badenc"))
            return .{ .tab = "streams", .sub = if (eq(sub, "encoding") or eq(msg, "badenc")) "encoding" else "" };
        return .{ .sub = if (eq(msg, "osdsaved") or eq(msg, "badosd") or eq(sub, "text")) "text" else if (eq(sub, "stats")) "stats" else "picture" };
    }
};
fn directory(w: *std.Io.Writer, view: View, tab: []const u8, panes: []const Pane) []const u8 {
    const drilled = eq(view.tab, tab) and view.sub.len > 0;
    const selected = if (drilled) view.sub else panes[0].id;
    w.print("<section id=\"tab-{s}\" class=\"tp{s}\"><div class=\"sw{s}\"><aside class=\"rail\">", .{ tab, active(view.tab, tab), if (drilled) " drilled" else "" }) catch {};
    for (panes) |pane| {
        if (pane.group.len > 0) w.print("<div class=\"rcat\">{s}</div>", .{pane.group}) catch {};
        w.print("<button type=\"button\" class=\"ri{s}\" data-sub=\"{s}\">{s}<span class=\"chev\">&rsaquo;</span></button>", .{ active(selected, pane.id), pane.id, pane.label }) catch {};
    }
    w.writeAll("</aside><div class=\"pane\">") catch {};
    if (eq(tab, "settings")) w.writeAll("<button type=\"button\" class=\"back\">&lsaquo; Settings</button>") catch {};
    return selected;
}

fn putLive(w: *std.Io.Writer, ss: *const Session, s: *const Status, view: View) void {
    const panel = if (eq(view.tab, "live")) view.sub else "picture";
    w.print("<section id=\"tab-live\" class=\"tp{s}\"><div class=\"live-grid\">", .{active(view.tab, "live")}) catch {};
    w.writeAll(
        \\<div class="player"><div class="vw"><video id="lv" muted playsinline title="Click for fullscreen"></video>
        \\<span class="vp" id="lvs" role="status">Connecting…</span><code id="preview" hidden></code></div>
        \\<div class="vb f"><button type="button" class="transport" title="Pause" id="lvb">Pause</button>
        \\<div class="seg" id="ch-seg"><button type="button" data-ch="0" class="on">Main</button><button type="button" data-ch="1">Sub</button></div>
        \\<span class="mono muted" id="hud-ch"></span>
        \\<a href="/ch0.jpg" id="snapshot" class="f g6" download="ch0.jpg" title="Save snapshot" aria-label="Save snapshot"><svg viewBox="0 0 24 24"><path d="M2 8h5l2-3h6l2 3h5v12H2z"/><circle cx="12" cy="13" r="4"/></svg><span>Snapshot</span></a>
        \\<button type="button" class="transport" aria-label="Fullscreen" title="Fullscreen" id="lvfs"><svg viewBox="0 0 24 24"><path d="M3 9V3h6 M15 3h6v6 M3 15v6h6 M15 21h6v-6"/></svg></button></div></div>
        \\<aside class="inspector card"><nav class="f sb" aria-label="Inspector">
    ) catch {};
    for ([_][]const u8{ "picture", "text", "stats" }, [_][]const u8{ "Picture", "Text", "Stats" }, [_][]const u8{
        "M3 7h4m4 0h10 M3 17h10m4 0h4 M7 4h4v6H7z M13 14h4v6h-4z",
        "M4 8V4h16v4 M12 4v16 M8 20h8",
        "M2 12h5l3-9 4 18 3-9h5",
    }) |id, label, path| w.print("<button type=\"button\" class=\"tab{s}\" data-panel=\"{s}\"><svg viewBox=\"0 0 24 24\"><path d=\"{s}\"/></svg>{s}</button>", .{ active(panel, id), id, path, label }) catch {};
    w.print("</nav><div id=\"picture\" class=\"ip{s}\"><div id=\"set-msg\" role=\"status\" class=\"al ok ajax-toast\" hidden></div>", .{active(panel, "picture")}) catch {};
    for ([_][]const u8{ "DAYNIGHT", "IRLED", "WHITELIGHT", "NIGHTPICTURE", "ORIENTATION", "DNSENS", "FLICKER", "LED" }) |key| {
        if (eq(key, "DNSENS")) w.writeAll("<details><summary>More settings</summary>") catch {};
        const st = setFind(key).?;
        putSetting(w, ss, st, confVal(st), s.ae());
        if (eq(key, "WHITELIGHT")) w.writeAll("<small class=\"shn\" id=\"ir-note\" hidden>Infrared stays off while the spotlight is on.</small>") catch {};
    }
    w.print("</details></div><div id=\"text\" class=\"ip{s}\">", .{active(panel, "text")}) catch {};
    putOsdCard(w, ss);
    w.print("<button class=\"jump\" data-go=\"net-time\">Time &amp; date &rsaquo;</button></div><div id=\"stats\" class=\"ip{s}\"><table class=\"kv\">", .{active(panel, "stats")}) catch {};
    w.print("<tr><td>Main</td><td><span id=\"fps\">{s}</span> fps · <span id=\"kbps\">{s}</span> kbps</td></tr>" ++
        "<tr><td>Sub</td><td><span id=\"ch1_fps\">{s}</span> fps · <span id=\"ch1_kbps\">{s}</span> kbps</td></tr>" ++
        "<tr><td>Wi-Fi</td><td><span id=\"signal\">{d}</span> dBm</td></tr>" ++
        "<tr><td>Exposure</td><td><span id=\"ae\">{s}</span>%</td></tr>", .{ orQ(s.fps()), orQ(s.kbps()), orQ(s.ch1_fps()), orQ(s.ch1_kbps()), s.signal, orQ(s.ae()) }) catch {};
    w.print("<tr><td>Picture</td><td class=\"mono\"><span id=\"daynight\">{s}</span> (<span id=\"mode\">{s}</span>), IR <span id=\"irled\">{s}</span>, Spotlight <span id=\"whitelight\">{s}</span></td></tr>", .{
        orQ(s.daynight()), orQ(s.mode()), orQ(s.irled()), s.whitelight(),
    }) catch {};

    w.writeAll("</table><button class=\"jump\" data-go=\"net-overview\">Device status &rsaquo;</button></div></aside></div></section>") catch {};
}
// The visible address and its Copy action must agree. Only a dedicated
// stream account has a reusable password. JPEG uses separate API tokens.
fn writeStreamUrl(w: *std.Io.Writer, host: []const u8, ch: []const u8, jpeg: bool, ra: *const RtspAuth) void {
    w.writeAll(if (jpeg) "http://" else "rtsp://") catch {};
    if (!jpeg) {
        writeUrlUserInfoEsc(w, ra.user());
        w.writeByte(':') catch {};
        writeUrlUserInfoEsc(w, ra.pass());
        w.writeByte('@') catch {};
    }
    writeHtmlEsc(w, host);
    w.print("/{s}{s}", .{ ch, if (jpeg) ".jpg" else "" }) catch {};
}

fn putStreams(w: *std.Io.Writer, ss: *const Session, s: *const Status, view: View, host: []const u8, ra: *const RtspAuth) void {
    const editing = eq(view.sub, "encoding");
    w.print("<section id=\"tab-streams\" class=\"tp{s}\"><div id=\"addresses\"{s}><div class=\"f sb fw g8 ch\"><div class=\"f g6\"><h2>Streams</h2>", .{ active(view.tab, "streams"), if (editing) " hidden" else "" }) catch {};
    w.writeAll("</div><button class=\"btn bs\" data-go=\"encoding\">Edit encoding</button></div><div id=\"snap-card\" class=\"outputs\">") catch {};
    var stok: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &stok);
    const has_stok = apiTokenRead(&stok);

    for ([_][]const u8{ "ch0", "ch1" }, 0..) |ch, i| {
        w.print("<section class=\"card\"><div class=\"f sb\"><h3>{s}</h3><code class=\"muted\">{s}</code></div><div class=\"shn\">{s}</div>" ++
            "<div class=\"reading f fw g10\"><span><b data-reading=\"{s}fps\">{s}</b> fps</span><span><b data-reading=\"{s}kbps\">{s}</b> kbps</span></div>", .{
            if (i == 0) "Main stream" else "Substream",  ch,                                        if (i == 0) "Recording · H.264 · 2304 × 1296" else "Detection · H.264 · 640 × 360",
            if (i == 0) "" else "ch1_",                  orQ(if (i == 0) s.fps() else s.ch1_fps()), if (i == 0) "" else "ch1_",
            orQ(if (i == 0) s.kbps() else s.ch1_kbps()),
        }) catch {};
        for ([_]bool{ false, true }) |jpeg| {
            if (!jpeg and ra.user().len == 0) {
                w.writeAll("<p>RTSP unavailable. Save a stream login in Settings.</p>") catch {};
                continue;
            }
            w.print("<div class=\"um\">{s}</div><div class=\"ur f g8\">", .{if (jpeg) "JPEG snapshot" else "RTSP video"}) catch {};
            if (jpeg) w.print("<a href=\"/{s}.jpg\" target=\"_blank\" rel=\"noopener\" title=\"Open snapshot\">", .{ch}) catch {};
            w.writeAll("<code>") catch {};
            writeStreamUrl(w, host, ch, jpeg, ra);
            w.writeAll("</code>") catch {};
            if (jpeg) w.writeAll("</a>") catch {};
            w.writeAll("<button class=\"btn bs xs copy-btn\" data-copy=\"") catch {};
            writeStreamUrl(w, host, ch, jpeg, ra);
            w.writeAll("\">Copy</button></div>") catch {};
        }
        w.writeAll("<p class=\"shn\">This snapshot uses your dashboard login. Other apps need an API token.</p>") catch {};
        if (has_stok) {
            w.writeAll("<details class=\"sensitive\"><summary>Snapshot token</summary><div class=\"f fw g8\">" ++
                "<button class=\"btn bs xs copy-btn\" data-copy=\"") catch {};
            writeStreamUrl(w, host, ch, true, ra);
            w.print("?token={s}\">Copy JPEG with token</button></div></details>", .{stok[0..]}) catch {};
        }
        w.writeAll("</section>") catch {};
    }
    w.writeAll("</div>") catch {};
    w.writeAll("<div class=\"f fw g10\"><button class=\"jump\" data-go=\"acc-rtsp\">Manage stream login &rsaquo;</button>" ++
        "<button class=\"jump\" data-go=\"acc-api\">Snapshot API token &rsaquo;</button></div></div>") catch {};
    putEncCard(w, ss, s, editing);
    w.writeAll("</section>") catch {};
}

fn putNetwork(w: *std.Io.Writer, ss: *const Session, s: *const Status, selected: []const u8) void {
    const is_static = mem.eql(u8, s.netMode(), "static");

    w.print("<div class=\"sp{s}\" id=\"network\"><h2>Network</h2><section class=\"block\"><div class=\"f sb g8\"><h3>Hostname</h3><button class=\"btn bs sm\" data-edit=\"rename\">Rename</button></div>" ++
        "<table class=\"kv\"><tr><td>Local address</td><td class=\"mono\">", .{active(selected, "network")}) catch {};
    writeHtmlEsc(w, orQ(s.name()));
    w.print(".local</td></tr></table><form id=\"rename\" hidden method=\"post\" action=\"/network/hostname\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<div class=\"fld\"><div class=\"lhdr f g6\"><label for=\"hname-in\">Camera hostname</label>", .{ss.tok[0..]}) catch {};
    putTip(w, "1 to 63 lowercase letters, digits, or dashes. Applied immediately and sent on DHCP renewal.");
    w.writeAll("</div><input type=\"text\" id=\"hname-in\" name=\"name\" maxlength=\"63\" required value=\"") catch {};
    writeHtmlEsc(w, s.name());

    w.writeAll("\"></div><button class=\"btn bp\">Save hostname</button></form></section>" ++
        "<section class=\"block\"><div class=\"f sb g8\"><h3>Wi-Fi</h3><button class=\"btn bs sm\" data-edit=\"wifi-edit\">Change network</button></div>" ++
        "<table class=\"kv\"><tr><td>Connected to</td><td id=\"ssid\">") catch {};
    writeHtmlEsc(w, orQ(s.ssid()));
    w.print("</td></tr><tr><td>Signal</td><td id=\"ov-sig\">{d} dBm</td></tr></table>", .{s.signal}) catch {};
    if (s.wifiState().len > 0) {
        const w_ok = mem.eql(u8, s.wifiState(), "committed");
        const w_warn = mem.eql(u8, s.wifiState(), "testing");
        w.print("<div class=\"al {s}\" id=\"wifi-st\">Wi-Fi status: ", .{
            if (w_ok) "ok" else if (w_warn) "wrn" else "dng",
        }) catch {};
        writeHtmlEsc(w, s.wifiState());
        w.writeAll("</div>") catch {};
    } else {
        w.writeAll("<div class=\"al wrn\" id=\"wifi-st\" hidden></div>") catch {};
    }

    w.print("<div hidden id=\"wifi-edit\"><form method=\"post\" action=\"/network/wifi\">" ++
        "<input type=\"hidden\" name=\"t\" value=\"{s}\">", .{ss.tok[0..]}) catch {};
    w.writeAll(
        \\<div class="f sb g8"><label for="wssid" id="wifi-label">2.4 GHz network</label>
        \\<button type="button" class="net-link" id="scan-btn" aria-controls="scan-list">Scan networks</button></div>
        \\<div id="scan-list"><div id="scan-msg" role="status"></div>
        \\<div hidden id="scan-panel"><input type="search" id="scan-filter" aria-label="Search networks" autocomplete="off" autocapitalize="none" spellcheck="false">
        \\<div id="scan-rows" role="group" aria-label="Nearby networks, strongest first"></div>
        \\<div id="scan-empty" role="status" hidden>No matching networks</div>
        \\<button type="button" class="net-link" id="scan-manual">Enter network name manually</button></div></div>
        \\<div class="fld" id="net-entry"><input type="text" id="wssid" name="ssid" maxlength="32" required autocomplete="off" autocapitalize="none" spellcheck="false" value="
    ) catch {};
    writeHtmlEsc(w, s.ssid());
    w.writeAll("\"><button type=\"button\" id=\"scan-browse\" class=\"net-link\" hidden>Change</button></div>" ++
        "<div class=\"fld\"><div class=\"lhdr f g6\"><label for=\"wpass\">WPA2 password</label>") catch {};
    putTip(w, "WPA2-Personal (8 to 63 chars) derived to PSK on device; never stored in plaintext.");
    w.writeAll("</div><input type=\"text\" id=\"wpass\" name=\"wpass\" minlength=\"8\" maxlength=\"64\" autocomplete=\"off\" autocapitalize=\"none\" autocorrect=\"off\" spellcheck=\"false\" required></div>" ++
        "<p class=\"shn\">The camera reverts to the previous network if connection or DHCP fails within 30 seconds.</p>" ++
        "<button id=\"wifi-save\" class=\"btn bp\" onclick=\"return confirm('Test and switch Wi-Fi? Video pauses briefly while connecting; rolls back automatically on failure.')\">Test &amp; Save Wi-Fi</button></form></div>") catch {};

    w.writeAll("</section><section class=\"block\"><div class=\"f sb g8\"><h3>IPv4</h3><button class=\"btn bs sm\" data-edit=\"ip-edit\">Edit IPv4</button></div>" ++
        "<table class=\"kv\"><tr><td>Address</td><td><span id=\"ov-ip\">") catch {};
    writeHtmlEsc(w, orQ(s.addr()));
    w.writeAll(if (is_static) "</span> · Static" else "</span> · DHCP") catch {};
    w.writeAll("</td></tr><tr><td>Netmask</td><td class=\"mono\" id=\"netmask\">") catch {};
    writeHtmlEsc(w, orQ(s.netmask()));
    w.writeAll("</td></tr><tr><td>Gateway</td><td class=\"mono\" id=\"gateway\">") catch {};
    writeHtmlEsc(w, orQ(s.gateway()));
    w.writeAll("</td></tr><tr><td>DNS</td><td class=\"mono\" id=\"dns\">") catch {};
    writeHtmlEsc(w, orQ(s.dns()));

    w.print("</td></tr></table><form hidden id=\"ip-edit\" method=\"post\" action=\"/network/ip\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<div class=\"fld\"><label for=\"ipmode\">IPv4 mode</label><select id=\"ipmode\" name=\"mode\">" ++
        "<option value=\"dhcp\"{s}>DHCP (recommended default)</option>" ++
        "<option value=\"static\"{s}>Static IPv4</option></select></div>" ++
        "<div id=\"static-fields\"{s}>" ++
        "<div class=\"gr gr2\" style=\"gap:10px\">" ++
        "<div class=\"fld\"><label for=\"sip\">IPv4 address</label><input type=\"text\" id=\"sip\" name=\"ip\" placeholder=\"198.51.100.50\" value=\"", .{
        ss.tok[0..],
        if (!is_static) " selected" else "",
        if (is_static) " selected" else "",
        if (!is_static) " hidden" else "",
    }) catch {};
    writeHtmlEsc(w, if (s.staticIp().len > 0) s.staticIp() else s.addr());
    w.writeAll("\"></div><div class=\"fld\"><label for=\"smask\">Netmask</label><input type=\"text\" id=\"smask\" name=\"netmask\" placeholder=\"255.255.255.0\" value=\"") catch {};
    writeHtmlEsc(w, if (s.staticMask().len > 0) s.staticMask() else if (s.netmask().len > 0) s.netmask() else "255.255.255.0");
    w.writeAll("\"></div><div class=\"fld\"><label for=\"sgw\">Gateway (optional)</label><input type=\"text\" id=\"sgw\" name=\"gateway\" placeholder=\"198.51.100.1\" value=\"") catch {};
    writeHtmlEsc(w, if (s.staticGw().len > 0) s.staticGw() else s.gateway());
    w.writeAll("\"></div><div class=\"fld\"><label for=\"sdns\">DNS server (optional)</label><input type=\"text\" id=\"sdns\" name=\"dns\" placeholder=\"198.51.100.1\" value=\"") catch {};
    writeHtmlEsc(w, if (s.staticDns().len > 0) s.staticDns() else "");
    w.writeAll("\"></div></div></div><button class=\"btn bs\">Save IPv4 settings</button></form></section></div>") catch {};
}

fn trustSnapshot(buf: []u8) []const u8 {
    var path: [544]u8 = undefined;
    const name = fmt.bufPrintZ(&path, "{s}-trust", .{g_run}) catch return "";
    return readFileBounded(name, buf) orelse "";
}

fn trustForm(w: *std.Io.Writer, ss: *const Session, action: []const u8) void {
    w.print("<form method=\"post\" action=\"/firmware/trust\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<input type=\"hidden\" name=\"action\" value=\"{s}\">", .{ ss.tok[0..], action }) catch {};
}

fn putFirmwareTrust(w: *std.Io.Writer, ss: *const Session, snapshot: []const u8) void {
    if (snapshot.len == 0) return;
    var lines = mem.tokenizeScalar(u8, snapshot, '\n');
    const info = lines.next() orelse return;
    const enabled = info[0] == '1';
    const running = if (mem.startsWith(u8, info, "1 Unsigned ")) "Unsigned" else "Signed";
    w.print("<hr class=\"div\"><h2>Firmware security</h2><p>Running firmware · <strong>{s}</strong></p>" ++
        "<p>Only add firmware keys you trust. These keys do not grant SSH access.</p>", .{running}) catch {};
    var builtin = true;
    while (lines.next()) |line| {
        if (line.len < 66 or line[64] != ' ') continue;
        const fp = line[0..64];
        var raw: [32]u8 = undefined;
        _ = fmt.hexToBytes(&raw, fp) catch continue;
        w.writeAll(if (builtin) "<p>Built-in key · " else "<p>Owner key · ") catch {};
        writeHtmlEsc(w, line[65..]);
        w.print("<br><code style=\"overflow-wrap:anywhere\">SHA-256 {s}</code></p>", .{fp}) catch {};
        if (!builtin) {
            trustForm(w, ss, "remove");
            w.print("<input type=\"hidden\" name=\"fp\" value=\"{s}\"><button class=\"btn bd\">Remove key</button></form>", .{fp}) catch {};
        }
        builtin = false;
    }
    trustForm(w, ss, "add");
    w.writeAll("<div class=\"fld\"><label for=\"fw-label\">Key label</label><input id=\"fw-label\" name=\"label\" maxlength=\"31\" required></div>" ++
        "<div class=\"fld\"><label for=\"fw-key\">Ed25519 public key (PEM)</label><textarea id=\"fw-key\" name=\"pem\" rows=\"3\" required></textarea></div>" ++
        "<button class=\"btn bs\">Add signing key</button></form><hr class=\"div\">" ++
        "<strong>Allow unsigned firmware</strong><p>Anyone can package modified code with matching hashes. " ++
        "Installed code runs with full camera privileges. Turning this off cannot undo past changes.</p>") catch {};
    trustForm(w, ss, if (enabled) "off" else "on");
    w.writeAll(if (enabled) "<button class=\"btn bs\">On · Turn off</button></form>" else "<button class=\"btn bd\">Off · Turn on</button></form>") catch {};
    w.writeAll("<p class=\"shn\">Changes take effect immediately.</p>") catch {};
}

fn doFirmwareTrust(r: *const Req) []const u8 {
    var action_buf: [16]u8 = undefined;
    const action = switch (formGet(r, "action", &action_buf)) {
        .found => |v| v,
        else => return "trustbad",
    };
    var arg_buf: [112]u8 = undefined;
    const arg = if (mem.eql(u8, action, "add")) build: {
        var label_buf: [32]u8 = undefined;
        const label = switch (formGet(r, "label", &label_buf)) {
            .found => |v| mem.trim(u8, v, " "),
            else => return "trustbad",
        };
        var pem_buf: [160]u8 = undefined;
        const pem = switch (formGet(r, "pem", &pem_buf)) {
            .found => |v| v,
            else => return "trustbad",
        };
        var lines = mem.tokenizeAny(u8, pem, "\r\n");
        if (!mem.eql(u8, lines.next() orelse "", "-----BEGIN PUBLIC KEY-----")) return "trustbad";
        const b64 = lines.next() orelse return "trustbad";
        if (!mem.eql(u8, lines.next() orelse "", "-----END PUBLIC KEY-----") or lines.next() != null) return "trustbad";
        const decoder = std.base64.standard.Decoder;
        if ((decoder.calcSizeForSlice(b64) catch return "trustbad") != 44) return "trustbad";
        var der: [44]u8 = undefined;
        decoder.decode(&der, b64) catch return "trustbad";
        if (!mem.eql(u8, der[0..12], "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00")) return "trustbad";
        break :build fmt.bufPrintZ(&arg_buf, "add:{s}:{s}", .{ fmt.bytesToHex(der[12..], .lower), label }) catch return "trustbad";
    } else if (mem.eql(u8, action, "remove")) build: {
        var fp_buf: [65]u8 = undefined;
        const fp = switch (formGet(r, "fp", &fp_buf)) {
            .found => |v| v,
            else => return "trustbad",
        };
        break :build fmt.bufPrintZ(&arg_buf, "remove:{s}", .{fp}) catch return "trustbad";
    } else if (mem.eql(u8, action, "on") or mem.eql(u8, action, "off")) action else return "trustbad";
    return switch (webd_hook(g_hook.ptr, "firmware-trust", arg.ptr)) {
        0 => "trustsaved",
        11 => "trustbad",
        13 => "trustunsafe",
        12 => "trustbusy",
        else => "trustfailed",
    };
}

fn putSettings(w: *std.Io.Writer, trust: []const u8, ss: *const Session, s: *const Status, view: View, host: []const u8, ra: *const RtspAuth) void {
    const selected = directory(w, view, "settings", &settings);
    putNetwork(w, ss, s, selected);

    // Sub-pane: Time & NTP
    const ntp_ok = mem.eql(u8, s.ntpState(), "synced");
    w.print("<div class=\"sp{s}\" id=\"net-time\"><div class=\"phd f sb fw g8\"><h2>Time &amp; date</h2>" ++
        "</div>" ++
        "<div id=\"ntp-msg\" class=\"al ok ajax-toast\" hidden></div>" ++
        "<table class=\"kv\" style=\"margin-bottom:16px\">" ++
        "<tr><td>Local time</td><td class=\"mono\" id=\"time_local\">", .{
        if (mem.eql(u8, selected, "net-time")) " on" else "",
    }) catch {};
    writeHtmlEsc(w, orQ(s.timeLocal()));
    w.writeAll("</td></tr><tr><td>UTC time</td><td class=\"mono\" id=\"time_utc\">") catch {};
    writeHtmlEsc(w, orQ(s.timeUtc()));
    w.writeAll("</td></tr><tr><td>NTP status</td><td class=\"mono\" id=\"ntp_summary\">") catch {};
    if (ntp_ok) {
        writeHtmlEsc(w, orQ(s.ntpServer()));
        if (s.ntpOffsetMs().len > 0) {
            w.writeAll(" &middot; offset ") catch {};
            writeHtmlEsc(w, s.ntpOffsetMs());
            w.writeAll(" ms") catch {};
        }
        if (s.ntpSyncedUtc().len > 0) {
            w.writeAll(" &middot; ") catch {};
            writeHtmlEsc(w, s.ntpSyncedUtc());
        }
    } else if (s.ntpError().len > 0) {
        writeHtmlEsc(w, s.ntpError());
    } else {
        w.writeAll("not synced yet") catch {};
    }
    w.print("</td></tr></table>" ++
        "<form method=\"post\" action=\"/network/time\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<div class=\"fld\"><div class=\"lhdr f sb g6 fw\"><span class=\"f g6\"><label for=\"tz-in\">Time zone</label>", .{ss.tok[0..]}) catch {};
    putTip(w, "IANA time zone (e.g. America/New_York, UTC) or POSIX TZ rule.");
    w.writeAll("</span><button type=\"button\" class=\"btn bs xs\" id=\"tz-pick\">Use browser time zone</button></div>" ++
        "<input type=\"text\" id=\"tz-in\" name=\"timezone\" maxlength=\"47\" placeholder=\"America/New_York\" value=\"") catch {};
    writeHtmlEsc(w, s.timezone());
    w.writeAll("\"></div><div class=\"fld\"><div class=\"lhdr f g6\"><label for=\"ntp-in\">NTP servers</label>") catch {};
    putTip(w, "Enter up to four hostnames or IPv4 addresses, separated by spaces or commas. Leave blank to use the default gateway.");
    w.writeAll("</div><input type=\"text\" id=\"ntp-in\" name=\"ntp\" maxlength=\"127\" placeholder=\"Default gateway\" value=\"") catch {};
    writeHtmlEsc(w, s.ntpServers());
    w.print("\"></div><div class=\"f g8 fw\"><button class=\"btn bs\">Save time settings</button>" ++
        "<button type=\"button\" class=\"btn bp\" id=\"ntp-sync-btn\" data-tok=\"{s}\">Sync now</button></div></form></div>", .{ss.tok[0..]}) catch {};

    // Sub-pane: Watchdog & Recovery
    w.print("<div class=\"sp{s}\" id=\"net-wdt\"><div class=\"phd f sb fw g8\"><h2>Watchdog</h2>" ++
        "</div>" ++
        "<table class=\"kv\" style=\"margin-bottom:16px\">" ++
        "<tr><td>Hardware watchdog</td><td class=\"mono\" id=\"wd_hw\">{s}", .{
        if (mem.eql(u8, selected, "net-wdt")) " on" else "",
        s.wdWdt(),
    }) catch {};
    if (s.wd_timeout > 0) w.print(" ({d} s)", .{s.wd_timeout}) catch {};
    w.print("</td></tr><tr><td>Stream probe</td><td class=\"mono\" id=\"wd_st\">{s} ({d} restarts)</td></tr>" ++
        "<tr><td>Wi-Fi link</td><td class=\"mono\" id=\"wd_wf\">{s} ({d} recoveries)</td></tr></table>" ++
        "<form method=\"post\" action=\"/network/watchdog\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<div class=\"fld\"><div class=\"lhdr f g6\"><label for=\"nw-mode\">Restart after repeated ping failures</label>" ++
        "<span class=\"tip\" tabindex=\"0\" aria-label=\"Help\">?<span class=\"tipt\" role=\"tooltip\">" ++
        "If the target stays unreachable, the camera restarts. Wi-Fi recovery always runs." ++
        "</span></span></div>" ++
        "<select id=\"nw-mode\" name=\"netwatch\">" ++
        "<option value=\"off\"{s}>Off</option>" ++
        "<option value=\"on\"{s}>On</option></select></div>" ++
        "<div class=\"fld\"><label for=\"nw-tgt\">Ping target (optional)</label>" ++
        "<input type=\"text\" id=\"nw-tgt\" name=\"target\" maxlength=\"63\" placeholder=\"Default gateway\" value=\"", .{
        s.wdStream(),                           s.wd_restarts,                         s.wdWifi(), s.wd_recovers, ss.tok[0..],
        if (!s.nw_enabled) " selected" else "", if (s.nw_enabled) " selected" else "",
    }) catch {};
    writeHtmlEsc(w, s.nwTarget());
    w.print("\"></div><div class=\"gr gr2\" style=\"gap:10px\"><div class=\"fld\"><label for=\"nw-int\">Interval (s)</label>" ++
        "<input type=\"number\" id=\"nw-int\" name=\"interval\" min=\"30\" max=\"3600\" value=\"{d}\"></div>" ++
        "<div class=\"fld\"><label for=\"nw-fl\">Consecutive failures</label>" ++
        "<input type=\"number\" id=\"nw-fl\" name=\"fails\" min=\"2\" max=\"30\" value=\"{d}\"></div></div>" ++
        "<button class=\"btn bs\">Save watchdog settings</button></form></div>", .{
        s.nw_interval, s.nw_fails,
    }) catch {};

    // Sub-pane: Remote Syslog
    w.print("<div class=\"sp{s}\" id=\"net-syslog\"><div class=\"phd f sb fw g8\"><div class=\"f g6\"><h2>Remote syslog</h2>", .{
        if (mem.eql(u8, selected, "net-syslog")) " on" else "",
    }) catch {};
    putTip(w, "RFC 3164 UDP forwarding (non-blocking; secrets redacted; local RAM logs stay intact).");
    w.print("</div></div>" ++
        "<form method=\"post\" action=\"/logs/syslog\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<div class=\"fld\"><label for=\"sl-en\">Forwarding</label>" ++
        "<select id=\"sl-en\" name=\"syslog\"><option value=\"off\"{s}>Off</option>" ++
        "<option value=\"on\"{s}>On</option></select></div>" ++
        "<div class=\"gr gr2\" style=\"gap:10px\"><div class=\"fld\"><label for=\"sl-host\">Syslog server</label>" ++
        "<input type=\"text\" id=\"sl-host\" name=\"host\" maxlength=\"63\" placeholder=\"198.51.100.98\" value=\"", .{
        ss.tok[0..],
        if (!s.syslog_on) " selected" else "",
        if (s.syslog_on) " selected" else "",
    }) catch {};
    writeHtmlEsc(w, s.syslogHost());
    w.print("\"></div><div class=\"fld\"><label for=\"sl-port\">UDP port</label>" ++
        "<input type=\"number\" id=\"sl-port\" name=\"port\" min=\"1\" max=\"65535\" value=\"{d}\"></div></div>" ++
        "<button class=\"btn bs\">Save syslog settings</button></form><button class=\"jump\" data-go=\"net-logs\">View logs &rsaquo;</button></div>", .{s.syslog_port}) catch {};

    w.print("<div class=\"sp{s}\" id=\"acc-rtsp\"><div class=\"phd f sb fw g8\"><div class=\"f g6\"><h2>RTSP credentials</h2>", .{
        if (mem.eql(u8, selected, "acc-rtsp")) " on" else "",
    }) catch {};
    putTip(w, "Separate video-only credentials for Frigate, VLC, or go2rtc so RTSP clients never receive root/dashboard access.");
    w.writeAll("</div></div>") catch {};
    w.print("<form method=\"post\" action=\"/access/rtsp\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<input type=\"hidden\" name=\"action\" value=\"gen\">" ++
        "<button class=\"btn bs\" onclick=\"return confirm('Generate a new random RTSP stream password? Existing RTSP clients will need the new password.')\">Generate random password</button></form><hr class=\"div\">", .{ss.tok[0..]}) catch {};
    w.print("<form method=\"post\" action=\"/access/rtsp\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<input type=\"hidden\" name=\"action\" value=\"set\">" ++
        "<div class=\"gr gr2\" style=\"gap:10px\">" ++
        "<div class=\"fld\"><div class=\"lhdr f g6\"><label for=\"rtsp-u\">RTSP username</label>", .{ss.tok[0..]}) catch {};
    putTip(w, "1 to 32 letters, digits, ., _, or - (cannot be root).");
    w.writeAll("</div><input type=\"text\" id=\"rtsp-u\" name=\"user\" maxlength=\"32\" required value=\"") catch {};
    writeHtmlEsc(w, ra.user());
    w.writeAll("\"></div><div class=\"fld\"><label for=\"rtsp-p\">New stream password</label>" ++
        "<input type=\"password\" id=\"rtsp-p\" name=\"pw\" minlength=\"1\" maxlength=\"63\" autocomplete=\"new-password\" required></div></div>" ++
        "<button class=\"btn bp\">Save RTSP credentials</button></form><button class=\"jump\" data-go=\"streams\">View stream addresses and credentials &rsaquo;</button></div>") catch {};

    // Sub-pane: Camera password
    w.print("<div class=\"sp{s}\" id=\"acc-pw\"><div class=\"phd f sb fw g8\"><div class=\"f g6\"><h2>Camera password</h2>", .{
        if (mem.eql(u8, selected, "acc-pw")) " on" else "",
    }) catch {};
    putTip(w, "Used for the dashboard and SSH. Changing it keeps your stream login the same.");
    w.print("</div></div><form method=\"post\" action=\"/password\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<div class=\"fld\"><label for=\"cur\">Current password</label>" ++
        "<input type=\"password\" id=\"cur\" name=\"cur\" autocomplete=\"current-password\" required></div>" ++
        "<div class=\"fld\"><label for=\"new\">New password</label>" ++
        "<input type=\"password\" id=\"new\" name=\"new\" autocomplete=\"new-password\" minlength=\"8\" maxlength=\"63\" required></div>" ++
        "<div class=\"fld\"><label for=\"new2\">New password again</label>" ++
        "<input type=\"password\" id=\"new2\" name=\"new2\" autocomplete=\"new-password\" required></div>" ++
        "<button class=\"btn bp\">Change password</button></form></div>", .{ss.tok[0..]}) catch {};

    // Sub-pane: SSH access
    w.print("<div class=\"sp{s}\" id=\"acc-ssh\"><div class=\"phd f sb fw g8\"><h2>SSH access</h2></div>" ++
        "<div class=\"al ok ajax-toast\" hidden></div>", .{
        if (mem.eql(u8, selected, "acc-ssh")) " on" else "",
    }) catch {};
    if (setFind("SSHPW")) |sshpw| {
        putSetting(w, ss, sshpw, confVal(sshpw), s.ae());
    }
    var kl: KeysList = .{};
    keysLoad(&kl);
    w.writeAll("<hr class=\"div\"><div class=\"um\" style=\"margin-bottom:8px\">Authorized ed25519 keys</div>") catch {};
    if (kl.count == 0) {
        w.writeAll("<p class=\"shn\">No keys: SSH takes only the camera password, if SSH password login is on.</p>") catch {};
    }
    for (kl.lines[0..kl.count], 0..) |line, i| {
        const ki = keyParse(line, null);
        w.print("<form class=\"key f g8\" method=\"post\" action=\"/keys/del\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
            "<input type=\"hidden\" name=\"n\" value=\"{d}\"><div>", .{ ss.tok[0..], i }) catch {};
        if (ki.ok) {
            writeHtmlEsc(w, if (ki.comment().len > 0) ki.comment() else "(no comment)");
            w.print("<br><code>{s}</code>", .{ki.fp()}) catch {};
        } else {
            w.writeAll("(a line this camera does not use)") catch {};
        }
        w.writeAll("</div><button class=\"btn bd xs\" onclick=\"return confirm('Remove this key?')\">Remove</button></form>") catch {};
    }
    w.print("<form method=\"post\" action=\"/keys/add\" style=\"margin-top:14px\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<div class=\"fld\"><div class=\"lhdr f g6\"><label for=\"key\">Add SSH key</label>", .{ss.tok[0..]}) catch {};
    putTip(w, "Paste one line from a .pub file generated with ssh-keygen -t ed25519.");
    w.writeAll("</div><textarea id=\"key\" name=\"key\" rows=\"2\" " ++
        "placeholder=\"ssh-ed25519 AAAA... name@computer\" required></textarea></div>" ++
        "<button class=\"btn bs\">Add key</button></form></div>") catch {};

    // Sub-pane: API Token & Metrics
    var tok_buf: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &tok_buf);
    const has_tok = apiTokenRead(&tok_buf);
    w.print("<div class=\"sp{s}\" id=\"acc-api\"><div class=\"phd f sb fw g8\"><div class=\"f g6\"><h2>API token &amp; metrics</h2>", .{
        if (mem.eql(u8, selected, "acc-api")) " on" else "",
    }) catch {};
    putTip(w, "Read-only Bearer token scoped strictly to /metrics (Prometheus), /status.json and the JPEG snapshots /ch0.jpg and /ch1.jpg. Never grants admin or settings access.");
    w.writeAll("</div></div>") catch {};
    if (has_tok) {
        w.print("<div class=\"um\">Bearer token</div><div class=\"ur f g8\"><code id=\"api-value\" data-mask=\"••••••••\" data-plain=\"{s}\">••••••••</code><button class=\"btn bs xs reveal-btn\" data-target=\"api-value\">Show</button>" ++
            "<button type=\"button\" class=\"btn bs xs copy-btn\" data-copy=\"{s}\">Copy</button></div>" ++
            "<div class=\"um\">Prometheus scrape example</div><div class=\"ur f g8\"><code>curl -H \"Authorization: Bearer ••••••••\" http://", .{
            tok_buf[0..], tok_buf[0..],
        }) catch {};
        writeHtmlEsc(w, host);
        w.print("/metrics</code><button type=\"button\" class=\"btn bs xs copy-btn\" data-copy=\"curl -H 'Authorization: Bearer {s}' http://", .{tok_buf[0..]}) catch {};
        writeHtmlEsc(w, host);
        w.print("/metrics\">Copy with token</button></div><div class=\"f g8 fw\" style=\"margin-top:14px\">" ++
            "<form method=\"post\" action=\"/access/token\" style=\"margin:0\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
            "<button class=\"btn bs\" onclick=\"return confirm('Regenerate API token? Existing scrapers will need the new token.')\">Regenerate</button></form>" ++
            "<form method=\"post\" action=\"/access/token/revoke\" style=\"margin:0\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
            "<button class=\"btn bd\" onclick=\"return confirm('Revoke API token?')\">Revoke</button></form></div></div>", .{
            ss.tok[0..], ss.tok[0..],
        }) catch {};
    } else {
        w.print("<form method=\"post\" action=\"/access/token\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
            "<button class=\"btn bp\">Generate read-only API token</button></form></div>", .{ss.tok[0..]}) catch {};
    }

    // Sub-pane: Firmware & Power
    w.print("<div class=\"sp{s}\" id=\"acc-fw\"><div class=\"phd f sb fw g8\"><div class=\"f g6\"><h2>Firmware</h2>", .{
        if (mem.eql(u8, selected, "acc-fw")) " on" else "",
    }) catch {};
    putTip(w, "Firmware updates are verified in RAM before flashing mtd5. Video stops for about a minute during update or restart.");

    w.writeAll("</div></div><table class=\"kv\"><tr><td>Installed version</td><td>") catch {};
    const version = s.version();
    if (mem.startsWith(u8, version, "parapet ") and version.len > 8 and std.ascii.isDigit(version[8])) {
        const end = mem.indexOfScalarPos(u8, version, 8, ' ') orelse version.len;
        writeHtmlEsc(w, version[8..end]);
        w.writeAll("</td></tr><tr><td>Build</td><td>") catch {};
        writeHtmlEsc(w, mem.trimStart(u8, version[end..], " "));
    } else {
        writeHtmlEsc(w, version);
    }
    w.writeAll("</td></tr></table><p class=\"shn\">Video stops for about a minute during installation.</p>") catch {};
    var ota_path: [512]u8 = undefined;
    if (pathJoinZ(&ota_path, g_app, "ota-stage.sh")) |op| {
        if (c.access(op.ptr, c.R_OK) == 0) {
            w.print("<form id=\"otaform\" data-tok=\"{s}\"><div class=\"fld\"><label for=\"otaimg\">Firmware image (.ota)</label>" ++
                "<input id=\"otaimg\" type=\"file\" accept=\".ota\" required></div>" ++
                "<button class=\"btn bp\">Install firmware</button></form>" ++
                "<p id=\"otaresult\" role=\"status\" class=\"shn\"></p><script>", .{ss.tok[0..]}) catch {};
            w.writeAll(OTA_JS) catch {};
            w.writeAll("</script>") catch {};
        }
    }

    putFirmwareTrust(w, ss, trust);
    w.print("</div><div class=\"sp{s}\" id=\"acc-reset\"><div class=\"phd\"><h2>Restart &amp; reset</h2></div>", .{active(selected, "acc-reset")}) catch {};
    w.print("<div class=\"f sb fw g10\"><div><strong>Restart camera</strong>" ++
        "<div class=\"shn\" style=\"margin-top:2px\">Interrupts RTSP and live video for about a minute; saved settings are kept.</div></div>" ++
        "<form method=\"post\" action=\"/reboot\" style=\"margin:0\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<button class=\"btn bd\" onclick=\"return confirm('Restart the camera? Video stops for about a minute.')\">" ++
        "Restart camera</button></form></div>", .{ss.tok[0..]}) catch {};
    putResetForms(w, ss);

    w.writeAll("</div></div></div></section>") catch {};
}

fn putStatus(w: *std.Io.Writer, s: *const Status, view: View, up_str: []const u8) void {
    const mem_used_u: u64 = if (s.mem_total_kb >= s.mem_kb and s.mem_total_kb > 0) @intCast(s.mem_total_kb - s.mem_kb) else 0;
    const mem_tot_u: u64 = if (s.mem_total_kb > 0) @intCast(s.mem_total_kb) else 0;

    const selected = directory(w, view, "status", &diagnostics);
    w.print("<div class=\"sp{s}\" id=\"net-overview\"><div class=\"f sb fw g8\"><h2>Overview</h2><a class=\"btn bs sm\" href=\"/diagnostics.txt\">Download diagnostics</a></div>" ++
        "<section class=\"block\"><div class=\"f sb g8\"><h3>Camera</h3></div><table class=\"kv\">", .{active(selected, "net-overview")}) catch {};
    w.print("<tr><td>Encoder</td><td class=\"mono\" id=\"encoder\">{s}</td></tr>", .{orQ(s.encoder())}) catch {};

    w.print("<tr><td>Uptime</td><td id=\"uptime\">{s}", .{up_str}) catch {};
    w.writeAll("</td></tr></table></section><section class=\"block\"><div class=\"f sb g8\"><h3>Network</h3><button class=\"jump\" data-go=\"network\">Edit network &rsaquo;</button></div>" ++
        "<table class=\"kv\"><tr><td>Wi-Fi</td><td><span data-reading=\"ssid\">") catch {};
    writeHtmlEsc(w, s.ssid());
    w.print("</span> (<span id=\"signal2\">{d}</span> dBm)</td></tr><tr><td>IPv4</td><td class=\"mono\" id=\"addr\">", .{s.signal}) catch {};
    writeHtmlEsc(w, s.addr());
    w.writeAll("</td></tr><tr><td>MAC</td><td class=\"mono\" id=\"mac\">") catch {};
    writeHtmlEsc(w, orQ(s.mac()));
    w.writeAll("</td></tr><tr><td>BSSID</td><td class=\"mono\" id=\"bssid\">") catch {};
    writeHtmlEsc(w, orQ(s.bssid()));

    w.writeAll("</td></tr></table></section><section class=\"block\"><h3>Storage &amp; memory</h3>") catch {};
    putMeter(w, "n-ram", "RAM", mem_used_u, mem_tot_u, true);
    putMeter(w, "n-rom", "/rom JFFS2 (mtd6)", s.rom_used_kb, s.rom_total_kb, false);
    putMeter(w, "n-tmp", "/tmp (RAM disk)", s.tmp_used_kb, s.tmp_total_kb, true);
    w.print("<table class=\"kv\" style=\"margin-top:14px\"><tr><td>RAM detail</td><td class=\"mono\" id=\"ram-det\">" ++
        "avail {d} MB &middot; cache {d} MB</td></tr></table></section></div>", .{
        @divTrunc(s.mem_kb, 1024), @divTrunc(s.mem_cache_kb, 1024),
    }) catch {};

    w.print("<div class=\"sp{s}\" id=\"viewers\"><div class=\"phd f sb fw g8\"><h2>Stream viewers</h2><button class=\"jump\" data-go=\"streams\">Stream addresses &rsaquo;</button></div>" ++
        "<p><strong><span data-reading=\"rtsp_playing\">{d}</span> playing</strong> &middot; Main <span data-reading=\"ch0_rtsp\">{d}</span> &middot; Sub <span data-reading=\"ch1_rtsp\">{d}</span></p>" ++
        "<p class=\"shn\"><span data-reading=\"rtsp\">{d}</span> of 8 RTSP connections &middot; Signed in and idle <span data-reading=\"rtsp_idle\">{d}</span> &middot; Awaiting login <span data-reading=\"rtsp_pending\">{d}</span></p>" ++
        "<p class=\"shn\">Rejected logins since streaming service started &middot; <span data-reading=\"rtsp_rejections\">{d}</span></p><div class=\"mono\" id=\"clients\">", .{
        active(selected, "viewers"), s.ch0_rtsp + s.ch1_rtsp, s.ch0_rtsp,     s.ch1_rtsp,
        s.rtsp,                      s.rtsp_idle,             s.rtsp_pending, s.rtsp_rejections,
    }) catch {};
    if (s.nclients == 0) {
        w.writeAll("none") catch {};
    } else {
        for (0..s.nclients) |i| {
            if (i > 0) w.writeAll("<br>") catch {};
            writeHtmlEsc(w, s.client(i));
        }
    }

    w.writeAll("</div></div>") catch {};
    // Sub-pane: Logs
    w.print("<div class=\"sp{s}\" id=\"net-logs\"><div class=\"phd f sb fw g8\"><div class=\"f g6\"><h2>Logs</h2>", .{
        if (mem.eql(u8, selected, "net-logs")) " on" else "",
    }) catch {};
    putTip(w, "Read-only bounded tail (secrets and credentials are never exposed).");
    w.writeAll("</div><div class=\"f g8 fw\"><button type=\"button\" class=\"btn bs sm\" id=\"log-ref\">Refresh</button>" ++
        "<a class=\"btn bs sm\" href=\"/diagnostics.txt\" style=\"text-decoration:none\">Download diagnostics</a></div></div>" ++
        "<label>Source <select id=\"log-source\">") catch {};
    for (LOG_SOURCES) |src| w.print("<option value=\"{s}\">{s}</option>", .{ src.id, src.label }) catch {};
    w.writeAll("</select></label><pre class=\"log\" id=\"log-out\"></pre><button class=\"jump\" data-go=\"net-syslog\">Remote syslog &rsaquo;</button></div></div></div></section>") catch {};
}

fn dashPage(fd: c_int, ss: *const Session, query: []const u8, head: bool) void {
    var s: Status = .{};
    statusGet(&s);
    var ra = rtspAuthLoad();
    defer ra.zero();
    var up_buf: [32]u8 = undefined;
    const up_str = fmtUptime(&up_buf, s.uptime);
    const host = if (s.addr().len > 0) s.addr() else s.name();
    const disp_name = if (s.name().len > 0) s.name() else "Parapet camera";
    const m_code = queryParam(query, "m");

    const view = View.parse(query);
    var w = std.Io.Writer.fixed(&g_page);
    pageHead(&w, disp_name, query);

    w.writeAll("<div class=\"sh\"><header class=\"hd f g10\"><span class=\"bm\" role=\"img\" aria-label=\"Parapet\">") catch {};
    w.writeAll(design.logo_svg) catch {};
    w.writeAll("</span><span id=\"name\">") catch {};
    writeHtmlEsc(&w, disp_name);
    w.writeAll("</span><nav class=\"nav f\" aria-label=\"Dashboard\">") catch {};
    for ([_][]const u8{ "live", "streams", "settings", "status" }, [_][]const u8{ "Live", "Streams", "Settings", "Status" }, [_][]const u8{
        "M2 5h14v14H2z M16 10l6-4v12l-6-4",                        "M8 8h12v12H8z M4 16V4h12",
        "M3 7h4m4 0h10 M3 17h10m4 0h4 M7 4h4v6H7z M13 14h4v6h-4z", "M2 12h5l3-9 4 18 3-9h5",
    }) |id, label, path| w.print("<button class=\"tab{s}\" data-tab=\"{s}\"><svg viewBox=\"0 0 24 24\"><path d=\"{s}\"/></svg>{s}</button>", .{ active(view.tab, id), id, path, label }) catch {};
    w.writeAll(
        \\</nav><button id="mode-btn" class="tool" aria-label="Light mode" title="Light mode">
        \\<svg viewBox="0 0 24 24" aria-hidden="true"><g class="sun"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/></g><path class="moon" d="M20 15A9 9 0 0 1 9 3a9 9 0 1 0 11 12Z"/></svg></button>
    ) catch {};
    w.print("<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"t\" value=\"{s}\"><button class=\"tool\">Log out</button></form></header>", .{ss.tok[0..]}) catch {};
    w.writeAll("<main class=\"mw\">") catch {};
    var trust_buf: [768]u8 = undefined;
    const trust = trustSnapshot(&trust_buf);
    if (mem.startsWith(u8, trust, "1 ")) {
        w.writeAll("<div class=\"al dng\" role=\"alert\">Unsigned firmware is allowed. Updates can run modified code with full camera privileges.</div>") catch {};
    }
    putDevOverride(&w);
    if (m_code) |mc| {
        if (msgFind(mc)) |msg| {
            w.print("<div id=\"flash-msg\" class=\"al {s} f sb g8\" data-code=\"{s}\"><span>{s}</span>" ++
                "<button type=\"button\" class=\"al-x\" aria-label=\"Dismiss\">&times;</button></div>", .{
                if (msg.ok) "ok" else "dng", msg.code, msg.text,
            }) catch {};
        }
    }

    putLive(&w, ss, &s, view);
    putStreams(&w, ss, &s, view, host, &ra);
    putSettings(&w, trust, ss, &s, view, host, &ra);
    putStatus(&w, &s, view, up_str);
    w.writeAll("</main></div><script>") catch {};
    w.writeAll(LIVE_JS) catch {};
    w.writeAll("</script></body></html>\n") catch {
        // a page cut off at PAGE_MAX loses its script (no live view, no controls): say so instead
        log("dashboard page larger than {d} bytes: not sent", .{PAGE_MAX});
        respond(fd, "500 Internal Server Error", "text/plain", null, "dashboard page too large\n", head);
        return;
    };
    respond(fd, "200 OK", "text/html; charset=utf-8", null, w.buffered(), head);
}

// ---------------------------------------------------------------- actions
fn liveSend(fd: c_int, msg: []const u8) bool {
    var pbuf: [256]u8 = undefined;
    const sp = pathJoinZ(&pbuf, g_run, "live.sock") orelse return false;
    return webd_live_send(sp.ptr, fd, msg.ptr, msg.len) == 0;
}

fn pwLoad(buf: []u8) ?[:0]const u8 {
    var pbuf: [512]u8 = undefined;
    const p = pathJoinZ(&pbuf, g_rom, "password") orelse return null;
    const data = readFileBounded(p, buf) orelse return null;
    if (data.len == 0 or mem.indexOf(u8, data, "SHADOW=$6$") == null) return null;
    return buf[0..data.len :0];
}

fn doLogin(fd: c_int, r: *const Req) void {
    if (loginLocked()) {
        loginPage(fd, "429 Too Many Requests", "Too many wrong passwords: wait a minute and try again.", r.query, false);
        return;
    }
    var pwbuf: [512]u8 = undefined;
    const pw_file = pwLoad(&pwbuf) orelse {
        loginPage(fd, "403 Forbidden", "This camera has no password yet: set one on the setup page.", r.query, false);
        return;
    };
    var pw: [128]u8 = undefined;
    defer std.crypto.secureZero(u8, &pw);
    const got = switch (formGet(r, "pw", &pw)) {
        .found => |s| s,
        else => null,
    };
    if (got == null or webd_pw_check(pw_file.ptr, got.?.ptr) == 0) {
        loginFailed();
        log("login refused from {s}", .{r.peer});
        loginPage(fd, "403 Forbidden", "Wrong password.", r.query, false);
        return;
    }
    const ss = sessNew() orelse {
        loginPage(fd, "500 Internal Server Error", "The camera could not start a session.", r.query, false);
        return;
    };
    var ckbuf: [160]u8 = undefined;
    const ck = fmt.bufPrint(&ckbuf, "Set-Cookie: psid={s}; Path=/; HttpOnly; SameSite=Strict\r\n", .{ss.id[0..]}) catch return;
    log("login from {s}", .{r.peer});
    redirect(fd, "/", ck);
}

fn doSet(r: *const Req) []const u8 {
    var kbuf: [24]u8 = undefined;
    var vbuf: [24]u8 = undefined;
    const k = switch (formGet(r, "k", &kbuf)) {
        .found => |s| s,
        else => return "write",
    };
    const v = switch (formGet(r, "v", &vbuf)) {
        .found => |s| s,
        else => return "write",
    };
    const st = setFind(k) orelse return "write";
    var valid = false;
    for (st.vals) |allowed| {
        if (mem.eql(u8, v, allowed)) {
            valid = true;
            break;
        }
    }
    if (!valid) return "write";
    if (mem.eql(u8, k, "SSHPW") and mem.eql(u8, v, "off") and keyCount() == 0) {
        return "nokeys";
    }
    var outbuf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&outbuf);
    for (&SETTINGS) |*item| {
        const val = if (item == st) v else confVal(item);
        w.print("{s}={s}\n", .{ item.key, val }) catch return "write";
    }
    var p1: [512]u8 = undefined;
    var p2: [512]u8 = undefined;
    const dp = pathJoinZ(&p1, g_rom, "dashboard.conf") orelse return "write";
    const rp = pathJoinZ(&p2, g_run, "replay.ctl") orelse return "write";
    if (!writeAtomic(dp, w.buffered(), 0o600) or !writeAtomic(rp, w.buffered(), 0o644)) {
        return "write";
    }
    log("set {s}={s}", .{ k, v });
    if (mem.eql(u8, k, "WHITELIGHT") and runHook("whitelight", v) != 0) return "hook";
    if (mem.eql(u8, k, "LED") and runHook("led", v) != 0) return "hook";
    if (mem.eql(u8, k, "SSHPW") and runHook("sshpw", v) != 0) return "hook";
    return "saved";
}

fn doKeyAdd(r: *const Req) []const u8 {
    var kbuf: [1024]u8 = undefined;
    const raw = switch (formGet(r, "key", &kbuf)) {
        .found => |s| s,
        else => return "badkey",
    };
    const trimmed = mem.trim(u8, raw, " \t\r\n");
    for (trimmed) |ch| {
        if (ch < 0x20 or ch > 0x7e) return "badkey";
    }
    var blob: [51]u8 = undefined;
    const ki = keyParse(trimmed, &blob);
    if (!ki.ok) return "badkey";

    var kl: KeysList = .{};
    keysLoad(&kl);
    var have: usize = 0;
    for (kl.lines[0..kl.count]) |line| {
        var ob: [51]u8 = undefined;
        const o = keyParse(line, &ob);
        if (o.ok) {
            if (mem.eql(u8, &ob, &blob)) return "dupkey";
            have += 1;
        }
    }
    if (have >= MAX_KEYS) return "fullkeys";
    if (!keysSave(&kl, null, trimmed)) return "write";
    log("SSH key added: {s}", .{ki.fp()});
    return if (runHook("keys", null) != 0) "hook" else "keyadded";
}

fn doKeyDel(r: *const Req) []const u8 {
    var vbuf: [8]u8 = undefined;
    const v = switch (formGet(r, "n", &vbuf)) {
        .found => |s| s,
        else => return "write",
    };
    if (v.len == 0) return "write";
    for (v) |ch| {
        if (ch < '0' or ch > '9') return "write";
    }
    const idx = fmt.parseInt(usize, v, 10) catch return "write";
    var kl: KeysList = .{};
    keysLoad(&kl);
    if (idx >= kl.count) return "write";

    var valid_remaining: usize = 0;
    for (kl.lines[0..kl.count], 0..) |line, j| {
        if (j != idx and keyParse(line, null).ok) valid_remaining += 1;
    }
    const target = keyParse(kl.lines[idx], null);
    if (valid_remaining == 0 and mem.eql(u8, confVal(setFind("SSHPW").?), "off")) {
        return "lastkey";
    }
    if (!keysSave(&kl, idx, null)) return "write";
    log("SSH key removed: {s}", .{if (target.ok) target.fp() else "(other line)"});
    return if (runHook("keys", null) != 0) "hook" else "keyremoved";
}

fn doPassword(r: *const Req, me: *Session) []const u8 {
    if (loginLocked()) return "locked";
    var cur_buf: [128]u8 = undefined;
    var nw_buf: [128]u8 = undefined;
    var nw2_buf: [128]u8 = undefined;
    var file_buf: [512]u8 = undefined;
    var pwbuf: [512]u8 = undefined;
    defer {
        std.crypto.secureZero(u8, &cur_buf);
        std.crypto.secureZero(u8, &nw_buf);
        std.crypto.secureZero(u8, &nw2_buf);
        std.crypto.secureZero(u8, &file_buf);
        std.crypto.secureZero(u8, &pwbuf);
    }

    const cur = switch (formGet(r, "cur", &cur_buf)) {
        .found => |s| s,
        else => null,
    };
    const pw_file = pwLoad(&pwbuf);
    if (cur == null or pw_file == null or webd_pw_check(pw_file.?.ptr, cur.?.ptr) == 0) {
        loginFailed();
        return "badpw";
    }
    const nw = switch (formGet(r, "new", &nw_buf)) {
        .found => |s| s,
        else => return "pwrules",
    };
    if (webd_pw_ok(nw.ptr) == 0) return "pwrules";
    const nw2 = switch (formGet(r, "new2", &nw2_buf)) {
        .found => |s| s,
        else => return "pwmatch",
    };
    if (!mem.eql(u8, nw, nw2)) return "pwmatch";
    if (webd_pw_update_admin(pw_file.?.ptr, nw.ptr, &file_buf, file_buf.len) != 0) return "write";

    var pbuf: [512]u8 = undefined;
    const pp = pathJoinZ(&pbuf, g_rom, "password") orelse return "write";
    if (!writeAtomic(pp, cStrSlice(&file_buf), 0o600)) return "write";

    for (&g_sessions) |*s| {
        if (s != me) s.clear();
    }
    log("password changed from {s}", .{r.peer});
    _ = liveSend(-1, "drop\n");
    return if (runHook("password", null) != 0) "hook" else "pwchanged";
}

fn doRtspCreds(r: *const Req) []const u8 {
    var act_buf: [16]u8 = undefined;
    var u_buf: [64]u8 = undefined;
    var p_buf: [128]u8 = undefined;
    var pwbuf: [512]u8 = undefined;
    var file_buf: [512]u8 = undefined;
    defer {
        std.crypto.secureZero(u8, &p_buf);
        std.crypto.secureZero(u8, &pwbuf);
        std.crypto.secureZero(u8, &file_buf);
    }

    const pw_file = pwLoad(&pwbuf) orelse return "write";
    const act = switch (formGet(r, "action", &act_buf)) {
        .found => |s| s,
        else => "set",
    };

    var ppath: [512]u8 = undefined;
    const pp = pathJoinZ(&ppath, g_rom, "password") orelse return "write";

    if (mem.eql(u8, act, "gen")) {
        if (webd_pw_update_rtsp(pw_file.ptr, null, null, &file_buf, file_buf.len) != 0) return "write";
        if (!writeAtomic(pp, cStrSlice(&file_buf), 0o600)) return "write";
        log("RTSP stream credentials generated from {s}", .{r.peer});
        return "rtspgen";
    } else if (mem.eql(u8, act, "set")) {
        const raw_u = switch (formGet(r, "user", &u_buf)) {
            .found => |s| mem.trim(u8, s, " \t\r\n"),
            else => return "badrtsp",
        };
        var u_z: [40]u8 = [_]u8{0} ** 40;
        if (raw_u.len == 0 or raw_u.len >= u_z.len) return "badrtsp";
        @memcpy(u_z[0..raw_u.len], raw_u);
        if (webd_rtsp_user_ok(@ptrCast(&u_z)) == 0) return "badrtsp";

        const spw = switch (formGet(r, "pw", &p_buf)) {
            .found => |s| s,
            else => return "badrtsp",
        };
        if (webd_rtsp_password_ok(spw.ptr) == 0) return "badrtsp";
        if (webd_pw_update_rtsp(pw_file.ptr, @ptrCast(&u_z), spw.ptr, &file_buf, file_buf.len) != 0) return "write";
        if (!writeAtomic(pp, cStrSlice(&file_buf), 0o600)) return "write";
        log("RTSP stream credentials updated from {s} (user={s})", .{ r.peer, raw_u });
        return "rtspsaved";
    }
    return "badrtsp";
}

// ---------------------------------------------------------------- network management
fn isValidIpv4(s: []const u8) bool {
    if (s.len < 7 or s.len > 15) return false;
    var parts: usize = 0;
    var it = mem.splitScalar(u8, s, '.');
    while (it.next()) |oct| {
        if (oct.len == 0 or oct.len > 3) return false;
        if (oct.len > 1 and oct[0] == '0') return false;
        for (oct) |ch| {
            if (ch < '0' or ch > '9') return false;
        }
        const val = fmt.parseInt(u16, oct, 10) catch return false;
        if (val > 255) return false;
        parts += 1;
    }
    return parts == 4;
}

fn doHostname(r: *const Req) []const u8 {
    var nbuf: [72]u8 = undefined;
    const raw = switch (formGet(r, "name", &nbuf)) {
        .found => |s| s,
        else => return "badhost",
    };
    const trimmed = mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len < 1 or trimmed.len > 63 or trimmed[0] == '-' or trimmed[trimmed.len - 1] == '-') {
        return "badhost";
    }
    var clean: [64]u8 = undefined;
    for (trimmed, 0..) |ch, idx| {
        if (ch >= 'A' and ch <= 'Z') {
            clean[idx] = ch - 'A' + 'a';
        } else if ((ch >= 'a' and ch <= 'z') or (ch >= '0' and ch <= '9') or ch == '-') {
            clean[idx] = ch;
        } else {
            return "badhost";
        }
    }
    clean[trimmed.len] = 0;
    const host_z: [:0]const u8 = clean[0..trimmed.len :0];

    // Preserve other keys (e.g. TIMEZONE=) in ROM/camera.conf
    var pbuf: [512]u8 = undefined;
    var oldbuf: [1024]u8 = undefined;
    var outbuf: [1024]u8 = undefined;
    const cp = pathJoinZ(&pbuf, g_rom, "camera.conf") orelse return "write";
    var w = std.Io.Writer.fixed(&outbuf);
    w.print("NAME={s}\n", .{host_z}) catch return "write";
    if (readFileBounded(cp, &oldbuf)) |existing| {
        var it = mem.splitScalar(u8, existing, '\n');
        while (it.next()) |raw_line| {
            const line = mem.trimRight(u8, raw_line, "\r");
            if (line.len == 0 or mem.startsWith(u8, line, "NAME=")) continue;
            w.writeAll(line) catch return "write";
            w.writeByte('\n') catch return "write";
        }
    }
    if (!writeAtomic(cp, w.buffered(), 0o600)) return "write";
    log("hostname set to {s}", .{host_z});
    return if (runHook("hostname", host_z) != 0) "hook" else "hostsaved";
}

fn decodeWpaSsid(in: []const u8, out: []u8) ?[]const u8 {
    var o: usize = 0;
    var i: usize = 0;
    while (i < in.len) : (i += 1) {
        var ch = in[i];
        if (ch == '\\') {
            i += 1;
            if (i >= in.len) return null;
            switch (in[i]) {
                '\\' => ch = '\\',
                '"' => ch = '"',
                'n' => ch = '\n',
                'r' => ch = '\r',
                't' => ch = '\t',
                'e' => ch = 0x1b,
                'x' => {
                    if (i + 2 >= in.len) return null;
                    const hi = hexVal(in[i + 1]) orelse return null;
                    const lo = hexVal(in[i + 2]) orelse return null;
                    ch = (hi << 4) | lo;
                    i += 2;
                },
                else => return null,
            }
        }
        if (ch == 0 or o >= out.len) return null;
        out[o] = ch;
        o += 1;
    }
    if (o == 0) return null;
    return out[0..o];
}

fn flagsHasWpa2Psk(flags: []const u8) bool {
    var pos: usize = 0;
    while (mem.indexOfPos(u8, flags, pos, "[WPA2-")) |idx| {
        const end = mem.indexOfScalarPos(u8, flags, idx, ']') orelse flags.len;
        const seg = flags[idx..end];
        if (mem.indexOf(u8, seg, "PSK") != null and mem.indexOf(u8, seg, "CCMP") != null) return true;
        pos = idx + 1;
    }
    return false;
}

fn wifiScanResults(buf: []u8) ?[]const u8 {
    if (runHook("wifi-scan", null) != 0) return null;
    var pbuf: [512]u8 = undefined;
    const fp = pathJoinZ(&pbuf, g_run, "wifi-scan.txt") orelse return null;
    const data = readFileBounded(fp, buf) orelse return null;
    // A header alone is a valid empty scan. wpa_cli can also print FAIL and exit successfully.
    if (!mem.startsWith(u8, data, "bssid /")) return null;
    return data;
}

fn serveWifiScan(fd: c_int) void {
    var scan_raw: [16384]u8 = undefined;
    const data = wifiScanResults(&scan_raw) orelse
        return respondJsonResult(fd, "500 Internal Server Error", false, "scan", "Wi-Fi scan failed. Try again.");
    var pbuf: [512]u8 = undefined;
    var sbuf: [2048]u8 = undefined;
    var bssid_buf: [24]u8 = undefined;
    var bssid_len: usize = 0;
    if (pathJoinZ(&pbuf, g_run, "wifi-status.txt")) |sp| {
        if (readFileBounded(sp, &sbuf)) |status| {
            if (kvGet(status, "bssid")) |v| setField(&bssid_buf, &bssid_len, v);
        }
    }

    const ScanNet = struct {
        ssid_buf: [32]u8 = undefined,
        ssid_len: usize = 0,
        rssi: i32 = -100,
        wpa2: bool = false,

        fn ahead(a: @This(), b: @This()) bool {
            return if (a.wpa2 != b.wpa2) a.wpa2 else a.rssi > b.rssi;
        }
    };
    var nets: [24]ScanNet = [_]ScanNet{.{}} ** 24;
    var nnets: usize = 0;

    var it = mem.splitScalar(u8, data, '\n');
    _ = it.next(); // header line
    while (it.next()) |raw_line| {
        const line = mem.trimRight(u8, raw_line, "\r");
        var cols = mem.splitScalar(u8, line, '\t');
        _ = cols.next() orelse continue; // bssid
        const freq = parseLeadingInt(u32, cols.next() orelse continue) orelse continue;
        if (freq < 2400 or freq > 2500) continue;
        const rssi_s = cols.next() orelse continue;
        const flags_s = cols.next() orelse continue;
        const ssid_raw = cols.rest();
        if (ssid_raw.len == 0) continue;
        var dec_buf: [32]u8 = undefined;
        const ssid = decodeWpaSsid(ssid_raw, &dec_buf) orelse continue;
        if (!std.unicode.utf8ValidateSlice(ssid)) continue;
        const rssi = parseLeadingInt(i32, rssi_s) orelse -100;
        const wpa2 = flagsHasWpa2Psk(flags_s);

        // Keep the best entries as they arrive, even when the scan exceeds the list limit.
        var cur = ScanNet{ .rssi = rssi, .wpa2 = wpa2 };
        setField(&cur.ssid_buf, &cur.ssid_len, ssid);
        var pos: usize = 0;
        while (pos < nnets) : (pos += 1) {
            const prev = nets[pos];
            if (mem.eql(u8, prev.ssid_buf[0..prev.ssid_len], ssid)) break;
        }
        if (pos < nnets) {
            if (!cur.ahead(nets[pos])) continue;
        } else if (nnets < nets.len) {
            nnets += 1;
        } else {
            pos -= 1;
            if (!cur.ahead(nets[pos])) continue;
        }
        while (pos > 0 and cur.ahead(nets[pos - 1])) : (pos -= 1) {
            nets[pos] = nets[pos - 1];
        }
        nets[pos] = cur;
    }

    const JsonNet = struct { ssid: []const u8, rssi: i32, wpa2: bool };
    var jnets: [nets.len]JsonNet = undefined;
    for (0..nnets) |i| {
        jnets[i] = .{
            .ssid = nets[i].ssid_buf[0..nets[i].ssid_len],
            .rssi = nets[i].rssi,
            .wpa2 = nets[i].wpa2,
        };
    }

    var w = std.Io.Writer.fixed(&g_page);
    std.json.Stringify.value(.{
        .ok = true,
        .bssid = bssid_buf[0..bssid_len],
        .networks = jnets[0..nnets],
    }, .{}, &w) catch {};
    w.writeByte('\n') catch {};
    respond(fd, "200 OK", "application/json", null, w.buffered(), false);
}

fn doWifiSave(r: *const Req) []const u8 {
    var sbuf: [40]u8 = undefined;
    var pskbuf: [72]u8 = undefined;
    var dk: [32]u8 = undefined;
    var wpa_out: [512]u8 = undefined;
    defer {
        std.crypto.secureZero(u8, &pskbuf);
        std.crypto.secureZero(u8, &dk);
        std.crypto.secureZero(u8, &wpa_out);
    }

    const ssid = switch (formGet(r, "ssid", &sbuf)) {
        .found => |s| s,
        else => return "badwifi",
    };
    const psk = switch (formGet(r, "wpass", &pskbuf)) {
        .found => |s| s,
        .absent => switch (formGet(r, "psk", &pskbuf)) {
            .found => |s| s,
            else => return "badwifi",
        },
        .invalid => return "badwifi",
    };
    if (ssid.len < 1 or ssid.len > 32) return "badwifi";

    var psk_hex: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &psk_hex);
    const hex_chars = "0123456789abcdef";

    if (psk.len == 64) {
        for (psk, 0..) |ch, idx| {
            if (hexVal(ch) == null) return "badwifi";
            psk_hex[idx] = ascii.toLower(ch);
        }
    } else if (psk.len >= 8 and psk.len <= 63) {
        for (psk) |ch| {
            if (ch < 0x20 or ch > 0x7e) return "badwifi";
        }
        std.crypto.pwhash.pbkdf2(&dk, psk, ssid, 4096, std.crypto.auth.hmac.HmacSha1) catch return "write";
        for (dk, 0..) |b, i| {
            psk_hex[2 * i] = hex_chars[b >> 4];
            psk_hex[2 * i + 1] = hex_chars[b & 0xf];
        }
    } else {
        return "badwifi";
    }

    var ssid_hex: [64]u8 = undefined;
    for (ssid, 0..) |b, i| {
        ssid_hex[2 * i] = hex_chars[b >> 4];
        ssid_hex[2 * i + 1] = hex_chars[b & 0xf];
    }

    var w = std.Io.Writer.fixed(&wpa_out);
    w.print("ctrl_interface=/tmp/parapet/wpa\nnetwork={{\n    ssid={s}\n    psk={s}\n    proto=RSN\n" ++
        "    key_mgmt=WPA-PSK\n    pairwise=CCMP\n}}\n", .{
        ssid_hex[0 .. ssid.len * 2],
        psk_hex[0..64],
    }) catch return "write";

    var p1: [512]u8 = undefined;
    var p2: [512]u8 = undefined;
    const cand = pathJoinZ(&p1, g_run, "wpa_candidate.conf") orelse return "write";
    const stp = pathJoinZ(&p2, g_run, "wifi-apply.state") orelse return "write";
    if (!writeAtomic(cand, w.buffered(), 0o600)) return "write";
    _ = writeAtomic(stp, "testing\n", 0o644);
    log("Wi-Fi candidate staged (safe commit/rollback starting)", .{});
    return if (runHook("wifi-apply", null) != 0) "hook" else "wifitry";
}

fn doNetMode(r: *const Req) []const u8 {
    var mbuf: [16]u8 = undefined;
    const mode = switch (formGet(r, "mode", &mbuf)) {
        .found => |s| s,
        else => return "badnet",
    };
    var outbuf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&outbuf);
    if (mem.eql(u8, mode, "dhcp")) {
        w.writeAll("MODE=dhcp\n") catch return "write";
    } else if (mem.eql(u8, mode, "static")) {
        var ipb: [24]u8 = undefined;
        var mkb: [24]u8 = undefined;
        var gwb: [24]u8 = undefined;
        var dnb: [48]u8 = undefined;
        const ip = switch (formGet(r, "ip", &ipb)) {
            .found => |s| mem.trim(u8, s, " \t"),
            else => return "badnet",
        };
        const mask = switch (formGet(r, "netmask", &mkb)) {
            .found => |s| mem.trim(u8, s, " \t"),
            else => return "badnet",
        };
        const gw = switch (formGet(r, "gateway", &gwb)) {
            .found => |s| mem.trim(u8, s, " \t"),
            .absent => "",
            .invalid => return "badnet",
        };
        const dns = switch (formGet(r, "dns", &dnb)) {
            .found => |s| mem.trim(u8, s, " \t"),
            .absent => "",
            .invalid => return "badnet",
        };
        if (!isValidIpv4(ip) or !isValidIpv4(mask)) return "badnet";
        if (gw.len > 0 and !isValidIpv4(gw)) return "badnet";
        if (dns.len > 0 and !isValidIpv4(dns)) return "badnet";
        w.print("MODE=static\nIP={s}\nNETMASK={s}\n", .{ ip, mask }) catch return "write";
        if (gw.len > 0) w.print("GATEWAY={s}\n", .{gw}) catch return "write";
        if (dns.len > 0) w.print("DNS={s}\n", .{dns}) catch return "write";
    } else {
        return "badnet";
    }
    var pbuf: [512]u8 = undefined;
    var oldbuf: [512]u8 = undefined;
    const np = pathJoinZ(&pbuf, g_rom, "network.conf") orelse return "write";
    if (readFileBounded(np, &oldbuf)) |existing| {
        var it = mem.splitScalar(u8, existing, '\n');
        while (it.next()) |raw_line| {
            const line = mem.trimRight(u8, raw_line, "\r");
            if (mem.startsWith(u8, line, "NETWATCH")) {
                w.writeAll(line) catch return "write";
                w.writeByte('\n') catch return "write";
            }
        }
    }
    if (!writeAtomic(np, w.buffered(), 0o600)) return "write";
    log("network mode saved: {s}", .{mode});
    return if (runHook("netmode", null) != 0) "hook" else "netsaved";
}

fn doWatchdogSave(r: *const Req) []const u8 {
    var mbuf: [16]u8 = undefined;
    var tbuf: [72]u8 = undefined;
    var ibuf: [16]u8 = undefined;
    var fbuf: [16]u8 = undefined;
    const nw = switch (formGet(r, "netwatch", &mbuf)) {
        .found => |s| s,
        else => return "badwd",
    };
    if (!mem.eql(u8, nw, "on") and !mem.eql(u8, nw, "off")) return "badwd";
    const tgt = switch (formGet(r, "target", &tbuf)) {
        .found => |s| mem.trim(u8, s, " \t\r\n"),
        .absent => "",
        .invalid => return "badwd",
    };
    if (tgt.len > 0 and !ntpHostValid(tgt)) return "badwd";
    const int_s = switch (formGet(r, "interval", &ibuf)) {
        .found => |s| mem.trim(u8, s, " \t"),
        .absent => "60",
        .invalid => return "badwd",
    };
    const fl_s = switch (formGet(r, "fails", &fbuf)) {
        .found => |s| mem.trim(u8, s, " \t"),
        .absent => "5",
        .invalid => return "badwd",
    };
    const iv = fmt.parseInt(i32, int_s, 10) catch return "badwd";
    const fl = fmt.parseInt(i32, fl_s, 10) catch return "badwd";
    if (iv < 30 or iv > 3600 or fl < 2 or fl > 30) return "badwd";

    var pbuf: [512]u8 = undefined;
    var oldbuf: [512]u8 = undefined;
    var outbuf: [512]u8 = undefined;
    const np = pathJoinZ(&pbuf, g_rom, "network.conf") orelse return "write";
    var w = std.Io.Writer.fixed(&outbuf);
    if (readFileBounded(np, &oldbuf)) |existing| {
        var it = mem.splitScalar(u8, existing, '\n');
        while (it.next()) |raw_line| {
            const line = mem.trimRight(u8, raw_line, "\r");
            if (line.len == 0 or mem.startsWith(u8, line, "NETWATCH")) continue;
            w.writeAll(line) catch return "write";
            w.writeByte('\n') catch return "write";
        }
    }
    w.print("NETWATCH={s}\n", .{nw}) catch return "write";
    if (tgt.len > 0) w.print("NETWATCH_TARGET={s}\n", .{tgt}) catch return "write";
    w.print("NETWATCH_INTERVAL={d}\nNETWATCH_FAILS={d}\n", .{ iv, fl }) catch return "write";
    if (!writeAtomic(np, w.buffered(), 0o600)) return "write";
    log("watchdog saved: netwatch={s} interval={d} fails={d}", .{ nw, iv, fl });
    return "wdsaved";
}

fn tzValid(s: []const u8) bool {
    if (s.len == 0) return true;
    if (s.len > 47 or s[0] == '/') return false;
    if (mem.indexOf(u8, s, "..") != null or mem.indexOf(u8, s, "//") != null) return false;
    for (s) |ch| {
        const ok = (ch >= 'A' and ch <= 'Z') or (ch >= 'a' and ch <= 'z') or
            (ch >= '0' and ch <= '9') or ch == '/' or ch == '_' or ch == '+' or
            ch == '-' or ch == ':' or ch == ',' or ch == '.';
        if (!ok) return false;
    }
    return true;
}

fn ntpHostValid(s: []const u8) bool {
    if (s.len == 0 or s.len > 63 or s[0] == '-' or s[0] == '.' or s[s.len - 1] == '-' or s[s.len - 1] == '.') {
        return false;
    }
    for (s) |ch| {
        const ok = (ch >= 'A' and ch <= 'Z') or (ch >= 'a' and ch <= 'z') or
            (ch >= '0' and ch <= '9') or ch == '-' or ch == '.';
        if (!ok) return false;
    }
    return true;
}

fn doTimeSave(r: *const Req) []const u8 {
    var tzbuf: [64]u8 = undefined;
    var ntpbuf: [144]u8 = undefined;
    const tz_raw = switch (formGet(r, "timezone", &tzbuf)) {
        .found => |s| mem.trim(u8, s, " \t\r\n"),
        .absent => "",
        .invalid => return "badtime",
    };
    const ntp_raw = switch (formGet(r, "ntp", &ntpbuf)) {
        .found => |s| mem.trim(u8, s, " \t\r\n"),
        .absent => "",
        .invalid => return "badtime",
    };
    if (!tzValid(tz_raw)) return "badtime";

    var clean_ntp_buf: [144]u8 = undefined;
    var nw = std.Io.Writer.fixed(&clean_ntp_buf);
    var ncount: usize = 0;
    var toks = mem.tokenizeAny(u8, ntp_raw, " ,\t");
    while (toks.next()) |tok| {
        if (ncount >= 4 or !ntpHostValid(tok)) return "badtime";
        if (ncount > 0) nw.writeByte(' ') catch return "badtime";
        nw.writeAll(tok) catch return "badtime";
        ncount += 1;
    }
    const clean_ntp = nw.buffered();

    var pbuf: [512]u8 = undefined;
    var oldbuf: [1024]u8 = undefined;
    var outbuf: [1024]u8 = undefined;
    const cp = pathJoinZ(&pbuf, g_rom, "camera.conf") orelse return "write";
    var w = std.Io.Writer.fixed(&outbuf);
    if (readFileBounded(cp, &oldbuf)) |existing| {
        var it = mem.splitScalar(u8, existing, '\n');
        while (it.next()) |raw_line| {
            const line = mem.trimRight(u8, raw_line, "\r");
            if (line.len == 0 or mem.startsWith(u8, line, "TIMEZONE=") or mem.startsWith(u8, line, "NTP=")) continue;
            w.writeAll(line) catch return "write";
            w.writeByte('\n') catch return "write";
        }
    }
    if (tz_raw.len > 0) w.print("TIMEZONE={s}\n", .{tz_raw}) catch return "write";
    if (clean_ntp.len > 0) w.print("NTP={s}\n", .{clean_ntp}) catch return "write";
    if (!writeAtomic(cp, w.buffered(), 0o600)) return "write";
    log("time settings saved: tz={s} ntp={s}", .{ if (tz_raw.len > 0) tz_raw else "UTC", if (clean_ntp.len > 0) clean_ntp else "(gateway)" });
    return if (runHook("tz", null) != 0) "hook" else "timesaved";
}

/// On-stream text: camera.conf OSD=on|off, OSD_TIME=iso|us|eu|off, OSD_NAME=on|off, OSD_CHANNELS=main|both,
/// OSD_POS=tl|tr|bl|br; the hook (re)starts parapet-osd.
const OsdConf = struct {
    on: bool = false,
    time: []const u8 = "iso",
    name: bool = true,
    both: bool = false,
    pos: []const u8 = "tl",
};
const OSD_TIMES = [_][2][]const u8{
    .{ "iso", "2026-12-10 21:30:05" }, .{ "us", "12/10/2026 09:30:05 PM" },
    .{ "eu", "10.12.2026 21:30:05" },  .{ "off", "None (name only)" },
};
const OSD_POSITIONS = [_][2][]const u8{ .{ "tl", "Top left" }, .{ "tr", "Top right" }, .{ "bl", "Bottom left" }, .{ "br", "Bottom right" } };

fn oneOf(v: []const u8, comptime opts: anytype) ?[]const u8 {
    inline for (opts) |o| {
        if (mem.eql(u8, v, o[0])) return o[0];
    }
    return null;
}

fn osdConf(buf: []u8) OsdConf {
    var o = OsdConf{};
    var pbuf: [512]u8 = undefined;
    const p = pathJoinZ(&pbuf, g_rom, "camera.conf") orelse return o;
    const data = readFileBounded(p, buf) orelse return o;
    if (kvGet(data, "OSD")) |v| o.on = mem.eql(u8, v, "on");
    if (kvGet(data, "OSD_TIME")) |v| o.time = oneOf(v, OSD_TIMES) orelse "iso";
    if (kvGet(data, "OSD_NAME")) |v| o.name = !mem.eql(u8, v, "off");
    if (kvGet(data, "OSD_CHANNELS")) |v| o.both = mem.eql(u8, v, "both");
    if (kvGet(data, "OSD_POS")) |v| o.pos = oneOf(v, OSD_POSITIONS) orelse "tl";
    return o;
}

fn doOsdSave(r: *const Req) []const u8 {
    var b1: [8]u8 = undefined;
    var b2: [8]u8 = undefined;
    var b3: [8]u8 = undefined;
    var b4: [8]u8 = undefined;
    var b5: [8]u8 = undefined;
    const en = switch (formGet(r, "osd", &b1)) {
        .found => |v| v,
        else => return "badosd",
    };
    const tm = switch (formGet(r, "time", &b2)) {
        .found => |v| oneOf(v, OSD_TIMES) orelse return "badosd",
        else => return "badosd",
    };
    const nm = switch (formGet(r, "name", &b3)) {
        .found => |v| v,
        else => return "badosd",
    };
    const ch = switch (formGet(r, "ch", &b4)) {
        .found => |v| v,
        else => return "badosd",
    };
    const pos = switch (formGet(r, "pos", &b5)) {
        .found => |v| oneOf(v, OSD_POSITIONS) orelse return "badosd",
        else => return "badosd",
    };
    if (!mem.eql(u8, en, "on") and !mem.eql(u8, en, "off")) return "badosd";
    if (!mem.eql(u8, nm, "on") and !mem.eql(u8, nm, "off")) return "badosd";
    if (!mem.eql(u8, ch, "main") and !mem.eql(u8, ch, "both")) return "badosd";
    if (mem.eql(u8, en, "on") and mem.eql(u8, tm, "off") and mem.eql(u8, nm, "off")) return "badosd";

    var pbuf: [512]u8 = undefined;
    var oldbuf: [1024]u8 = undefined;
    var outbuf: [1024]u8 = undefined;
    const cp = pathJoinZ(&pbuf, g_rom, "camera.conf") orelse return "write";
    var w = std.Io.Writer.fixed(&outbuf);
    if (readFileBounded(cp, &oldbuf)) |existing| {
        var it = mem.splitScalar(u8, existing, '\n');
        while (it.next()) |raw_line| {
            const line = mem.trimRight(u8, raw_line, "\r");
            if (line.len == 0 or mem.startsWith(u8, line, "OSD=") or mem.startsWith(u8, line, "OSD_")) continue;
            w.writeAll(line) catch return "write";
            w.writeByte('\n') catch return "write";
        }
    }
    w.print("OSD={s}\nOSD_TIME={s}\nOSD_NAME={s}\nOSD_CHANNELS={s}\nOSD_POS={s}\n", .{ en, tm, nm, ch, pos }) catch return "write";
    if (!writeAtomic(cp, w.buffered(), 0o600)) return "write";
    log("on-screen text saved: {s} time={s} name={s} channels={s} pos={s}", .{ en, tm, nm, ch, pos });
    return if (runHook("osd", null) != 0) "hook" else "osdsaved";
}

fn osdRunning() bool {
    var pbuf: [256]u8 = undefined;
    var buf: [32]u8 = undefined;
    const p = pathJoinZ(&pbuf, g_run, "osd.pid") orelse return false;
    const data = readFileBounded(p, &buf) orelse return false;
    const pid = parseLeadingInt(i32, mem.trim(u8, data, " \r\n\t")) orelse return false;
    return pid > 1 and c.kill(pid, 0) == 0;
}

fn putOsdCard(w: *std.Io.Writer, ss: *const Session) void {
    var cbuf: [1024]u8 = undefined;
    const o = osdConf(&cbuf);
    var sbuf: [512]u8 = undefined;
    var pbuf: [256]u8 = undefined;
    const st: []const u8 = blk: {
        const p = pathJoinZ(&pbuf, g_run, "osd.status") orelse break :blk "";
        break :blk readFileBounded(p, &sbuf) orelse "";
    };
    const running = osdRunning();
    const state = if (running) (kvGet(st, "STATE") orelse "starting") else "off";
    w.writeAll("<div id=\"osd-card\">") catch {};
    if (o.on and !running) w.writeAll("<p class=\"al wrn\">Text overlay is not running.</p>") catch {};
    if (o.on and running and !eq(state, "on")) w.writeAll("<p class=\"shn\">Waiting for video…</p>") catch {};
    if (o.on and running) {
        if (kvGet(st, "TEXT")) |t| {
            if (t.len > 0) {
                w.writeAll("<p class=\"shn mono\">Showing: ") catch {};
                writeHtmlEsc(w, t);
                w.writeAll("</p>") catch {};
            }
        }
    }
    w.print("<form method=\"post\" action=\"/video/osd\"><input type=\"hidden\" name=\"t\" value=\"{s}\">" ++
        "<div class=\"gr\"><div class=\"fld\"><div class=\"f g6\"><label for=\"osd-en\">On-screen text</label>", .{ss.tok[0..]}) catch {};
    putTip(w, "Adds the camera name or time to the video, including recordings.");
    w.print("</div><select id=\"osd-en\" name=\"osd\"><option value=\"off\"{s}>Off</option><option value=\"on\"{s}>On</option></select></div>" ++
        "<div class=\"fld\"><label for=\"osd-time\">Time format</label><select id=\"osd-time\" name=\"time\">", .{
        if (!o.on) " selected" else "", if (o.on) " selected" else "",
    }) catch {};
    for (OSD_TIMES) |t| w.print("<option value=\"{s}\"{s}>{s}</option>", .{ t[0], if (mem.eql(u8, o.time, t[0])) " selected" else "", t[1] }) catch {};
    w.print("</select></div><div class=\"fld\"><label for=\"osd-name\">Camera name</label>" ++
        "<select id=\"osd-name\" name=\"name\"><option value=\"on\"{s}>Show</option><option value=\"off\"{s}>Hide</option></select></div>" ++
        "<div class=\"fld\"><label for=\"osd-ch\">Streams</label><select id=\"osd-ch\" name=\"ch\">" ++
        "<option value=\"main\"{s}>Main stream only</option><option value=\"both\"{s}>Main and substream</option></select></div>" ++
        "<div class=\"fld\"><label for=\"osd-pos\">Position</label><select id=\"osd-pos\" name=\"pos\">", .{
        if (o.name) " selected" else "", if (!o.name) " selected" else "", if (!o.both) " selected" else "", if (o.both) " selected" else "",
    }) catch {};
    for (OSD_POSITIONS) |q| w.print("<option value=\"{s}\"{s}>{s}</option>", .{ q[0], if (mem.eql(u8, o.pos, q[0])) " selected" else "", q[1] }) catch {};
    w.writeAll("</select></div></div><button class=\"btn bs\">Save on-screen text</button><p id=\"preview-note\" class=\"shn\" hidden>Preview only. Save to update the selected streams.</p></form></div>") catch {};
}

// per-channel encoder settings in stream.conf (CH0_KBPS, CH0_GOP, CH0_RC, CH1_…), read by parapet-streamd -c at
// start. The bounds match streamd's own (it keeps the default for anything outside them).
const ENC_KBPS = [2][3]u32{ .{ 1200, 256, 3000 }, .{ 500, 64, 1000 } }; // default, min, max
const ENC_KBPS_PRESETS = [2][]const [2][]const u8{
    &.{ .{ "512", "512" }, .{ "800", "800" }, .{ "1200", "1200" }, .{ "2000", "2000" }, .{ "3000", "3000" } },
    &.{ .{ "128", "128" }, .{ "256", "256" }, .{ "500", "500" }, .{ "1000", "1000" } },
};
const ENC_GOPS = [_][2][]const u8{ .{ "15", "1 s" }, .{ "30", "2 s" }, .{ "60", "4 s" }, .{ "120", "8 s" } };
const ENC_RCS = [_][2][]const u8{ .{ "avbr", "AVBR" }, .{ "cbr", "CBR" }, .{ "vbr", "VBR" } };
const ENC_FPS_PRESETS = [_][2][]const u8{
    .{ "15", "15 fps (full)" }, .{ "10", "10 fps" }, .{ "5", "5 fps" }, .{ "3", "3 fps" }, .{ "1", "1 fps" },
};
const ENC_GOP_MIN: u32 = 15;
const ENC_GOP_MAX: u32 = 120;
const ENC_FPS_MIN: u32 = 1;
const ENC_FPS_MAX: u32 = 15;
const EncConf = struct {
    kbps: [2]u32 = .{ ENC_KBPS[0][0], ENC_KBPS[1][0] },
    gop: [2]u32 = .{ 60, 60 },
    rc: [2][]const u8 = .{ "avbr", "avbr" },
    ch1_fps: u32 = 15,
};

fn encNum(v: []const u8, lo: u32, hi: u32) ?u32 {
    if (v.len == 0 or v.len > 6) return null;
    for (v) |ch| if (ch < '0' or ch > '9') return null;
    const n = std.fmt.parseInt(u32, v, 10) catch return null;
    return if (n < lo or n > hi) null else n;
}

fn encConf(buf: []u8) EncConf {
    var e = EncConf{};
    var pbuf: [512]u8 = undefined;
    const p = pathJoinZ(&pbuf, g_rom, "stream.conf") orelse return e;
    const data = readFileBounded(p, buf) orelse return e;
    const keys = [2][3][]const u8{ .{ "CH0_KBPS", "CH0_GOP", "CH0_RC" }, .{ "CH1_KBPS", "CH1_GOP", "CH1_RC" } };
    for (0..2) |i| {
        if (kvGet(data, keys[i][0])) |v| e.kbps[i] = encNum(v, ENC_KBPS[i][1], ENC_KBPS[i][2]) orelse e.kbps[i];
        if (kvGet(data, keys[i][1])) |v| e.gop[i] = encNum(v, ENC_GOP_MIN, ENC_GOP_MAX) orelse e.gop[i];
        if (kvGet(data, keys[i][2])) |v| e.rc[i] = oneOf(v, ENC_RCS) orelse e.rc[i];
    }
    if (kvGet(data, "CH1_FPS")) |v| e.ch1_fps = encNum(v, ENC_FPS_MIN, ENC_FPS_MAX) orelse e.ch1_fps;
    return e;
}

fn doEncSave(r: *const Req) []const u8 {
    var e = EncConf{};
    const names = [2][3][]const u8{ .{ "k0", "g0", "r0" }, .{ "k1", "g1", "r1" } };
    for (0..2) |i| {
        var b: [16]u8 = undefined;
        e.kbps[i] = switch (formGet(r, names[i][0], &b)) {
            .found => |v| encNum(v, ENC_KBPS[i][1], ENC_KBPS[i][2]) orelse return "badenc",
            else => return "badenc",
        };
        e.gop[i] = switch (formGet(r, names[i][1], &b)) {
            .found => |v| encNum(v, ENC_GOP_MIN, ENC_GOP_MAX) orelse return "badenc",
            else => return "badenc",
        };
        e.rc[i] = switch (formGet(r, names[i][2], &b)) {
            .found => |v| oneOf(v, ENC_RCS) orelse return "badenc",
            else => return "badenc",
        };
    }
    {
        var fb: [16]u8 = undefined;
        e.ch1_fps = switch (formGet(r, "f1", &fb)) {
            .found => |v| encNum(v, ENC_FPS_MIN, ENC_FPS_MAX) orelse return "badenc",
            .absent => 15,
            .invalid => return "badenc",
        };
    }
    var pbuf: [512]u8 = undefined;
    var oldbuf: [1024]u8 = undefined;
    var outbuf: [1280]u8 = undefined;
    const sp = pathJoinZ(&pbuf, g_rom, "stream.conf") orelse return "write";
    var w = std.Io.Writer.fixed(&outbuf);
    if (readFileBounded(sp, &oldbuf)) |existing| {
        var it = mem.splitScalar(u8, existing, '\n');
        while (it.next()) |raw_line| {
            const line = mem.trimRight(u8, raw_line, "\r");
            if (line.len == 0 or mem.startsWith(u8, line, "CH0_") or mem.startsWith(u8, line, "CH1_")) continue;
            w.writeAll(line) catch return "write";
            w.writeByte('\n') catch return "write";
        }
    }
    w.print("CH0_KBPS={d}\nCH0_GOP={d}\nCH0_RC={s}\nCH1_KBPS={d}\nCH1_GOP={d}\nCH1_RC={s}\n", .{
        e.kbps[0], e.gop[0], e.rc[0], e.kbps[1], e.gop[1], e.rc[1],
    }) catch return "write";
    if (e.ch1_fps != 15) w.print("CH1_FPS={d}\n", .{e.ch1_fps}) catch return "write";
    if (!writeAtomic(sp, w.buffered(), 0o600)) return "write";
    log("stream encoding saved: main {d} kbit/s GOP {d} {s}, sub {d} kbit/s GOP {d} {s} {d} fps", .{
        e.kbps[0], e.gop[0], e.rc[0], e.kbps[1], e.gop[1], e.rc[1], e.ch1_fps,
    });
    return if (runHook("stream-restart", null) != 0) "hook" else "encsaved";
}

fn putEncSelect(w: *std.Io.Writer, id: []const u8, name: []const u8, label: []const u8, opts: []const [2][]const u8, cur: []const u8, custom: []const u8) void {
    w.print("<div class=\"fld\"><label for=\"{s}\">{s}</label><select id=\"{s}\" name=\"{s}\">", .{ id, label, id, name }) catch {};
    var found = false;
    for (opts) |o| {
        const sel = mem.eql(u8, o[0], cur);
        found = found or sel;
        w.print("<option value=\"{s}\"{s}>{s}</option>", .{ o[0], if (sel) " selected" else "", o[1] }) catch {};
    }
    // a value set in stream.conf by hand (or from the microSD card) that is not a preset stays selectable
    if (!found) w.print("<option value=\"{s}\" selected>{s}{s}</option>", .{ cur, cur, custom }) catch {};
    w.writeAll("</select></div>") catch {};
}

fn putEncCard(w: *std.Io.Writer, ss: *const Session, s: *const Status, editing: bool) void {
    var cbuf: [1024]u8 = undefined;
    const e = encConf(&cbuf);
    w.print("<div id=\"enc-card\"{s}><div class=\"ch f sb fw g8\"><div class=\"f g6\"><h2>Stream encoding</h2>", .{if (editing) "" else " hidden"}) catch {};
    putTip(w, "AVBR adapts to the scene. CBR holds the target more evenly. VBR caps it. Lower the substream frame rate to save Wi-Fi airtime.");
    w.writeAll("</div><button id=\"enc-defaults\" class=\"btn bs sm\">Restore defaults</button></div>") catch {};
    w.print("<p class=\"shn mono\" id=\"enc-now\">Now: main {s} fps &middot; {s} kbit/s, sub {s} fps &middot; {s} kbit/s</p>", .{
        orQ(s.fps()), orQ(s.kbps()), orQ(s.ch1_fps()), orQ(s.ch1_kbps()),
    }) catch {};
    w.print("<form method=\"post\" action=\"/video/encoding\"><input type=\"hidden\" name=\"t\" value=\"{s}\"><div class=\"outputs\">", .{ss.tok[0..]}) catch {};
    const titles = [2][]const u8{ "Main stream (2304&times;1296, /ch0)", "Substream (640&times;360, /ch1)" };
    const ids = [2][3][]const u8{ .{ "enc-k0", "enc-g0", "enc-r0" }, .{ "enc-k1", "enc-g1", "enc-r1" } };
    const names = [2][3][]const u8{ .{ "k0", "g0", "r0" }, .{ "k1", "g1", "r1" } };
    for (0..2) |i| {
        var kb: [12]u8 = undefined;
        var gb: [12]u8 = undefined;
        const ks = std.fmt.bufPrint(&kb, "{d}", .{e.kbps[i]}) catch "";
        const gs = std.fmt.bufPrint(&gb, "{d}", .{e.gop[i]}) catch "";

        w.print("<section class=\"card\"><h3>{s}</h3>", .{titles[i]}) catch {};
        putEncSelect(w, ids[i][0], names[i][0], "Bitrate, kbit/s", ENC_KBPS_PRESETS[i], ks, " (custom)");
        putEncSelect(w, ids[i][1], names[i][1], "Keyframe every", &ENC_GOPS, gs, " frames");
        putEncSelect(w, ids[i][2], names[i][2], "Rate control", &ENC_RCS, e.rc[i], "");
        if (i == 1) {
            var fb: [12]u8 = undefined;
            const fs = std.fmt.bufPrint(&fb, "{d}", .{e.ch1_fps}) catch "";
            putEncSelect(w, "enc-f1", "f1", "Frame rate", &ENC_FPS_PRESETS, fs, " fps");
        }

        w.writeAll("</section>") catch {};
    }
    w.writeAll("</div><p class=\"shn\">Saving restarts both streams for a few seconds. Viewers and recorders reconnect.</p>" ++
        "<div class=\"f fw g8 end\"><button type=\"reset\" class=\"btn bs\" data-go=\"streams\">Cancel</button>" ++
        "<button class=\"btn bp\" onclick=\"return confirm('Restart both streams with these settings? Viewers and recorders reconnect after a few seconds.')\">Save encoding</button></div></form></div>") catch {};
}

fn doNtpSync() []const u8 {
    return if (runHook("ntp-sync", null) == 0) "ntpsynced" else "ntpfail";
}

fn doSyslogSave(r: *const Req) []const u8 {
    var ebuf: [16]u8 = undefined;
    var hbuf: [72]u8 = undefined;
    var pbuf_in: [16]u8 = undefined;
    const en = switch (formGet(r, "syslog", &ebuf)) {
        .found => |s| s,
        else => return "badsyslog",
    };
    if (!mem.eql(u8, en, "on") and !mem.eql(u8, en, "off")) return "badsyslog";
    const host = switch (formGet(r, "host", &hbuf)) {
        .found => |s| mem.trim(u8, s, " \t\r\n"),
        .absent => "",
        .invalid => return "badsyslog",
    };
    const port_s = switch (formGet(r, "port", &pbuf_in)) {
        .found => |s| mem.trim(u8, s, " \t"),
        .absent => "514",
        .invalid => return "badsyslog",
    };
    const port = fmt.parseInt(i32, if (port_s.len > 0) port_s else "514", 10) catch return "badsyslog";
    if (port < 1 or port > 65535) return "badsyslog";
    if (mem.eql(u8, en, "on") and (host.len == 0 or !ntpHostValid(host))) return "badsyslog";
    if (host.len > 0 and !ntpHostValid(host)) return "badsyslog";

    var pbuf: [512]u8 = undefined;
    var oldbuf: [1024]u8 = undefined;
    var outbuf: [1024]u8 = undefined;
    const cp = pathJoinZ(&pbuf, g_rom, "camera.conf") orelse return "write";
    var w = std.Io.Writer.fixed(&outbuf);
    if (readFileBounded(cp, &oldbuf)) |existing| {
        var it = mem.splitScalar(u8, existing, '\n');
        while (it.next()) |raw_line| {
            const line = mem.trimRight(u8, raw_line, "\r");
            if (line.len == 0 or mem.startsWith(u8, line, "SYSLOG=") or
                mem.startsWith(u8, line, "SYSLOG_HOST=") or mem.startsWith(u8, line, "SYSLOG_PORT=")) continue;
            w.writeAll(line) catch return "write";
            w.writeByte('\n') catch return "write";
        }
    }
    w.print("SYSLOG={s}\n", .{en}) catch return "write";
    if (host.len > 0) w.print("SYSLOG_HOST={s}\n", .{host}) catch return "write";
    w.print("SYSLOG_PORT={d}\n", .{port}) catch return "write";
    if (!writeAtomic(cp, w.buffered(), 0o600)) return "write";
    log("syslog saved: {s} host={s} port={d}", .{ en, if (host.len > 0) host else "(none)", port });
    return if (runHook("syslog", null) != 0) "hook" else "syslogsaved";
}

/// microSD developer overrides in force this boot (setup.sh writes $RUN/dev-override: KEY=VALUE lines from a
/// fixed list), shown on every page so a developer card left in a camera is not forgotten.
fn putDevOverride(w: *std.Io.Writer) void {
    var pb: [512]u8 = undefined;
    var buf: [512]u8 = undefined;
    const p = pathJoinZ(&pb, g_run, "dev-override") orelse return;
    const data = readFileBounded(p, &buf) orelse return;
    var it = mem.tokenizeAny(u8, data, "\r\n");
    var first = true;
    while (it.next()) |line| {
        if (first) w.writeAll("<div class=\"al wrn\" id=\"dev-override\"><b>Developer overrides from the microSD card:</b> ") catch {};
        if (!first) w.writeAll(", ") catch {};
        w.writeAll("<code>") catch {};
        writeHtmlEsc(w, line);
        w.writeAll("</code>") catch {};
        first = false;
    }
    if (!first) w.writeAll(". Remove <code>parapet/dev.txt</code> from the card and restart the camera to end them.</div>") catch {};
}

/// The camera's setup hotspot name (setup.sh: Parapet-Setup- + the last 4 hex digits of the wlan0 MAC, upper case).
fn setupSsid(buf: *[24]u8) []const u8 {
    var mb: [64]u8 = undefined;
    const mac = if (readFileBounded("/sys/class/net/wlan0/address", &mb)) |d| mem.trim(u8, d, " \t\r\n") else "";
    if (mac.len != 17) return "Parapet-Setup-XXXX";
    const sfx = [4]u8{ std.ascii.toUpper(mac[12]), std.ascii.toUpper(mac[13]), std.ascii.toUpper(mac[15]), std.ascii.toUpper(mac[16]) };
    return fmt.bufPrint(buf, "Parapet-Setup-{s}", .{sfx[0..]}) catch "Parapet-Setup-XXXX";
}

/// Re-run setup and Factory reset (Firmware & Power), each behind the current password.
fn putResetForms(w: *std.Io.Writer, ss: *const Session) void {
    var sb: [24]u8 = undefined;
    const ssid = setupSsid(&sb);
    w.print("<hr class=\"div\"><div id=\"rerun-setup\"><strong>Re-run setup</strong>" ++
        "<div class=\"shn\" style=\"margin-top:2px\">Restarts into the setup hotspot <b>{s}</b> to move the camera to another " ++
        "Wi-Fi network. The password, SSH keys and settings are kept. With no new Wi-Fi network within 10 minutes the " ++
        "camera goes back to the saved one.</div>" ++
        "<details><summary class=\"jump\">Review &rsaquo;</summary><form method=\"post\" action=\"/system/setup\" class=\"f g8 fw\" style=\"margin-top:10px;align-items:flex-end\">" ++
        "<input type=\"hidden\" name=\"t\" value=\"{s}\"><div class=\"fld\" style=\"margin:0;flex:1 1 200px\">" ++
        "<label for=\"cur-setup\">Current password</label><input type=\"password\" id=\"cur-setup\" name=\"cur\" " ++
        "autocomplete=\"current-password\" required></div><button class=\"btn bs\" onclick=\"return confirm('Restart into the " ++
        "setup hotspot? Video stops until the camera is back on Wi-Fi (at most about 12 minutes).')\">Re-run setup</button>" ++
        "</form></details></div>", .{ ssid, ss.tok[0..] }) catch {};
    w.print("<hr class=\"div\"><div id=\"factory-reset\"><strong>Factory reset</strong>" ++
        "<div class=\"shn\" style=\"margin-top:2px\">Erases every Parapet setting on this camera: Wi-Fi, password, SSH keys " ++
        "and host key, firmware trust settings, stream credentials, API token, picture and network settings. The camera then restarts like a new " ++
        "one, into the setup hotspot <b>{s}</b>. The firmware stays installed.</div>" ++
        "<details><summary class=\"jump\">Review &rsaquo;</summary><form method=\"post\" action=\"/system/reset\" class=\"f g8 fw\" style=\"margin-top:10px;align-items:flex-end\">" ++
        "<input type=\"hidden\" name=\"t\" value=\"{s}\"><div class=\"fld\" style=\"margin:0;flex:1 1 200px\">" ++
        "<label for=\"cur-reset\">Current password</label><input type=\"password\" id=\"cur-reset\" name=\"cur\" " ++
        "autocomplete=\"current-password\" required></div><button class=\"btn bd\" onclick=\"return confirm('Erase every " ++
        "setting on this camera and restart it as new? This cannot be undone.')\">Factory reset</button></form></details></div>", .{ ssid, ss.tok[0..] }) catch {};
}

/// POST /system/setup and /system/reset: the current password again (a session alone is not enough), then the hook
/// stores the request or erases the profile and reboots in 2 s; the page goes out meanwhile. null: page sent.
fn doSystemReset(fd: c_int, r: *const Req, factory: bool) ?[]const u8 {
    if (loginLocked()) return "resetlocked";
    var cur_buf: [128]u8 = undefined;
    var pwbuf: [512]u8 = undefined;
    defer {
        std.crypto.secureZero(u8, &cur_buf);
        std.crypto.secureZero(u8, &pwbuf);
    }
    const cur = switch (formGet(r, "cur", &cur_buf)) {
        .found => |v| v,
        else => null,
    };
    const pw_file = pwLoad(&pwbuf);
    if (cur == null or pw_file == null or webd_pw_check(pw_file.?.ptr, cur.?.ptr) == 0) {
        loginFailed();
        log("{s} from {s} refused: wrong password", .{ if (factory) "factory reset" else "setup request", r.peer });
        return "resetpw";
    }
    log("{s} from {s}", .{ if (factory) "factory reset" else "setup request", r.peer });
    const rc = runHook(if (factory) "factory-reset" else "setup-request", null);
    if (rc == 13) return "trustunsafe";
    if (rc != 0) return "resetfail";
    var sb: [24]u8 = undefined;
    const ssid = setupSsid(&sb);
    var w = std.Io.Writer.fixed(&g_page);
    pageHead(&w, if (factory) "Factory reset" else "Setup hotspot", "");
    if (factory) {
        w.print("<div class=\"ls f\"><div class=\"lb\"><div class=\"card\" id=\"reset-done\"><h2 class=\"ct\" style=\"margin-bottom:8px\">" ++
            "Factory reset</h2><p style=\"margin:0 0 8px\">Every setting was erased. The camera restarts now, like a new one.</p>" ++
            "<p style=\"margin:0\">In about a minute, join the Wi-Fi network <b>{s}</b> from a phone and set the camera up " ++
            "again (Wi-Fi and a new password). This page is no longer used.</p></div></div></div></body></html>\n", .{ssid}) catch {};
    } else {
        w.print("<div class=\"ls f\"><div class=\"lb\"><div class=\"card\" id=\"setup-done\"><h2 class=\"ct\" style=\"margin-bottom:8px\">" ++
            "Setup hotspot</h2><p style=\"margin:0 0 8px\">The camera restarts now into its setup hotspot.</p>" ++
            "<p style=\"margin:0\">In about a minute, join the Wi-Fi network <b>{s}</b> from a phone and choose the new " ++
            "network. With no new network within 10 minutes the camera returns to this one. This page tries again in " ++
            "2 minutes.</p></div></div></div><script>setTimeout(function(){{location.href='/'}},120000)</script></body></html>\n", .{ssid}) catch {};
    }
    respond(fd, "200 OK", "text/html; charset=utf-8", null, w.buffered(), false);
    return null;
}

fn rebootingPage(fd: c_int) void {
    var w = std.Io.Writer.fixed(&g_page);
    pageHead(&w, "Restarting", "");
    w.writeAll("<div class=\"ls f\"><div class=\"lb\"><div class=\"card\"><h2 class=\"ct\" style=\"margin-bottom:8px\">Restarting</h2>" ++
        "<p style=\"margin:0\">The camera restarts now. This page tries again in a minute.</p></div></div></div>" ++
        "<script>setTimeout(function(){location.href='/'},60000)</script></body></html>\n") catch {};
    respond(fd, "200 OK", "text/html; charset=utf-8", null, w.buffered(), false);
}

fn respondJsonResult(fd: c_int, status: []const u8, ok_val: bool, code: []const u8, text: []const u8) void {
    var w = std.Io.Writer.fixed(&g_page);
    std.json.Stringify.value(.{
        .ok = ok_val,
        .code = code,
        .msg = text,
    }, .{}, &w) catch {};
    w.writeByte('\n') catch {};
    respond(fd, status, "application/json", null, w.buffered(), false);
}

fn otaReply(fd: c_int, status: []const u8, msg: []const u8) void {
    respond(fd, status, "text/plain", null, msg, false);
}

fn firmwareUpload(fd: c_int, r: *const Req, ss: ?*Session) void {
    if (ss == null or r.host.len == 0 or r.origin.len == 0 or !ctEq32(r.upload_token, &ss.?.tok)) {
        otaReply(fd, "403 Forbidden", "Log in again to update the firmware.");
        return;
    }
    var pbuf: [544]u8 = undefined;
    const ota_script = pathJoinZ(&pbuf, g_app, "ota-stage.sh") orelse {
        otaReply(fd, "404 Not Found", "Firmware updates unavailable.");
        return;
    };
    if (c.access(ota_script.ptr, c.R_OK) != 0) {
        otaReply(fd, "404 Not Found", "Firmware updates unavailable.");
        return;
    }
    var stage_buf: [512]u8 = undefined;
    const stage = fmt.bufPrintZ(&stage_buf, "{s}-ota", .{g_run}) catch {
        otaReply(fd, "409 Conflict", "Firmware staging is busy.");
        return;
    };
    if (c.mkdir(stage.ptr, 0o700) != 0) {
        otaReply(fd, "409 Conflict", "Firmware staging is busy.");
        return;
    }
    const up_path = fmt.bufPrintZ(&pbuf, "{s}/upload", .{stage}) catch {
        _ = runHook("ota-clean", null);
        otaReply(fd, "400 Bad Request", "Firmware update refused. Check the file and camera status.");
        return;
    };
    const out_fd = c.open(up_path.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, @as(c.mode_t, 0o600));
    var failed = (out_fd < 0);
    if (!failed and r.received > 0) {
        if (!writeAll(out_fd, r.body[0..r.received])) failed = true;
    }
    var left = r.blen - r.received;
    const start = monoSec();
    while (!failed and left > 0 and monoSec() -| start < 120) {
        const chunk = @min(left, REQ_MAX);
        const n = readSome(fd, g_reqbuf[0..chunk]);
        if (n <= 0 or !writeAll(out_fd, g_reqbuf[0..@intCast(n)])) {
            failed = true;
        } else {
            left -= @intCast(n);
        }
    }
    if (out_fd >= 0 and c.close(out_fd) != 0) failed = true;

    const rc: c_int = if (failed or left > 0) 1 else runHook("ota-check", null);
    if (rc == 0 and runHook("ota-start", null) == 0) {
        otaReply(fd, "202 Accepted", "Image verified. Flashing and restarting the camera…");
        return;
    }
    _ = runHook("ota-clean", null);
    if (rc == 10) {
        otaReply(fd, "200 OK", "This firmware is already installed.");
    } else {
        otaReply(fd, "400 Bad Request", "Firmware update refused. Check the package, base and generation. For unknown or invalid signatures, enroll the correct signer or build an explicitly unsigned package and enable unsigned firmware.");
    }
}

// ---------------------------------------------------------------- dispatch
/// Returns true if fd was handed off to streamd (caller must still close its own copy, without shutdown/drain).
fn serve(fd: c_int, peer: []const u8) bool {
    var r: Req = .{ .peer = peer };
    const err_code = readReq(fd, &r);
    if (err_code != 0) {
        const status = switch (err_code) {
            413 => "413 Content Too Large",
            408 => "408 Request Timeout",
            else => "400 Bad Request",
        };
        respond(fd, status, "text/plain", null, "bad request\n", false);
        return false;
    }

    const is_get = mem.eql(u8, r.method, "GET");
    const is_head = mem.eql(u8, r.method, "HEAD");
    const is_post = mem.eql(u8, r.method, "POST");
    const ss = sessFind(r.cookie);

    if (is_get or is_head) {
        if (mem.eql(u8, r.path, "/favicon.svg")) {
            respond(fd, "200 OK", "image/svg+xml", null, design.favicon_svg, is_head);
        } else if (mem.eql(u8, r.path, "/favicon.ico")) {
            respond(fd, "204 No Content", "image/x-icon", null, "", true);
        } else if (mem.eql(u8, r.path, "/logs.txt")) {
            if (ss == null) {
                respond(fd, "401 Unauthorized", "text/plain", null, "log in first\n", is_head);
                return false;
            }
            serveLogs(fd, r.query, is_head);
        } else if (mem.eql(u8, r.path, "/diagnostics.txt")) {
            if (ss == null) {
                respond(fd, "401 Unauthorized", "text/plain", null, "log in first\n", is_head);
                return false;
            }
            serveDiagnostics(fd, is_head);
        } else if (mem.eql(u8, r.path, "/metrics")) {
            if (ss == null and !apiTokenMatches(&r)) {
                respond(fd, "401 Unauthorized", "text/plain", "WWW-Authenticate: Bearer realm=\"parapet\"\r\n", "unauthorized\n", is_head);
                return false;
            }
            serveMetrics(fd, is_head);
        } else if (mem.eql(u8, r.path, "/status.json")) {
            if (ss == null and !apiTokenMatches(&r)) {
                respond(fd, "401 Unauthorized", "application/json", null, "{\"login\":true}\n", is_head);
                return false;
            }
            const body = buildStatusJson();
            respond(fd, "200 OK", "application/json", null, body, is_head);
        } else if ((mem.eql(u8, r.path, "/ch0.jpg") or mem.eql(u8, r.path, "/ch1.jpg") or mem.eql(u8, r.path, "/snapshot.jpg")) and is_get) {
            // JPEG snapshot, made by streamd on the hardware JPEG encoder; session or read-only API token
            if (ss == null and !apiTokenMatches(&r)) {
                respond(fd, "401 Unauthorized", "text/plain", "WWW-Authenticate: Bearer realm=\"parapet\"\r\n", "unauthorized\n", false);
                return false;
            }
            const sch: u8 = if (mem.eql(u8, r.path, "/ch1.jpg")) 1 else 0;
            var smsg: [48]u8 = undefined;
            const msg = fmt.bufPrint(&smsg, "jpeg ch{d} {s}\n", .{ sch, r.peer }) catch return false;
            if (!liveSend(fd, msg)) {
                respond(fd, "503 Service Unavailable", "text/plain", "Retry-After: 5\r\n", "snapshots are not available\n", false);
                return false;
            }
            return true;
        } else if (mem.eql(u8, r.path, "/live.mp4") and is_get) {
            if (ss == null) {
                respond(fd, "401 Unauthorized", "text/plain", null, "log in first\n", false);
                return false;
            }
            const ch1 = if (queryParam(r.query, "ch")) |cv| mem.eql(u8, cv, "1") else false;
            var msg_buf: [48]u8 = undefined;
            const msg = (if (ch1)
                fmt.bufPrint(&msg_buf, "live ch1 {s}\n", .{r.peer})
            else
                fmt.bufPrint(&msg_buf, "live {s}\n", .{r.peer})) catch return false;
            if (!liveSend(fd, msg)) {
                respond(fd, "503 Service Unavailable", "text/plain", null, "the live view is not available\n", false);
                return false;
            } else {
                log("live view for {s} (ch{d})", .{ r.peer, @as(u8, if (ch1) 1 else 0) });
                return true;
            }
        } else if (mem.eql(u8, r.path, "/")) {
            if (ss) |s| {
                dashPage(fd, s, r.query, is_head);
            } else {
                loginPage(fd, "200 OK", null, r.query, is_head);
            }
        } else {
            respond(fd, "404 Not Found", "text/plain", null, "not found\n", is_head);
        }
        return false;
    }

    if (!is_post) {
        respond(fd, "405 Method Not Allowed", "text/plain", "Allow: GET, HEAD, POST\r\n", "method not allowed\n", false);
        return false;
    }

    if (r.origin.len > 0) {
        var want_buf: [160]u8 = undefined;
        const want = fmt.bufPrint(&want_buf, "http://{s}", .{r.host}) catch "";
        if (!mem.eql(u8, r.origin, want)) {
            log("POST {s} refused: Origin does not match Host", .{r.path});
            respond(fd, "403 Forbidden", "text/plain", null, "forbidden\n", false);
            return false;
        }
    }

    if (mem.eql(u8, r.path, "/firmware")) {
        firmwareUpload(fd, &r, ss);
        return false;
    }
    if (mem.eql(u8, r.path, "/login")) {
        doLogin(fd, &r);
        return false;
    }

    var tbuf: [40]u8 = undefined;
    const tok = switch (formGet(&r, "t", &tbuf)) {
        .found => |s| s,
        else => null,
    };
    const ajax = isAjax(&r);
    if (ss == null) {
        if (ajax) {
            respond(fd, "401 Unauthorized", "application/json", null, "{\"ok\":false,\"login\":true}\n", false);
        } else {
            redirect(fd, "/", null);
        }
        return false;
    }
    if (tok == null or !ctEq32(tok.?, &ss.?.tok)) {
        if (ajax) {
            respondJsonResult(fd, "403 Forbidden", false, "csrf", "Session token mismatch; reload the page.");
        } else {
            redirect(fd, "/", null);
        }
        return false;
    }

    const s = ss.?;
    if (mem.eql(u8, r.path, "/logout")) {
        s.clear();
        _ = liveSend(-1, "drop\n");
        redirect(fd, "/", "Set-Cookie: psid=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict\r\n");
        return false;
    }

    const m: []const u8 = if (mem.eql(u8, r.path, "/set"))
        doSet(&r)
    else if (mem.eql(u8, r.path, "/firmware/trust"))
        doFirmwareTrust(&r)
    else if (mem.eql(u8, r.path, "/keys/add"))
        doKeyAdd(&r)
    else if (mem.eql(u8, r.path, "/keys/del"))
        doKeyDel(&r)
    else if (mem.eql(u8, r.path, "/password"))
        doPassword(&r, s)
    else if (mem.eql(u8, r.path, "/access/rtsp"))
        doRtspCreds(&r)
    else if (mem.eql(u8, r.path, "/access/token"))
        doTokenGen()
    else if (mem.eql(u8, r.path, "/access/token/revoke"))
        doTokenRevoke()
    else if (mem.eql(u8, r.path, "/network/hostname"))
        doHostname(&r)
    else if (mem.eql(u8, r.path, "/network/wifi"))
        doWifiSave(&r)
    else if (mem.eql(u8, r.path, "/network/ip"))
        doNetMode(&r)
    else if (mem.eql(u8, r.path, "/network/watchdog"))
        doWatchdogSave(&r)
    else if (mem.eql(u8, r.path, "/network/time"))
        doTimeSave(&r)
    else if (mem.eql(u8, r.path, "/network/ntp-sync"))
        doNtpSync()
    else if (mem.eql(u8, r.path, "/logs/syslog"))
        doSyslogSave(&r)
    else if (mem.eql(u8, r.path, "/video/osd"))
        doOsdSave(&r)
    else if (mem.eql(u8, r.path, "/video/encoding"))
        doEncSave(&r)
    else if (mem.eql(u8, r.path, "/system/setup") or mem.eql(u8, r.path, "/system/reset")) blk: {
        break :blk doSystemReset(fd, &r, mem.eql(u8, r.path, "/system/reset")) orelse return false;
    } else if (mem.eql(u8, r.path, "/network/scan")) {
        serveWifiScan(fd);
        return false;
    } else if (mem.eql(u8, r.path, "/reboot")) {
        log("reboot from {s}", .{r.peer});
        rebootingPage(fd);
        _ = c.shutdown(fd, c.SHUT.WR);
        _ = runHook("reboot", null);
        return false;
    } else {
        respond(fd, "404 Not Found", "text/plain", null, "not found\n", false);
        return false;
    };

    if (ajax and (mem.eql(u8, r.path, "/set") or mem.eql(u8, r.path, "/network/ntp-sync"))) {
        const msg = msgFind(m);
        const text = if (msg) |mm| mm.text else m;
        const ok_val = mem.eql(u8, m, "saved") or mem.eql(u8, m, "hook") or mem.eql(u8, m, "ntpsynced");
        respondJsonResult(fd, if (ok_val) "200 OK" else "400 Bad Request", ok_val, m, text);
        return false;
    }

    var to_buf: [64]u8 = undefined;
    const to = fmt.bufPrint(&to_buf, "/?m={s}", .{m}) catch "/";
    redirect(fd, to, null);
    return false;
}

pub fn main() u8 {
    var addr: [:0]const u8 = "0.0.0.0";
    var port: i32 = 80;
    var rom: ?[]const u8 = null;
    var run: ?[]const u8 = null;
    var app: ?[]const u8 = null;
    var hook_path: ?[:0]const u8 = null;

    const argv = std.os.argv;
    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const arg = mem.span(argv[i]);
        if (i + 1 < argv.len and mem.eql(u8, arg, "-r")) {
            i += 1;
            rom = mem.span(argv[i]);
        } else if (i + 1 < argv.len and mem.eql(u8, arg, "-t")) {
            i += 1;
            run = mem.span(argv[i]);
        } else if (i + 1 < argv.len and mem.eql(u8, arg, "-a")) {
            i += 1;
            app = mem.span(argv[i]);
        } else if (i + 1 < argv.len and mem.eql(u8, arg, "-x")) {
            i += 1;
            hook_path = mem.span(argv[i]);
        } else if (i + 1 < argv.len and mem.eql(u8, arg, "-l")) {
            i += 1;
            addr = mem.span(argv[i]);
        } else if (i + 1 < argv.len and mem.eql(u8, arg, "-p")) {
            i += 1;
            port = fmt.parseInt(i32, mem.span(argv[i]), 10) catch 0;
        } else {
            rom = null;
            break;
        }
    }

    if (rom == null or run == null or app == null or hook_path == null or port <= 0 or port > 65535) {
        _ = writeAll(c.STDERR_FILENO, "usage: parapet-webd -r ROMDIR -t RUNDIR -a APPDIR -x HOOK [-l ADDR] [-p PORT]\n");
        return 2;
    }

    g_rom = rom.?;
    g_run = run.?;
    g_app = app.?;
    g_hook = hook_path.?;

    if (c.getenv("WEBD_IDLE")) |env_val| {
        const s = mem.span(env_val);
        g_idle = parseLeadingInt(u64, s) orelse 0;
    }

    webd_setup_signals();
    const ls = webd_listen(addr.ptr, port);
    if (ls < 0) {
        if (ls == -1) log("listen {s}:{d} failed", .{ addr, port });
        return 1;
    }
    log("dashboard on {s}:{d}", .{ addr, port });

    while (true) {
        var ipbuf: [16]u8 = [_]u8{0} ** 16;
        const fd = webd_accept(ls, &ipbuf);
        if (fd < 0) continue;
        const handed_off = serve(fd, cStrSlice(&ipbuf));
        if (!handed_off) {
            _ = c.shutdown(fd, c.SHUT.WR);
            var drain: [4096]u8 = undefined;
            var drained: usize = 0;
            while (drained < 256 * 1024) {
                const k = c.recv(fd, &drain, drain.len, c.MSG.DONTWAIT);
                if (k <= 0) break;
                drained += @intCast(k);
            }
        }
        _ = c.close(fd);
    }
}
