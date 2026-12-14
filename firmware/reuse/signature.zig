const Ed = @import("std").crypto.sign.Ed25519;

export fn authentic(key: *const [32]u8, signature: *const [64]u8, message: [*]const u8, size: usize) c_int {
    const pk = Ed.PublicKey.fromBytes(key.*) catch return 0;
    Ed.Signature.fromBytes(signature.*).verify(message[0..size], pk) catch return 0;
    return 1;
}

export fn valid_owner(key: *const [32]u8) c_int {
    Ed.Curve.rejectNonCanonical(key.*) catch return 0;
    const point = Ed.Curve.fromBytes(key.*) catch return 0;
    point.rejectUnexpectedSubgroup() catch return 0;
    return 1;
}
