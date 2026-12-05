module credentials.backend.vault.interop;

import credentials.backend.vault.core : createV2PasswordImage, verifyV2Password, VaultCoreStatus;
import credentials.backend.vault.v2_framing : inspectV2Framing, V2Layout;
import credentials : CredentialNamespace, SecretBuffer;
import std.exception : enforce;
import std.file : read, write;
import std.stdio : writeln;

void main(string[] args)
{
    enforce(args.length == 3, "usage: vault-v2-interop generate|verify path");
    auto ns = CredentialNamespace("org.example.writer");
    auto password = SecretBuffer(cast(const(ubyte)[]) "public-writer-password");
    immutable ubyte[] expected = x"504c443101000000000102030405060708090a0b0c0d0e0f040000004100ff42";
    ubyte[16] vaultId;
    vaultId[] = 0x42;
    ubyte[] image;
    if (args[1] == "generate")
    {
        enforce(createV2PasswordImage(ns, vaultId, password, expected, image) == VaultCoreStatus.ok);
        write(args[2], image);
    }
    else
    {
        enforce(args[1] == "verify");
        image = cast(ubyte[])read(args[2]);
    }
    V2Layout layout;
    enforce(inspectV2Framing(image, layout));
    enforce(layout.methodCount == 1 && image[32 .. 48] == vaultId[]);
    ubyte[16] method;
    method[] = image[layout.manifestOffset + 4 .. layout.manifestOffset + 20];
    bool called;
    enforce(verifyV2Password(image, ns, method, password,
        (scope const(ubyte)[] bytes) @safe {
            enforce(bytes == expected);
            called = true;
        }) == VaultCoreStatus.ok);
    enforce(called);
    writeln("D v2 interoperability PASS");

    // Deterministic bounded mutation campaign; no KDF calls on fuzz input.
    uint state = 0x9287ac31;
    uint next() @safe nothrow @nogc
    {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        return state;
    }
    size_t accepted;
    foreach (n; 0 .. image.length)
    {
        V2Layout rejected;
        enforce(!inspectV2Framing(image[0 .. n], rejected));
        enforce(rejected == V2Layout.init);
    }
    foreach (trial; 0 .. 20000)
    {
        auto changed = image.dup;
        final switch (trial % 4)
        {
            case 0:
                changed = changed[0 .. next() % changed.length];
                break;
            case 1:
                foreach (_; 0 .. 1 + next() % 8)
                    changed[next() % changed.length] ^= cast(ubyte)(1 + next() % 255);
                break;
            case 2:
                changed ~= cast(ubyte)next();
                break;
            case 3:
                changed.length = next() % 1024;
                foreach (ref byte_; changed) byte_ = cast(ubyte)next();
                break;
        }
        V2Layout parsed;
        if (inspectV2Framing(changed, parsed))
        {
            ++accepted;
            enforce(parsed.payloadOffset <= changed.length);
            enforce(parsed.payloadLength == changed.length - parsed.payloadOffset);
            enforce(parsed.methodCount >= 1 && parsed.methodCount <= 16);
            enforce(parsed.manifestOffset == 100 + parsed.namespaceLength);
            enforce(parsed.payloadOffset == parsed.manifestOffset + parsed.methodCount * 128);
        }
        else enforce(parsed == V2Layout.init);
    }
    enforce(accepted > 0 && accepted < 20000);
    writeln("v2 bounded framing mutations PASS: trials=20000 accepted=", accepted);

    // Authentication negatives use only bounded known KDF profiles.
    foreach (offset; [cast(size_t)48, 64, 72, layout.manifestOffset + 80,
                      layout.payloadOffset, image.length - 1])
    {
        auto changed = image.dup;
        changed[offset] ^= 0x80;
        called = false;
        enforce(verifyV2Password(changed, ns, method, password,
            (scope const(ubyte)[]) @safe { called = true; }) != VaultCoreStatus.ok);
        enforce(!called);
    }
    auto wrong = SecretBuffer(cast(const(ubyte)[]) "incorrect synthetic password");
    called = false;
    enforce(verifyV2Password(image, ns, method, wrong,
        (scope const(ubyte)[]) @safe { called = true; }) == VaultCoreStatus.permissionDenied);
    enforce(!called);
    enforce(verifyV2Password(image, ns, method, password,
        (scope const(ubyte)[] bytes) @safe {
            enforce(bytes == expected);
            called = true;
        }) == VaultCoreStatus.ok);
    enforce(called);
    writeln("v2 authentication negatives and positive control PASS");
}
