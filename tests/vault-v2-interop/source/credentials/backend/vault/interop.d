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
}
