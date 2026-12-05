// Qualification only. No dependency or symbol added to production packages.
module native;
import std.stdio : writeln, stderr;
import std.file : read;
import std.exception : enforce;

extern(C) @nogc nothrow
{
    int sodium_init();
    const(char)* sodium_version_string();
    size_t crypto_kdf_hkdf_sha256_keybytes();
    int crypto_kdf_hkdf_sha256_extract(ubyte* prk, const(ubyte)* salt,
        size_t salt_len, const(ubyte)* ikm, size_t ikm_len);
    int crypto_kdf_hkdf_sha256_expand(ubyte* out_, size_t out_len,
        const(char)* ctx, size_t ctx_len, const(ubyte)* prk);
    void sodium_memzero(void* ptr, size_t len);
}

// Narrow qualification FFI, fixed-size output and scoped input.
private bool extract(scope const(ubyte)[] salt, scope const(ubyte)[] ikm,
    scope ref ubyte[32] prk) @trusted
{
    sodium_memzero(prk.ptr, prk.length);
    if (salt.length == 0 || ikm.length == 0) return false;
    if (crypto_kdf_hkdf_sha256_extract(prk.ptr, salt.ptr, salt.length,
        ikm.ptr, ikm.length) == 0) return true;
    sodium_memzero(prk.ptr, prk.length);
    return false;
}

private bool expand(scope const ref ubyte[32] prk, scope const(ubyte)[] info,
    scope ubyte[] output) @trusted
{
    if (output.length == 0 || output.length > 255 * 32) return false;
    sodium_memzero(output.ptr, output.length);
    if (crypto_kdf_hkdf_sha256_expand(output.ptr, output.length,
        cast(const(char)*) info.ptr, info.length, prk.ptr) == 0) return true;
    sodium_memzero(output.ptr, output.length);
    return false;
}

private void wipe(scope ubyte[] bytes) @trusted
{
    if (bytes.length) sodium_memzero(bytes.ptr, bytes.length);
}

private string hex(scope const(ubyte)[] bytes) @safe
{
    immutable digits = "0123456789abcdef";
    auto out_ = new char[bytes.length * 2];
    foreach (i, b; bytes)
    {
        out_[2*i] = digits[b >> 4];
        out_[2*i+1] = digits[b & 15];
    }
    return out_.idup;
}

void main(string[] args)
{
    enforce(args.length == 2, "usage: native-d info.bin");
    enforce(sodium_init() >= 0 && sodium_version_string() !is null);
    enforce(crypto_kdf_hkdf_sha256_keybytes() == 32);
    ubyte[22] rfcIkm;
    ubyte[13] rfcSalt;
    ubyte[10] rfcInfo;
    ubyte[32] prk;
    ubyte[42] rfcOut;
    ubyte[64] ikm;
    ubyte[32] salt, kek, changed;
    scope(exit)
    {
        wipe(rfcIkm[]); wipe(prk[]); wipe(rfcOut[]);
        wipe(ikm[]); wipe(kek[]); wipe(changed[]);
    }
    rfcIkm[] = 0x0b;
    foreach (i, ref b; rfcSalt) b = cast(ubyte)i;
    foreach (i, ref b; rfcInfo) b = cast(ubyte)(0xf0+i);
    enforce(extract(rfcSalt[], rfcIkm[], prk));
    enforce(hex(prk[]) == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    enforce(expand(prk, rfcInfo[], rfcOut[]));
    enforce(hex(rfcOut[]) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    stderr.writeln("D FFI RFC5869 A.1 PASS");

    auto info = cast(ubyte[])read(args[1], 8193);
    enforce(info.length > 0 && info.length <= 8192);
    foreach (i, ref b; ikm) b = cast(ubyte)i;
    foreach (i, ref b; salt) b = cast(ubyte)(64+i);
    enforce(extract(salt[], ikm[], prk));
    enforce(expand(prk, info, kek[]));
    // Output only public synthetic vectors.
    writeln(hex(prk[]));
    writeln(hex(kek[]));
    ikm[0] ^= 1;
    enforce(extract(salt[], ikm[], prk));
    enforce(expand(prk, info, changed[]));
    enforce(changed != kek);
    ikm[0] ^= 1;
    ikm[32] ^= 1;
    enforce(extract(salt[], ikm[], prk));
    enforce(expand(prk, info, changed[]));
    enforce(changed != kek);
    enforce(!extract(salt[], null, prk));
    enforce(prk[] == new ubyte[32]);
    enforce(!expand(prk, info, null));
    stderr.writeln("D FFI synthetic factor and length negatives PASS");
}
