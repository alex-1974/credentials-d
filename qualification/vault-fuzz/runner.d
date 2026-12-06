// Qualification-only entry point: actual production structural parsers.
module credentials.backend.vault.fuzz_runner;
import credentials.backend.vault.core : validateVaultImageHeader;
version (VaultPayloadFuzzQualification)
    import credentials.backend.vault.core : qualifyPayloadParser;
import credentials.backend.vault.v2_framing : inspectV2Framing, V2Layout;
import credentials.vault : VaultUnlockMethod;
import credentials.namespace : CredentialNamespace;

extern(C) int LLVMFuzzerTestOneInput(const(ubyte)* data, size_t size) @trusted
{
    if (size == 0 || size > 65536) return 0;
    auto input = data[0..size];
    version (VaultPayloadFuzzQualification)
    {
        qualifyPayloadParser(input);
    }
    else version (FuzzEnvelope)
    {
        VaultUnlockMethod method;
        VaultUnlockMethod.tryParse(input, method);
    }
    else version (FuzzV2)
    {
        V2Layout layout;
        inspectV2Framing(input, layout);
    }
    else
    {
        validateVaultImageHeader(input, CredentialNamespace("org.example.legacyfixture"));
    }
    return 0;
}
