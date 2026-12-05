/* Isolated native ABI qualification; public synthetic vectors only. */
#include <sodium.h>
#include <stdio.h>
#include <string.h>

static int check_rfc5869(void) {
    unsigned char ikm[22], salt[13], prk[32], out[42];
    const unsigned char expected_prk[32] = {
        0x07,0x77,0x09,0x36,0x2c,0x2e,0x32,0xdf,0x0d,0xdc,0x3f,0x0d,0xc4,0x7b,0xba,0x63,
        0x90,0xb6,0xc7,0x3b,0xb5,0x0f,0x9c,0x31,0x22,0xec,0x84,0x4a,0xd7,0xc2,0xb3,0xe5
    };
    const char info[] = { (char)0xf0,(char)0xf1,(char)0xf2,(char)0xf3,(char)0xf4,
        (char)0xf5,(char)0xf6,(char)0xf7,(char)0xf8,(char)0xf9 };
    const unsigned char expected[42] = {
        0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a,
        0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf,
        0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65
    };
    memset(ikm, 0x0b, sizeof ikm);
    for (size_t i=0; i<sizeof salt; ++i) salt[i]=(unsigned char)i;
    int ok = crypto_kdf_hkdf_sha256_extract(prk,salt,sizeof salt,ikm,sizeof ikm)==0 &&
        sodium_memcmp(prk,expected_prk,sizeof prk)==0 &&
        crypto_kdf_hkdf_sha256_expand(out,sizeof out,info,sizeof info,prk)==0 &&
        sodium_memcmp(out,expected,sizeof out)==0;
    sodium_memzero(ikm,sizeof ikm);
    sodium_memzero(prk,sizeof prk);
    sodium_memzero(out,sizeof out);
    return ok;
}

int main(int argc, char **argv) {
    unsigned char ikm[64], salt[32], prk[32], kek[32], info[8192];
    size_t info_len=0;
    char hex[65];
    int rc=1;
    if (argc != 2 || sodium_init()<0 || crypto_kdf_hkdf_sha256_KEYBYTES != 32)
        return 1;
    fprintf(stderr,"native libsodium %s\n",sodium_version_string());
    if (!check_rfc5869()) return 2;
    fprintf(stderr,"RFC5869 A.1 PASS\n");
    FILE *f=fopen(argv[1],"rb");
    if (!f) return 3;
    info_len=fread(info,1,sizeof info,f);
    int valid=!ferror(f) && feof(f) && info_len>0;
    fclose(f);
    if (!valid) return 4;
    for (size_t i=0;i<64;i++) ikm[i]=(unsigned char)i;
    for (size_t i=0;i<32;i++) salt[i]=(unsigned char)(64+i);
    if (crypto_kdf_hkdf_sha256_extract(prk,salt,sizeof salt,ikm,sizeof ikm)!=0) goto cleanup;
    if (crypto_kdf_hkdf_sha256_expand(kek,sizeof kek,(const char*)info,info_len,prk)!=0) goto cleanup;
    puts(sodium_bin2hex(hex,sizeof hex,prk,sizeof prk));
    puts(sodium_bin2hex(hex,sizeof hex,kek,sizeof kek));
    rc=0;
cleanup:
    sodium_memzero(ikm,sizeof ikm);
    sodium_memzero(prk,sizeof prk);
    sodium_memzero(kek,sizeof kek);
    sodium_memzero(hex,sizeof hex);
    return rc;
}
