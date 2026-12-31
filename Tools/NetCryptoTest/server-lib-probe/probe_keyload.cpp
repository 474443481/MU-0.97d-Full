// server-lib-keyload: drive the PREBUILT server SimpleModulus.lib key-file parser
// (LoadEncryptionKey / LoadDecryptionKey) with SYNTHETIC key files written by this
// program itself, then prove the loaded keys actually take effect by encrypting the
// known V1 fixture and comparing the 11-byte ciphertext.
//
// This closes the gap left by Reference/keyload_check.py, which only exercises a
// Python re-implementation of LoadKey and never ran the real library.
//
// Boundaries:
//   - Reads/writes ONLY its own synthetic files under server-lib-probe\tmp\.
//   - Never opens, reads, copies or prints Enc1.dat / Dec1.dat / Enc2.dat / Dec2.dat.
//   - No server process, no network, no modification of server sources.
#include <windows.h>
#include <cstdio>
#include <cstring>
#include "SimpleModulus.h"

class KeyedSimpleModulus : public CSimpleModulus
{
public:
    void SetKeys(const DWORD mod[4], const DWORD enc[4],
                 const DWORD dec[4], const DWORD xorKey[4])
    {
        for (int i = 0; i < 4; ++i)
        {
            m_dwModulus[i] = mod[i];
            m_dwEncryptionKey[i] = enc[i];
            m_dwDecryptionKey[i] = dec[i];
            m_dwXORKey[i] = xorKey[i];
        }
    }
    const DWORD* SaveLoadXor() const { return s_dwSaveLoadXOR; }
    DWORD Modulus(int i) const { return m_dwModulus[i]; }
    DWORD EncKey(int i) const { return m_dwEncryptionKey[i]; }
    DWORD DecKey(int i) const { return m_dwDecryptionKey[i]; }
    DWORD XorKey(int i) const { return m_dwXORKey[i]; }
};

static const DWORD kMod[4] = { 0x00010001UL, 0x00010003UL, 0x00010007UL, 0x00010015UL };
static const DWORD kEnc[4] = { 0x00000003UL, 0x00000005UL, 0x00000007UL, 0x0000000BUL };
static const DWORD kDec[4] = { 0x00005556UL, 0x00003334UL, 0x00006DBAUL, 0x00005D1FUL };
static const DWORD kXor[4] = { 0x00001234UL, 0x0000BCEFUL, 0x000055AAUL, 0x00000FF0UL };

static const unsigned char kV1[8] =
    { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
static const char* kV1Expect = "22890D4F0855B232144570";

static int g_pass = 0, g_fail = 0;

static void check(const char* name, bool ok, const char* detail)
{
    printf("RESULT name=%s status=%s %s\n", name, ok ? "PASS" : "FAIL", detail);
    ok ? ++g_pass : ++g_fail;
}

// Write a chunk: u16 id, u32 size, then the present fields, each 16 bytes of
// (plain DWORD ^ s_dwSaveLoadXOR[i]), field order modulus, enc, dec, xor.
static bool write_chunk(const char* path, unsigned short id,
                        const DWORD* mod, const DWORD* enc,
                        const DWORD* dec, const DWORD* xorKey,
                        const DWORD* saveXor)
{
    int present = (mod ? 1 : 0) + (enc ? 1 : 0) + (dec ? 1 : 0) + (xorKey ? 1 : 0);
    unsigned int size = present * 16 + 6;
    FILE* f = fopen(path, "wb");
    if (!f) return false;
    fwrite(&id, 2, 1, f);
    fwrite(&size, 4, 1, f);
    const DWORD* fields[4] = { mod, enc, dec, xorKey };
    for (int fi = 0; fi < 4; ++fi)
    {
        if (!fields[fi]) continue;
        for (int i = 0; i < 4; ++i)
        {
            DWORD stored = fields[fi][i] ^ saveXor[i];
            fwrite(&stored, 4, 1, f);
        }
    }
    fclose(f);
    return true;
}

static void hex(const unsigned char* p, int n, char* out)
{
    for (int i = 0; i < n; ++i) sprintf(out + 2 * i, "%02X", p[i]);
}

int main()
{
    CreateDirectoryA(".\\tmp", NULL);
    const char* encPath = ".\\tmp\\synthetic_enc.bin";
    const char* decPath = ".\\tmp\\synthetic_dec.bin";
    const char* badIdPath = ".\\tmp\\synthetic_badid.bin";
    const char* badSizePath = ".\\tmp\\synthetic_badsize.bin";

    KeyedSimpleModulus ref;
    ref.Init();
    const DWORD* saveXor = ref.SaveLoadXor();
    printf("SAVELOADXOR=%08X %08X %08X %08X\n",
           saveXor[0], saveXor[1], saveXor[2], saveXor[3]);

    // --- 1. Enc1-style synthetic chunk (modulus + encryption + xor) ---
    bool w = write_chunk(encPath, 0x1112, kMod, kEnc, NULL, kXor, saveXor);
    check("L-WRITE-ENC", w, "synthetic enc chunk written (id=0x1112)");

    KeyedSimpleModulus sm;
    sm.Init();
    BOOL ok = sm.LoadEncryptionKey((char*)encPath);
    check("L-LOAD-ENC", ok == TRUE, "LoadEncryptionKey(synthetic) returned TRUE");

    bool keysLive = true;
    for (int i = 0; i < 4; ++i)
        if (sm.Modulus(i) != kMod[i] || sm.EncKey(i) != kEnc[i] ||
            sm.XorKey(i) != kXor[i]) keysLive = false;
    check("L-KEYS-LIVE", keysLive, "loaded modulus/enc/xor equal synthetic fixture");

    unsigned char ct[16];
    memset(ct, 0, sizeof(ct));
    int n = sm.Encrypt(ct, (void*)kV1, 8);
    char got[32];
    hex(ct, 11, got);
    check("L-ENCRYPT-USE", (n == 11) && (strcmp(got, kV1Expect) == 0), got);
    printf("NOTE L-ENCRYPT-USE cipher=%s expect=%s\n", got, kV1Expect);

    // --- 2. Dec1-style synthetic chunk (modulus + decryption + xor) ---
    w = write_chunk(decPath, 0x1112, kMod, NULL, kDec, kXor, saveXor);
    check("L-WRITE-DEC", w, "synthetic dec chunk written (id=0x1112)");

    KeyedSimpleModulus sm2;
    sm2.Init();
    ok = sm2.LoadDecryptionKey((char*)decPath);
    check("L-LOAD-DEC", ok == TRUE, "LoadDecryptionKey(synthetic) returned TRUE");

    unsigned char pt[16];
    memset(pt, 0, sizeof(pt));
    int dl = sm2.Decrypt(pt, ct, 11);
    char phex[32];
    hex(pt, 8, phex);
    check("L-DECRYPT-USE",
          (dl == 8) && (memcmp(pt, kV1, 8) == 0),
          "decrypt with file-loaded keys recovers V1 plaintext");

    // --- 3. Negative cases (parser must reject) ---
    write_chunk(badIdPath, 0x1111, kMod, kEnc, NULL, kXor, saveXor);
    KeyedSimpleModulus sm3;
    sm3.Init();
    BOOL r3 = sm3.LoadEncryptionKey((char*)badIdPath);
    check("L-BAD-ID", r3 == FALSE, "chunk id 0x1111 rejected");

    write_chunk(badSizePath, 0x1112, kMod, kEnc, NULL, kXor, saveXor);
    // corrupt declared size to 1
    {
        FILE* f = fopen(badSizePath, "r+b");
        if (f) { unsigned int one = 1; fseek(f, 2, SEEK_SET); fwrite(&one, 4, 1, f); fclose(f); }
    }
    KeyedSimpleModulus sm4;
    sm4.Init();
    BOOL r4 = sm4.LoadEncryptionKey((char*)badSizePath);
    check("L-BAD-SIZE", r4 == FALSE, "declared size=1 rejected");

    printf("KEYLOAD-LIB pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
