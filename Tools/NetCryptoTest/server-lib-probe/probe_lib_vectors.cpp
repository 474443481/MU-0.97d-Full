// server-lib-vectors: algorithm-level audit of the prebuilt server library.
// Feeds the SAME synthetic key fixture used by the oracle/C#/reference tests into
// SimpleModulus.lib's own Encrypt/Decrypt and prints the 11-byte ciphertext, so it
// can be compared byte-for-byte with Results/cpp-test.log.
//
// Boundaries:
//   - Synthetic keys only (values below are the generated fixture, not Enc1/Dec1/etc).
//   - No file I/O, no LoadAllKey, no server process, no network.
//   - Header referenced read-only; no server source modified.
#include <windows.h>
#include <cstdio>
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
};

struct Vec { const char* name; unsigned char plain[8]; int len; };

int main()
{
    KeyedSimpleModulus sm;
    sm.Init();

    // Same synthetic fixture as Cpp/SimpleModulusOracle/synthetic_keys.h
    static const DWORD mod[4] = { 0x00010001UL, 0x00010003UL, 0x00010007UL, 0x00010015UL };
    static const DWORD enc[4] = { 0x00000003UL, 0x00000005UL, 0x00000007UL, 0x0000000BUL };
    static const DWORD dec[4] = { 0x00005556UL, 0x00003334UL, 0x00006DBAUL, 0x00005D1FUL };
    static const DWORD xork[4] = { 0x00001234UL, 0x0000BCEFUL, 0x000055AAUL, 0x00000FF0UL };
    sm.SetKeys(mod, enc, dec, xork);

    Vec vecs[] = {
        { "V1-FIXED", { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 }, 8 },
        { "V2-ZERO",  { 0,0,0,0,0,0,0,0 }, 8 },
        { "V3-FF",    { 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF }, 8 },
        { "V4-ASC",   { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07 }, 8 },
        { "V5-DESC",  { 0x07,0x06,0x05,0x04,0x03,0x02,0x01,0x00 }, 8 },
    };

    int pass = 0, fail = 0;
    for (int k = 0; k < (int)(sizeof(vecs) / sizeof(vecs[0])); ++k)
    {
        unsigned char ct[16] = { 0 };
        unsigned char pt[16] = { 0 };
        int encSize = sm.Encrypt(ct, vecs[k].plain, vecs[k].len);
        int decLen = sm.Decrypt(pt, ct, 11);
        bool rt = (decLen == vecs[k].len) &&
                  (memcmp(pt, vecs[k].plain, 8) == 0);
        printf("LIBRESULT name=%s encSize=%d cipher=", vecs[k].name, encSize);
        for (int i = 0; i < 11; ++i) printf("%02X", ct[i]);
        printf(" declen=%d roundtrip=%s\n", decLen, rt ? "PASS" : "FAIL");
        rt ? ++pass : ++fail;
    }

    // Multi-block: same fixtures as Reference/stream_check.py; expected ciphertexts
    // are the reference-model values recorded in Results/stream-check.log.
    struct SVec { const char* name; unsigned char buf[16]; int validLen; const char* expect; };
    SVec streams[] = {
        { "M2-FULL", { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
                       0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x11 }, 16,
          "22890D4F0855B23214457034FB07A50B1E20CE28CDF8" },
        { "M-TAIL4", { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
                       0x01,0x02,0x03,0x04,0,0,0,0 }, 12,
          "22890D4F0855B232144570928815D08BC6225D8CC5FC" },
        { "M-TAIL1", { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
                       0x01,0,0,0,0,0,0,0 }, 9,
          "22890D4F0855B2321445709C0022B883C7B319286F53" },
    };

    for (int k = 0; k < (int)(sizeof(streams) / sizeof(streams[0])); ++k)
    {
        unsigned char src[16];
        memcpy(src, streams[k].buf, 16);
        // deterministic 0xAA padding for the tail block, as stream_check.py defines
        for (int i = streams[k].validLen; i < 16; ++i) src[i] = 0xAA;
        unsigned char ct[32] = { 0 };
        unsigned char pt[32] = { 0 };
        int encSize = sm.Encrypt(ct, src, streams[k].validLen);
        int decLen = sm.Decrypt(pt, ct, encSize);
        char got[64] = { 0 };
        for (int i = 0; i < encSize && i < 22; ++i) sprintf(got + 2 * i, "%02X", ct[i]);
        bool ctMatch = (_stricmp(got, streams[k].expect) == 0);
        bool rt = (decLen == streams[k].validLen) && (memcmp(pt, src, 16) == 0);
        bool ok = ctMatch && rt;
        printf("LIBSTREAM name=%s len=%d encSize=%d cipher=%s expect=%s "
               "declen=%d status=%s\n",
               streams[k].name, streams[k].validLen, encSize, got,
               streams[k].expect, decLen,
               (ok ? "MATCH" : "MISMATCH"));
        ok ? ++pass : ++fail;
    }

    printf("LIBSUMMARY pass=%d fail=%d\n", pass, fail);
    return fail == 0 ? 0 : 1;
}
