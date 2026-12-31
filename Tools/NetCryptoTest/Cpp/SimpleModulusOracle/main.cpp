// NET-04 oracle driver: encrypt every fixed vector, decrypt it back, compare
// byte-for-byte, and run one checksum-corruption rejection test.
//
// Usage: SimpleModulusOracle [vectors.txt]
//        SimpleModulusOracle --decrypt <11-byte ciphertext hex>
//        SimpleModulusOracle --stream <8-aligned plaintext hex> <valid len>
// Output: one RESULT line per vector, then a SUMMARY line.

#include "SimpleModulusOracle.h"
#include "synthetic_keys.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

static DWORD gcd32(DWORD a, DWORD b)
{
    while (b) { DWORD t = a % b; a = b; b = t; }
    return a;
}

static std::string hex(const BYTE* p, int n)
{
    char buf[64];
    std::string s;
    for (int i = 0; i < n; ++i)
    {
        snprintf(buf, sizeof(buf), "%02X", p[i]);
        s += buf;
    }
    return s;
}

struct Vec { std::string name; BYTE plain[8]; int len; };

int main(int argc, char** argv)
{
    const char* vecPath = (argc > 1) ? argv[1] : "vectors.txt";

    CSimpleModulusOracle oracle;
    oracle.SetKeys(g_fixModulus, g_fixEncKey, g_fixDecKey, g_fixXorKey);

    // --- startup key validation: modulus != 0, enc coprime, dec is inverse ---
    for (int i = 0; i < 4; ++i)
    {
        if (g_fixModulus[i] == 0) { printf("FATAL modulus[%d]==0\n", i); return 2; }
        if (gcd32(g_fixEncKey[i], g_fixModulus[i]) != 1) { printf("FATAL enc[%d] not coprime\n", i); return 2; }
        if ((DWORD)(((DWORD)g_fixDecKey[i] * g_fixEncKey[i]) % g_fixModulus[i]) != 1)
        { printf("FATAL dec[%d] is not modular inverse\n", i); return 2; }
    }
    printf("KEY-CHECK modulus!=0, gcd(enc,mod)=1, dec*enc=1 mod mod : OK\n");

    // Multi-block stream mode: encrypt an 8-aligned buffer, decrypt it back, round-trip.
    if (argc >= 4 && std::string(argv[1]) == "--stream")
    {
        const char* hx = argv[2];
        int validLen = std::atoi(argv[3]);
        int n = static_cast<int>(std::strlen(hx) / 2);
        BYTE src[64];  memset(src, 0, sizeof(src));
        BYTE ct[64];   memset(ct, 0, sizeof(ct));
        BYTE pt[64];   memset(pt, 0, sizeof(pt));
        for (int i = 0; i < n; ++i)
        {
            unsigned int b; sscanf(hx + 2 * i, "%02X", &b); src[i] = (BYTE)b;
        }
        int encSize = oracle.Encrypt(ct, src, validLen);
        int decLen = oracle.Decrypt(pt, ct, encSize);
        bool ok = (decLen == validLen) && (memcmp(pt, src, n) == 0);
        printf("STREAM plain=%s len=%d cipher=", hx, validLen);
        for (int i = 0; i < encSize; ++i) printf("%02X", ct[i]);
        printf(" dec=");
        for (int i = 0; i < n; ++i) printf("%02X", pt[i]);
        printf(" declen=%d status=%s\n", decLen, ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }

    // Cross-language mode: decrypt an externally supplied 11-byte ciphertext hex.
    if (argc >= 3 && std::string(argv[1]) == "--decrypt")
    {
        const char* hx = argv[2];
        BYTE ct[11];
        for (int i = 0; i < 11; ++i)
        {
            unsigned int b; sscanf(hx + 2 * i, "%02X", &b); ct[i] = (BYTE)b;
        }
        BYTE pt[8]; memset(pt, 0, sizeof(pt));
        int dl = oracle.Decrypt(pt, ct, 11);
        printf("DECRYPT cipher=%s plain=", hx);
        for (int i = 0; i < 8; ++i) printf("%02X", pt[i]);
        printf(" declen=%d\n", dl);
        return dl < 0 ? 1 : 0;
    }

    std::vector<Vec> vecs;
    std::ifstream in(vecPath);
    if (!in) { printf("FATAL cannot open %s\n", vecPath); return 2; }
    std::string line;
    while (std::getline(in, line))
    {
        if (line.empty()) continue;
        std::istringstream ss(line);
        Vec v; std::string ph;
        ss >> v.name >> ph >> v.len;
        if (ph.size() != 16) { printf("FATAL bad plaintext %s\n", ph.c_str()); return 2; }
        for (int i = 0; i < 8; ++i)
        {
            unsigned int b;
            sscanf(ph.substr(2 * i, 2).c_str(), "%02X", &b);
            v.plain[i] = (BYTE)b;
        }
        vecs.push_back(v);
    }
    printf("VECTORS loaded=%d from %s\n", (int)vecs.size(), vecPath);

    int pass = 0, fail = 0;
    std::string firstCipher;

    for (size_t k = 0; k < vecs.size(); ++k)
    {
    const Vec& v = vecs[k];
    BYTE src[8];  memcpy(src, v.plain, 8);
    BYTE ct[11];  memset(ct, 0, sizeof(ct));
    BYTE pt[8];   memset(pt, 0, sizeof(pt));

    int encSize = oracle.Encrypt(ct, src, v.len);
    if (encSize != 11) { printf("RESULT name=%s encSize=%d status=FAIL\n", v.name.c_str(), encSize); ++fail; continue; }

    int decLen = oracle.Decrypt(pt, ct, 11);

    bool ok = (decLen == v.len) && (memcmp(pt, src, 8) == 0);
    if (k == 0) firstCipher = hex(ct, 11);

    printf("RESULT name=%s plain=%s len=%d cipher=%s dec=%s declen=%d status=%s\n",
           v.name.c_str(), hex(src, 8).c_str(), v.len, hex(ct, 11).c_str(),
           hex(pt, 8).c_str(), decLen, ok ? "PASS" : "FAIL");
    ok ? ++pass : ++fail;
    }

    // Corruption: flip cipher byte 5 of the first vector; checksum must reject.
    if (!firstCipher.empty())
    {
        BYTE ct[11];
    for (int i = 0; i < 11; ++i)
    {
        unsigned int b; sscanf(firstCipher.substr(2 * i, 2).c_str(), "%02X", &b); ct[i] = (BYTE)b;
    }
    ct[5] ^= 0xFF;
    BYTE pt[8]; memset(pt, 0, sizeof(pt));
    int decLen = oracle.Decrypt(pt, ct, 11);
    bool rejected = (decLen < 0);
    printf("RESULT name=V1-CORRUPT cipher=%s declen=%d status=%s\n",
           hex(ct, 11).c_str(), decLen, rejected ? "CHECKSUM-REJECTED" : "FAIL");
    rejected ? ++pass : ++fail;
    }

    printf("SUMMARY pass=%d fail=%d\n", pass, fail);
    return fail == 0 ? 0 : 1;
}
