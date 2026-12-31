// server-lib-probe: verify only whether the local MSVC x86 toolchain can link
// Source/MuServer/gameserver/GameServer/Source/SimpleModulus.lib (i386 PE static lib).
//
// Boundaries:
//   - Only construct / Init / Encrypt with a synthetic zero-key state; no
//     LoadAllKey / Load*Key calls, no Enc1.dat / Dec1.dat / Enc2.dat / Dec2.dat reads.
//   - No modification of server sources; header is referenced read-only via /I.
//   - This is a link audit, NOT an algorithm parity test.
#include <windows.h>
#include <cstdio>
#include "SimpleModulus.h"

int main()
{
    printf("PROBE start sizeof(CSimpleModulus)=%d\n", (int)sizeof(CSimpleModulus));
    CSimpleModulus sm;
    sm.Init();
    printf("PROBE Init() ok, link resolved\n");

    unsigned char src[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    unsigned char ct[11] = { 0 };
    int n = sm.Encrypt(ct, src, 8);
    printf("PROBE Encrypt() returned %d\n", n);
    printf("PROBE cif=");
    for (int i = 0; i < 11; ++i) printf("%02X", ct[i]);
    printf("\n");
    return 0;
}
