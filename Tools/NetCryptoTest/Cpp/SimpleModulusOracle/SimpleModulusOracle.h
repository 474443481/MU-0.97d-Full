// SimpleModulusOracle.h - isolated test oracle for NET-04.
//
// SOURCE OF ALGORITHM (read-only, not modified):
//   Source/Client/Main/src/Net/SimpleModulus.h
//   Source/Client/Main/src/Net/SimpleModulus.cpp
//   in repo 474443481/MU-0.97d-Full, branch net04-pc-crypto-validation.
//
// CHANGES MADE FOR THE ORACLE (test-only adaptation, original untouched):
//   1. Windows types DWORD/WORD/BYTE/BOOL replaced with fixed-width stdint types,
//      to compile on a plain g++ Linux host. Widths preserved: DWORD=u32, WORD=u16.
//   2. File-key loading (LoadEncryptionKey/LoadDecryptionKey/LoadKey/LoadKeyFromBuffer)
//      and Win32 handles are dropped; synthetic keys are injected through SetKeys().
//   3. s_dwSaveLoadXOR file-scramble constant is not part of the cipher; it only
//      unwraps key files and is excluded by design.
//   4. Encrypt/Decrypt/EncryptBlock/DecryptBlock/AddBits/Shift/GetByteOfBit bodies
//      are reproduced function-for-function from the 0.97d port, including 32-bit
//      unsigned wrap before modulus, little-endian WORD reads, and the 18-bit packing.
//
// SEMANTIC CONTRACT (same as original):
//   DWORD multiplication: unsigned 32-bit wrap, then modulo modulus[i].
//   WORD read: little-endian b[0] | b[1]<<8.
//   Bit 0 of a byte sequence is the MSB of the first byte.
#pragma once

#include <cstdint>
#include <cstddef>

typedef uint32_t DWORD;
typedef uint16_t WORD;
typedef uint8_t  BYTE;
typedef int      BOOL;
# ifndef TRUE
#  define TRUE 1
#  define FALSE 0
# endif

# define SIZE_ENCRYPTION_BLOCK  ( 8)
# define SIZE_ENCRYPTION_KEY    ( 4)
# define SIZE_ENCRYPTED_BLOCK   ( 11)

class CSimpleModulusOracle
{
public:
    CSimpleModulusOracle();

    void SetKeys(const DWORD* mod, const DWORD* enc, const DWORD* dec, const DWORD* xorKey);

    int Encrypt(void* lpTarget, void* lpSource, int iSize);
    int Decrypt(void* lpTarget, void* lpSource, int iSize);

protected:
    DWORD m_dwModulus[SIZE_ENCRYPTION_KEY];
    DWORD m_dwEncryptionKey[SIZE_ENCRYPTION_KEY];
    DWORD m_dwDecryptionKey[SIZE_ENCRYPTION_KEY];
    DWORD m_dwXORKey[SIZE_ENCRYPTION_KEY];

    void EncryptBlock(void* lpTarget, void* lpSource, int nSize);
    int  DecryptBlock(void* lpTarget, void* lpSource);
    int  AddBits(void* lpBuffer, int nNumBufferBits, void* lpBits, int nInitialBit, int nNumBits);
    void Shift(void* lpBuffer, int nByte, int nShift);
    int  GetByteOfBit(int nBit);
};
