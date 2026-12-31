// SimpleModulusOracle.cpp - bodies reproduced from repo SimpleModulus.cpp.
// See header for the exact list of test-only adaptations.

#include "SimpleModulusOracle.h"
#include <cstring>

CSimpleModulusOracle::CSimpleModulusOracle()
{
    for (int i = 0; i < SIZE_ENCRYPTION_KEY; ++i)
    {
        m_dwModulus[i] = 0;
        m_dwEncryptionKey[i] = 0;
        m_dwDecryptionKey[i] = 0;
        m_dwXORKey[i] = 0;
    }
}

void CSimpleModulusOracle::SetKeys(const DWORD* mod, const DWORD* enc,
                                   const DWORD* dec, const DWORD* xorKey)
{
    for (int i = 0; i < SIZE_ENCRYPTION_KEY; ++i)
    {
        m_dwModulus[i]       = mod[i];
        m_dwEncryptionKey[i] = enc[i];
        m_dwDecryptionKey[i] = dec[i];
        m_dwXORKey[i]        = xorKey[i];
    }
}

// Reproduced 0x00537850: encrypts iSize bytes in blocks of 8 -> 11.
int CSimpleModulusOracle::Encrypt(void* lpTarget, void* lpSource, int iSize)
{
    BYTE* lpTempTarget = (BYTE*)lpTarget;
    BYTE* lpTempSource = (BYTE*)lpSource;

    int iEncryptedSize = ((iSize + SIZE_ENCRYPTION_BLOCK - 1) / SIZE_ENCRYPTION_BLOCK) * SIZE_ENCRYPTED_BLOCK;

    if (lpTarget != NULL)
    {
        int iSizeLeft = iSize;
        for (int i = 0; i < iSize; i += SIZE_ENCRYPTION_BLOCK, iSizeLeft -= SIZE_ENCRYPTION_BLOCK, lpTempTarget += SIZE_ENCRYPTED_BLOCK)
        {
            int iBlockSize = iSizeLeft;
            if (iSizeLeft >= SIZE_ENCRYPTION_BLOCK)
            {
                iBlockSize = SIZE_ENCRYPTION_BLOCK;
            }
            EncryptBlock(lpTempTarget, lpTempSource + i, iBlockSize);
        }
    }

    return (iEncryptedSize);
}

// Reproduced 0x005378C0: decrypts 11 -> 8, negative on checksum failure.
int CSimpleModulusOracle::Decrypt(void* lpTarget, void* lpSource, int iSize)
{
    if (lpTarget == NULL)
    {
        return (((iSize + SIZE_ENCRYPTED_BLOCK - 1) / SIZE_ENCRYPTED_BLOCK) * SIZE_ENCRYPTION_BLOCK);
    }

    BYTE* lpTempTarget = (BYTE*)lpTarget;
    BYTE* lpTempSource = (BYTE*)lpSource;

    int iResult = 0;
    for (int i = 0; i < iSize; i += SIZE_ENCRYPTED_BLOCK, lpTempSource += SIZE_ENCRYPTED_BLOCK, lpTempTarget += SIZE_ENCRYPTION_BLOCK)
    {
        int iBlockSize = DecryptBlock(lpTempTarget, lpTempSource);
        if (iBlockSize < 0)
        {
            return (iBlockSize);
        }

        iResult += iBlockSize;
    }

    return (iResult);
}

// Reproduced 0x00537940.
void CSimpleModulusOracle::EncryptBlock(void* lpTarget, void* lpSource, int nSize)
{
    DWORD dwEncBuffer[SIZE_ENCRYPTION_KEY];
    DWORD dwEncValue = 0;

    BYTE* lpEncTarget = (BYTE*)lpTarget;
    WORD* lpEncSource = (WORD*)lpSource;

    memset(lpEncTarget, 0, SIZE_ENCRYPTED_BLOCK);

    int i;
    for (i = 0; i < SIZE_ENCRYPTION_KEY; ++i)
    {
        dwEncBuffer[i] = ((m_dwXORKey[i] ^ ((DWORD)lpEncSource[i]) ^ dwEncValue) * m_dwEncryptionKey[i]) % m_dwModulus[i];
        dwEncValue = dwEncBuffer[i] & 0xFFFF;
    }

    // Chains each number with the NEXT one, using the next one's value from before the swap.
    DWORD dwNext = dwEncBuffer[SIZE_ENCRYPTION_KEY - 1] & 0xFFFF;
    for (i = SIZE_ENCRYPTION_KEY - 2; i >= 0; --i)
    {
        DWORD dwOriginal = dwEncBuffer[i];
        dwEncBuffer[i] = dwEncBuffer[i] ^ m_dwXORKey[i] ^ dwNext;
        dwNext = dwOriginal & 0xFFFF;
    }

    int iBitPos = 0;
    for (i = 0; i < SIZE_ENCRYPTION_KEY; ++i)
    {
        iBitPos = AddBits(lpEncTarget, iBitPos, &dwEncBuffer[i], 0, 16);
        iBitPos = AddBits(lpEncTarget, iBitPos, &dwEncBuffer[i], 22, 2);
    }

    BYTE byCheckSum = 0xF8;
    for (i = 0; i < SIZE_ENCRYPTION_BLOCK; ++i)
    {
        byCheckSum ^= ((BYTE*)lpSource)[i];
    }

    ((BYTE*)&dwEncValue)[1] = byCheckSum;
    ((BYTE*)&dwEncValue)[0] = byCheckSum ^ (BYTE)nSize ^ 0x3D;

    AddBits(lpEncTarget, iBitPos, &dwEncValue, 0, 16);
}

// Reproduced 0x00537A50.
int CSimpleModulusOracle::DecryptBlock(void* lpTarget, void* lpSource)
{
    DWORD dwDecBuffer[SIZE_ENCRYPTION_KEY] = { 0, };

    BYTE* lpDecTarget = (BYTE*)lpTarget;
    BYTE* lpDecSource = (BYTE*)lpSource;

    memset(lpDecTarget, 0, SIZE_ENCRYPTION_BLOCK);

    int iBitPos = 0;
    int i;
    for (i = 0; i < SIZE_ENCRYPTION_KEY; ++i)
    {
        AddBits(&dwDecBuffer[i], 0, lpDecSource, iBitPos, 16);
        iBitPos += 16;
        AddBits(&dwDecBuffer[i], 22, lpDecSource, iBitPos, 2);
        iBitPos += 2;
    }

    // Undoes the chaining, from the end to the start.
    for (i = SIZE_ENCRYPTION_KEY - 2; i >= 0; --i)
    {
        dwDecBuffer[i] = dwDecBuffer[i] ^ m_dwXORKey[i] ^ (dwDecBuffer[i + 1] & 0xFFFF);
    }

    DWORD dwPrev = 0;
    for (i = 0; i < SIZE_ENCRYPTION_KEY; ++i)
    {
        ((WORD*)lpDecTarget)[i] = (WORD)(((m_dwDecryptionKey[i] * dwDecBuffer[i]) % m_dwModulus[i]) ^ m_dwXORKey[i] ^ dwPrev);
        dwPrev = dwDecBuffer[i] & 0xFFFF;
    }

    DWORD dwTail = 0;
    AddBits(&dwTail, 0, lpDecSource, iBitPos, 16);

    BYTE byStoredCheckSum = ((BYTE*)&dwTail)[1];
    BYTE bySize = ((BYTE*)&dwTail)[1] ^ ((BYTE*)&dwTail)[0] ^ 0x3D;

    BYTE byCheckSum = 0xF8;
    for (i = 0; i < SIZE_ENCRYPTION_BLOCK; ++i)
    {
        byCheckSum ^= lpDecTarget[i];
    }

    if (byStoredCheckSum != byCheckSum)
    {
        return (-1);
    }

    return (bySize);
}

// Reproduced 0x00537BB0.
int CSimpleModulusOracle::AddBits(void* lpBuffer, int nNumBufferBits, void* lpBits, int nInitialBit, int nNumBits)
{
    int nBufferSize = GetByteOfBit(nNumBits + nInitialBit - 1) - GetByteOfBit(nInitialBit) + 1;

    BYTE* lpTemp = new BYTE[nBufferSize + 1];
    memset(lpTemp, 0, nBufferSize + 1);
    memcpy(lpTemp, ((BYTE*)lpBits) + GetByteOfBit(nInitialBit), nBufferSize);

    int nLastBitMod8 = (nNumBits + nInitialBit) % 8;
    if (nLastBitMod8 != 0)
    {
        lpTemp[nBufferSize - 1] &= 0xFF << (8 - nLastBitMod8);
    }

    int nShiftLeft = nInitialBit % 8;
    int nShiftRight = nNumBufferBits % 8;

    Shift(lpTemp, nBufferSize, -nShiftLeft);
    Shift(lpTemp, nBufferSize + 1, nShiftRight);

    int nNewBufferSize = nBufferSize + ((nShiftRight > nShiftLeft) ? 1 : 0);

    BYTE* lpTarget = ((BYTE*)lpBuffer) + GetByteOfBit(nNumBufferBits);
    for (int i = 0; i < nNewBufferSize; ++i)
    {
        *lpTarget |= lpTemp[i];
        ++lpTarget;
    }

    delete[] lpTemp;

    return (nNumBufferBits + nNumBits);
}

// Reproduced 0x00537CF0.
void CSimpleModulusOracle::Shift(void* lpBuffer, int nByte, int nShift)
{
    BYTE* lpTemp = (BYTE*)lpBuffer;

    if (nShift != 0)
    {
        if (nShift > 0)
        {
            lpTemp += nByte - 1;
            for (int i = nByte - 1; i > 0; --i)
            {
                *lpTemp = (*(lpTemp - 1) << (8 - nShift)) | (*lpTemp >> nShift);
                --lpTemp;
            }
            *lpTemp = *lpTemp >> nShift;
        }
        else
        {
            nShift = -nShift;
            for (int i = 0; i < nByte - 1; ++i)
            {
                *lpTemp = (*(lpTemp + 1) >> (8 - nShift)) | (*lpTemp << nShift);
                ++lpTemp;
            }
            *lpTemp = *lpTemp << nShift;
        }
    }
}

// Reproduced 0x00537D90.
int CSimpleModulusOracle::GetByteOfBit(int nBit)
{
    return (nBit >> 3);
}
