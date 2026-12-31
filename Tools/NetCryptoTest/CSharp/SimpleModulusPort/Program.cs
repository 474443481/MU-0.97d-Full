// NET-04 C# parity port. Mirrors Cpp/SimpleModulusOracle, which mirrors the repo
// Source/Client/Main/src/Net/SimpleModulus.cpp.
//
// Compiled and run on .NET SDK 8.x (Linux validation host); also runs on Windows
// PC with `dotnet run --project SimpleModulusPort.csproj <path-to-vectors.txt>`.
//
// Semantics: uint multiplication wraps unchecked 32-bit before modulo; ushort
// words are little-endian; bit 0 of a byte sequence is the MSB of byte 0.

using System;
using System.IO;

namespace SimpleModulusPort
{
    internal static class Program
    {
        private const int BlockSize = 8;
        private const int KeyCount = 4;
        private const int EncBlockSize = 11;

    private static uint[] FixMod = { 0x00010001U, 0x00010003U, 0x00010007U, 0x00010015U };
    private static uint[] FixEnc  = { 3U, 5U, 7U, 11U };
    private static uint[] FixDec = { 0x5556U, 0x3334U, 0x6DBAU, 0x5D1FU };
    private static uint[] FixXor = { 0x1234U, 0xBCEFU, 0x55AAU, 0x0FF0U };

        private static void Main(string[] args)
        {
            // startup key check
            for (int i = 0; i < KeyCount; i++)
            {
                if (FixMod[i] == 0) { Console.WriteLine($"FATAL modulus[{i}]=0"); return; }
                if (Gcd(FixEnc[i], FixMod[i]) != 1) { Console.WriteLine($"FATAL enc[{i}] not coprime"); return; }
                if (unchecked(FixDec[i] * FixEnc[i]) % FixMod[i] != 1) { Console.WriteLine($"FATAL dec[{i}] not inverse"); return; }
            }
            Console.WriteLine("KEY-CHECK modulus!=0, gcd(enc,mod)=1, dec*enc=1 mod mod : OK");

            // Multi-block stream mode: encrypt an 8-aligned buffer, decrypt it back.
            if (args.Length >= 3 && args[0] == "--stream")
            {
                byte[] src = FromHex(args[1]);
                int len = int.Parse(args[2]);
                byte[] ct = EncryptStream(src, len);
                Tuple<byte[], int> d = DecryptStream(ct);
                bool ok = d.Item2 == len && MemEqual(d.Item1, src, src.Length);
                Console.WriteLine($"STREAM plain={args[1]} len={len} cipher={ToHex(ct)} " +
                    $"dec={ToHex(d.Item1)} declen={d.Item2} status={(ok ? "PASS" : "FAIL")}");
                Environment.ExitCode = ok ? 0 : 1;
                return;
            }

            // Cross-language mode: decrypt an externally supplied 11-byte ciphertext hex.
            if (args.Length >= 2 && args[0] == "--decrypt")
            {
                byte[] ct = FromHex(args[1]);
                Tuple<byte[], int> d = Decrypt(ct);
                Console.WriteLine($"DECRYPT cipher={args[1]} plain={ToHex(d.Item1)} declen={d.Item2}");
                Environment.ExitCode = d.Item2 < 0 ? 1 : 0;
                return;
            }

            string vecPath = args.Length > 0 ? args[0] : "TestVectors/vectors.txt";
            if (!File.Exists(vecPath))
            {
                Console.WriteLine($"FATAL cannot open {vecPath}");
                Environment.ExitCode = 2;
                return;
            }

            var vectors = LoadVectors(vecPath);
            Console.WriteLine($"VECTORS loaded={vectors.Count} from {vecPath}");

            int pass = 0, fail = 0;
            string firstCipher = null;
            foreach (var v in vectors)
            {
                byte[] src = v.Plain;
                byte[] ct = Encrypt(src, v.Len);
                Tuple<byte[], int> dec = Decrypt(ct);

                bool ok = dec.Item2 == v.Len && MemEqual(dec.Item1, src, BlockSize);
                if (firstCipher == null) firstCipher = ToHex(ct);

                Console.WriteLine($"RESULT name={v.Name} plain={ToHex(src)} len={v.Len} " +
                    $"cipher={ToHex(ct)} dec={ToHex(dec.Item1)} declen={dec.Item2} " +
                    $"status={(ok ? "PASS" : "FAIL")}");
                if (ok) pass++; else fail++;
            }

            // corruption rejection
            if (firstCipher != null)
            {
                byte[] ct = FromHex(firstCipher);
                ct[5] ^= 0xFF;
                Tuple<byte[], int> dec = Decrypt(ct);
                bool rejected = dec.Item2 < 0;
                Console.WriteLine($"RESULT name=V1-CORRUPT cipher={ToHex(ct)} declen={dec.Item2} " +
                    $"status={(rejected ? "CHECKSUM-REJECTED" : "FAIL")}");
                if (rejected) pass++; else fail++;
            }

            Console.WriteLine($"SUMMARY pass={pass} fail={fail}");
            Environment.ExitCode = fail == 0 ? 0 : 1;
        }

        // ---- cipher ---------------------------------------------------------

        private static byte[] Encrypt(byte[] src, int len)
        {
            byte[] output = new byte[EncBlockSize];
            // single-block validation driver; mirror EncryptBlock for block 0
            EncryptBlock(output, src, len);
            return output;
        }

        private static Tuple<byte[], int> Decrypt(byte[] ct)
        {
            byte[] pt = new byte[BlockSize];
            int r = DecryptBlock(pt, ct);
            return Tuple.Create(pt, r);
        }

        private static byte[] EncryptStream(byte[] src, int len)
        {
            int blocks = (len + BlockSize - 1) / BlockSize;
            byte[] outBuf = new byte[blocks * EncBlockSize];
            for (int i = 0; i < blocks; ++i)
            {
                int n = Math.Min(BlockSize, len - BlockSize * i);
                byte[] block = new byte[BlockSize];
                Array.Copy(src, BlockSize * i, block, 0, BlockSize);
                byte[] enc = new byte[EncBlockSize];
                EncryptBlock(enc, block, n);
                Array.Copy(enc, 0, outBuf, EncBlockSize * i, EncBlockSize);
            }
            return outBuf;
        }

        private static Tuple<byte[], int> DecryptStream(byte[] ct)
        {
            int blocks = ct.Length / EncBlockSize;
            byte[] plain = new byte[blocks * BlockSize];
            int total = 0;
            for (int i = 0; i < blocks; ++i)
            {
                byte[] block = new byte[EncBlockSize];
                Array.Copy(ct, EncBlockSize * i, block, 0, EncBlockSize);
                byte[] pt = new byte[BlockSize];
                int r = DecryptBlock(pt, block);
                if (r < 0) return Tuple.Create(plain, -1);
                Array.Copy(pt, 0, plain, BlockSize * i, BlockSize);
                total += r;
            }
            return Tuple.Create(plain, total);
        }

        private static void EncryptBlock(byte[] target, byte[] src, int nSize)
        {
            uint[] buf = new uint[KeyCount];
            uint dwEncValue = 0;
            for (int i = 0; i < KeyCount; i++)
            {
                ushort s = (ushort)(src[2 * i] | (src[2 * i + 1] << 8));
                buf[i] = unchecked((uint)((FixXor[i] ^ s ^ dwEncValue) * FixEnc[i])) % FixMod[i];
                dwEncValue = buf[i] & 0xFFFF;
            }

            uint dwNext = buf[KeyCount - 1] & 0xFFFF;
            for (int i = KeyCount - 2; i >= 0; --i)
            {
                uint original = buf[i];
                buf[i] = buf[i] ^ FixXor[i] ^ dwNext;
                dwNext = original & 0xFFFF;
            }

    int iBitPos = 0;
            for (int i = 0; i < KeyCount; i++)
            {
                iBitPos = AddBits(target, iBitPos, DwordBytes(buf[i]), 0, 16);
                iBitPos = AddBits(target, iBitPos, DwordBytes(buf[i]), 22, 2);
            }

            byte cksum = 0xF8;
            for (int i = 0; i < BlockSize; i++) cksum ^= src[i];
            byte[] tail = DwordBytes(0);
            tail[1] = cksum;
            tail[0] = (byte)(cksum ^ (byte)nSize ^ 0x3D);
            AddBits(target, iBitPos, tail, 0, 16);
        }

        private static int DecryptBlock(byte[] target, byte[] src)
        {
            uint[] buf = new uint[KeyCount];
            int iBitPos = 0;
            for (int i = 0; i < KeyCount; i++)
            {
                byte[] d = new byte[4];
                AddBits(d, 0, src, iBitPos, 16); iBitPos += 16;
                AddBits(d, 22, src, iBitPos, 2); iBitPos += 2;
                buf[i] = Dword(d);
            }

            for (int i = KeyCount - 2; i >= 0; --i)
                buf[i] = buf[i] ^ FixXor[i] ^ (buf[i + 1] & 0xFFFF);

            uint prev = 0;
            for (int i = 0; i < KeyCount; i++)
            {
                uint w = unchecked(FixDec[i] * buf[i]) % FixMod[i];
                ushort word = (ushort)(w ^ FixXor[i] ^ prev);
                target[2 * i] = (byte)(word & 0xFF);
                target[2 * i + 1] = (byte)(word >> 8);
                prev = buf[i] & 0xFFFF;
            }

            byte[] tailBytes = new byte[4];
            AddBits(tailBytes, 0, src, iBitPos, 16);
            uint dwTail = Dword(tailBytes);
            byte storedCk = (byte)((dwTail >> 8) & 0xFF);
            byte size = (byte)(((dwTail >> 8) & 0xFF) ^ (dwTail & 0xFF) ^ 0x3D);

            byte cksum = 0xF8;
            for (int i = 0; i < BlockSize; i++) cksum ^= target[i];
            if (storedCk != cksum) return -1;
            return size;
        }

        // ---- bit helpers ----------------------------------------------------

        private static int AddBits(byte[] lpBuffer, int nNumBufferBits, byte[] lpBits, int nInitialBit, int nNumBits)
        {
            int nBufferSize = GetByteOfBit(nNumBits + nInitialBit - 1) - GetByteOfBit(nInitialBit) + 1;
            byte[] lpTemp = new byte[nBufferSize + 1];
            Array.Copy(lpBits, GetByteOfBit(nInitialBit), lpTemp, 0, nBufferSize);

            int nLastBitMod8 = (nNumBits + nInitialBit) % 8;
            if (nLastBitMod8 != 0) lpTemp[nBufferSize - 1] &= (byte)(0xFF << (8 - nLastBitMod8));

            int nShiftLeft = nInitialBit % 8;
            int nShiftRight = nNumBufferBits % 8;
            Shift(lpTemp, nBufferSize, -nShiftLeft);
            Shift(lpTemp, nBufferSize + 1, nShiftRight);

            int nNewBufferSize = nBufferSize + ((nShiftRight > nShiftLeft) ? 1 : 0);
            int t = GetByteOfBit(nNumBufferBits);
            for (int i = 0; i < nNewBufferSize; i++) lpBuffer[t + i] |= lpTemp[i];
            return nNumBufferBits + nNumBits;
        }

        private static void Shift(byte[] lpBuffer, int nByte, int nShift)
        {
            if (nShift == 0) return;
            if (nShift > 0)
            {
                int p = nByte - 1;
                for (int i = nByte - 1; i > 0; --i)
                {
                    lpBuffer[p] = (byte)(((lpBuffer[p - 1] << (8 - nShift)) | (lpBuffer[p] >> nShift)));
                    p--;
                }
                lpBuffer[0] = (byte)(lpBuffer[0] >> nShift);
            }
            else
            {
                nShift = -nShift;
                int p = 0;
                for (int i = 0; i < nByte - 1; ++i)
                {
                    lpBuffer[p] = (byte)(((lpBuffer[p + 1] >> (8 - nShift)) | (lpBuffer[p] << nShift)));
                    p++;
                }
                lpBuffer[nByte - 1] = (byte)(lpBuffer[nByte - 1] << nShift);
            }
        }

        private static int GetByteOfBit(int nBit) => nBit >> 3;

        // ---- small utils ----------------------------------------------------

        private static byte[] DwordBytes(uint v)
        {
            return new[] { (byte)(v & 0xFF), (byte)((v >> 8) & 0xFF), (byte)((v >> 16) & 0xFF), (byte)((v >> 24) & 0xFF) };
        }

        private static uint Dword(byte[] b)
        {
            return (uint)b[0] | ((uint)b[1] << 8) | ((uint)b[2] << 16) | ((uint)b[3] << 24);
        }

        private static uint Gcd(uint a, uint b)
        {
            while (b != 0) { uint t = a % b; a = b; b = t; }
            return a;
        }

        private static bool MemEqual(byte[] a, byte[] b, int n)
        {
            for (int i = 0; i < n; i++) if (a[i] != b[i]) return false;
            return true;
        }

        private static string ToHex(byte[] p)
        {
            var sb = new System.Text.StringBuilder();
            foreach (var b in p) sb.Append(b.ToString("X2"));
            return sb.ToString();
        }

        private static byte[] FromHex(string hex)
        {
            var b = new byte[hex.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(hex.Substring(2 * i, 2), 16);
            return b;
        }

        private static System.Collections.Generic.List<Vec> LoadVectors(string path)
        {
            var list = new System.Collections.Generic.List<Vec>();
            foreach (var line in File.ReadAllLines(path))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var parts = line.Split();
                var v = new Vec { Name = parts[0], Plain = FromHex(parts[1]), Len = int.Parse(parts[2]) };
                list.Add(v);
            }
            return list;
        }

        private sealed class Vec
        {
            public string Name; public byte[] Plain; public int Len;
        }
    }
}
