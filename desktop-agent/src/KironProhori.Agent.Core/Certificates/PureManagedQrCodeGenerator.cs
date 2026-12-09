using System;
using System.Collections.Generic;
using System.Text;

namespace KironProhori.Agent.Core.Certificates;

/// <summary>
/// Pure managed ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L, Versions 1..40).
/// Zero external libraries, zero network calls, strictly C# 12.0 / .NET 8.0 synchronous.
/// </summary>
public sealed class PureManagedQrCodeGenerator
{
    // Total data codewords per version (1..40) at Error Correction Level L (7%)
    private static readonly int[] DataCodewordsL =
    {
        0,
        19, 34, 55, 80, 108, 136, 156, 194, 232, 274,
        324, 370, 428, 461, 523, 589, 647, 721, 795, 861,
        932, 1006, 1094, 1174, 1276, 1370, 1468, 1531, 1631, 1735,
        1843, 1955, 2071, 2191, 2306, 2434, 2566, 2702, 2812, 2956
    };

    // EC codewords per block at Level L for versions 1..40
    private static readonly int[] EcCodewordsPerBlockL =
    {
        0,
        7, 10, 15, 20, 26, 18, 20, 24, 30, 18,
        20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
        28, 28, 30, 30, 26, 28, 30, 30, 30, 30,
        30, 30, 30, 30, 30, 30, 30, 30, 30, 30
    };

    // Number of EC blocks at Level L for versions 1..40
    private static readonly int[] NumBlocksL =
    {
        0,
        1, 1, 1, 1, 1, 2, 2, 2, 2, 4,
        4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
        8, 9, 9, 10, 12, 12, 12, 13, 14, 15,
        16, 17, 18, 19, 19, 20, 21, 22, 24, 25
    };

    private static readonly int[][] AlignmentPatternCoords =
    {
        Array.Empty<int>(),
        Array.Empty<int>(),
        new[] { 6, 18 },
        new[] { 6, 22 },
        new[] { 6, 26 },
        new[] { 6, 30 },
        new[] { 6, 34 },
        new[] { 6, 22, 38 },
        new[] { 6, 24, 42 },
        new[] { 6, 26, 46 },
        new[] { 6, 28, 50 },
        new[] { 6, 30, 54 },
        new[] { 6, 32, 58 },
        new[] { 6, 34, 62 },
        new[] { 6, 26, 46, 66 },
        new[] { 6, 26, 48, 70 },
        new[] { 6, 26, 50, 74 },
        new[] { 6, 30, 54, 78 },
        new[] { 6, 30, 56, 82 },
        new[] { 6, 30, 58, 86 },
        new[] { 6, 34, 62, 90 },
        new[] { 6, 28, 50, 72, 94 },
        new[] { 6, 26, 50, 74, 98 },
        new[] { 6, 30, 54, 78, 102 },
        new[] { 6, 28, 54, 80, 106 },
        new[] { 6, 32, 58, 84, 110 },
        new[] { 6, 30, 58, 86, 114 },
        new[] { 6, 34, 62, 90, 118 },
        new[] { 6, 26, 50, 74, 98, 122 },
        new[] { 6, 30, 54, 78, 102, 126 },
        new[] { 6, 26, 52, 78, 104, 130 },
        new[] { 6, 30, 56, 82, 108, 134 },
        new[] { 6, 34, 60, 86, 112, 138 },
        new[] { 6, 30, 58, 86, 114, 142 },
        new[] { 6, 34, 62, 90, 118, 146 },
        new[] { 6, 30, 54, 78, 102, 126, 150 },
        new[] { 6, 24, 50, 76, 102, 128, 154 },
        new[] { 6, 28, 54, 80, 106, 132, 158 },
        new[] { 6, 32, 58, 84, 110, 136, 162 },
        new[] { 6, 26, 54, 82, 110, 138, 166 },
        new[] { 6, 30, 58, 86, 114, 142, 170 }
    };

    // Format info bits for ECC Level L (format indicator 01) across masks 0..7
    private static readonly int[] FormatBitsL =
    {
        0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976
    };

    private static readonly byte[] GfExp = new byte[512];
    private static readonly byte[] GfLog = new byte[256];

    static PureManagedQrCodeGenerator()
    {
        int x = 1;
        for (int i = 0; i < 255; i++)
        {
            GfExp[i] = (byte)x;
            GfLog[x] = (byte)i;
            x <<= 1;
            if ((x & 0x100) != 0)
            {
                x ^= 0x11D;
            }
        }
        for (int i = 255; i < 512; i++)
        {
            GfExp[i] = GfExp[i - 255];
        }
    }

    public sealed record QrMatrixResult(int Version, int Size, bool[,] Modules);

    public static QrMatrixResult EncodeText(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            throw new ArgumentException("QR text payload cannot be empty.", nameof(text));
        }

        byte[] utf8 = Encoding.UTF8.GetBytes(text);
        int version = SelectVersionForBytePayload(utf8.Length);
        int size = version * 4 + 17;

        byte[] dataCodewords = BuildDataCodewords(utf8, version);
        byte[] finalCodewords = BuildInterleavedCodewordsWithEcc(dataCodewords, version);

        bool[,] isFunction = new bool[size, size];
        bool[,] baseModules = new bool[size, size];

        DrawFunctionPatterns(baseModules, isFunction, version, size);
        PlaceCodewords(baseModules, isFunction, finalCodewords, size);

        int bestMask = 0;
        int bestPenalty = int.MaxValue;
        bool[,] bestModules = baseModules;

        for (int mask = 0; mask < 8; mask++)
        {
            bool[,] candidate = CloneMatrix(baseModules, size);
            ApplyMask(candidate, isFunction, mask, size);
            DrawFormatBits(candidate, FormatBitsL[mask], size);
            if (version >= 7)
            {
                DrawVersionBits(candidate, version, size);
            }

            int penalty = ComputePenaltyScore(candidate, size);
            if (penalty < bestPenalty)
            {
                bestPenalty = penalty;
                bestMask = mask;
                bestModules = candidate;
            }
        }

        _ = bestMask;
        return new QrMatrixResult(version, size, bestModules);
    }

    private static int SelectVersionForBytePayload(int byteLen)
    {
        for (int v = 1; v <= 40; v++)
        {
            int countBits = v <= 9 ? 8 : 16;
            int headerBits = 4 + countBits;
            int capacityBits = DataCodewordsL[v] * 8;
            if (headerBits + byteLen * 8 <= capacityBits)
            {
                return v;
            }
        }

        throw new ArgumentException("Payload exceeds QR Code Version 40 capacity.", nameof(byteLen));
    }

    private static byte[] BuildDataCodewords(byte[] payload, int version)
    {
        int totalDataCodewords = DataCodewordsL[version];
        int totalBits = totalDataCodewords * 8;
        var bits = new List<int>(totalBits);

        // Byte mode indicator (0100)
        AppendBits(bits, 0b0100, 4);
        int charCountBits = version <= 9 ? 8 : 16;
        AppendBits(bits, payload.Length, charCountBits);

        for (int i = 0; i < payload.Length; i++)
        {
            AppendBits(bits, payload[i], 8);
        }

        // Terminator up to 4 zero bits
        int terminatorLen = Math.Min(4, totalBits - bits.Count);
        AppendBits(bits, 0, terminatorLen);

        // Pad to byte boundary
        while (bits.Count % 8 != 0)
        {
            bits.Add(0);
        }

        var result = new byte[totalDataCodewords];
        int idx = 0;
        for (int i = 0; i < bits.Count; i += 8)
        {
            int b = 0;
            for (int j = 0; j < 8; j++)
            {
                b = (b << 1) | bits[i + j];
            }
            result[idx++] = (byte)b;
        }

        // Alternating pad bytes 0xEC, 0x11
        byte padByte = 0xEC;
        while (idx < totalDataCodewords)
        {
            result[idx++] = padByte;
            padByte = padByte == 0xEC ? (byte)0x11 : (byte)0xEC;
        }

        return result;
    }

    private static void AppendBits(List<int> bits, int value, int bitCount)
    {
        for (int i = bitCount - 1; i >= 0; i--)
        {
            bits.Add((value >> i) & 1);
        }
    }

    private static byte[] BuildInterleavedCodewordsWithEcc(byte[] data, int version)
    {
        int numBlocks = NumBlocksL[version];
        int ecLen = EcCodewordsPerBlockL[version];
        int totalData = DataCodewordsL[version];
        int shortBlockLen = totalData / numBlocks;
        int numLongBlocks = totalData % numBlocks;
        int numShortBlocks = numBlocks - numLongBlocks;

        var dataBlocks = new byte[numBlocks][];
        var eccBlocks = new byte[numBlocks][];
        byte[] genPoly = BuildReedSolomonGenerator(ecLen);

        int offset = 0;
        for (int b = 0; b < numBlocks; b++)
        {
            int len = b < numShortBlocks ? shortBlockLen : shortBlockLen + 1;
            var block = new byte[len];
            Array.Copy(data, offset, block, 0, len);
            offset += len;
            dataBlocks[b] = block;
            eccBlocks[b] = ComputeReedSolomonRemainder(block, genPoly, ecLen);
        }

        var output = new List<byte>(totalData + numBlocks * ecLen);
        int maxDataLen = shortBlockLen + (numLongBlocks > 0 ? 1 : 0);
        for (int i = 0; i < maxDataLen; i++)
        {
            for (int b = 0; b < numBlocks; b++)
            {
                if (i < dataBlocks[b].Length)
                {
                    output.Add(dataBlocks[b][i]);
                }
            }
        }
        for (int i = 0; i < ecLen; i++)
        {
            for (int b = 0; b < numBlocks; b++)
            {
                output.Add(eccBlocks[b][i]);
            }
        }

        return output.ToArray();
    }

    private static byte[] BuildReedSolomonGenerator(int degree)
    {
        byte[] poly = new byte[] { 1 };
        for (int i = 0; i < degree; i++)
        {
            byte[] next = new byte[poly.Length + 1];
            byte root = GfExp[i];
            for (int j = 0; j < poly.Length; j++)
            {
                next[j] ^= poly[j];
                next[j + 1] ^= GfMultiply(poly[j], root);
            }
            poly = next;
        }
        return poly;
    }

    private static byte[] ComputeReedSolomonRemainder(byte[] data, byte[] genPoly, int ecLen)
    {
        var remainder = new byte[ecLen];
        for (int i = 0; i < data.Length; i++)
        {
            byte factor = (byte)(data[i] ^ remainder[0]);
            Array.Copy(remainder, 1, remainder, 0, ecLen - 1);
            remainder[ecLen - 1] = 0;
            if (factor != 0)
            {
                for (int j = 0; j < ecLen; j++)
                {
                    remainder[j] ^= GfMultiply(genPoly[j + 1], factor);
                }
            }
        }
        return remainder;
    }

    private static byte GfMultiply(byte a, byte b)
    {
        if (a == 0 || b == 0) return 0;
        return GfExp[GfLog[a] + GfLog[b]];
    }

    private static void DrawFunctionPatterns(bool[,] modules, bool[,] isFunction, int version, int size)
    {
        // Timing patterns
        for (int i = 0; i < size; i++)
        {
            SetFunctionModule(modules, isFunction, 6, i, i % 2 == 0);
            SetFunctionModule(modules, isFunction, i, 6, i % 2 == 0);
        }

        // Finder patterns + separators
        DrawFinderPattern(modules, isFunction, 3, 3, size);
        DrawFinderPattern(modules, isFunction, size - 4, 3, size);
        DrawFinderPattern(modules, isFunction, 3, size - 4, size);

        // Alignment patterns
        int[] align = AlignmentPatternCoords[version];
        for (int i = 0; i < align.Length; i++)
        {
            for (int j = 0; j < align.Length; j++)
            {
                int cx = align[i];
                int cy = align[j];
                bool nearTopLeft = cx <= 8 && cy <= 8;
                bool nearTopRight = cx >= size - 9 && cy <= 8;
                bool nearBottomLeft = cx <= 8 && cy >= size - 9;
                if (nearTopLeft || nearTopRight || nearBottomLeft) continue;
                DrawAlignmentPattern(modules, isFunction, cx, cy);
            }
        }

        // Reserve format info areas + dark module
        for (int i = 0; i <= 8; i++)
        {
            if (i != 6)
            {
                SetFunctionModule(modules, isFunction, 8, i, false);
                SetFunctionModule(modules, isFunction, i, 8, false);
            }
        }
        for (int i = size - 8; i < size; i++)
        {
            SetFunctionModule(modules, isFunction, 8, i, false);
            SetFunctionModule(modules, isFunction, i, 8, false);
        }
        SetFunctionModule(modules, isFunction, 8, size - 8, true);

        // Reserve version info areas for version >= 7
        if (version >= 7)
        {
            for (int i = 0; i < 6; i++)
            {
                for (int j = 0; j < 3; j++)
                {
                    SetFunctionModule(modules, isFunction, size - 11 + j, i, false);
                    SetFunctionModule(modules, isFunction, i, size - 11 + j, false);
                }
            }
        }
    }

    private static void DrawFinderPattern(bool[,] modules, bool[,] isFunction, int cx, int cy, int size)
    {
        for (int dy = -4; dy <= 4; dy++)
        {
            for (int dx = -4; dx <= 4; dx++)
            {
                int x = cx + dx;
                int y = cy + dy;
                if (x < 0 || x >= size || y < 0 || y >= size) continue;
                int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                bool isDark = dist != 2 && dist != 4;
                SetFunctionModule(modules, isFunction, x, y, isDark);
            }
        }
    }

    private static void DrawAlignmentPattern(bool[,] modules, bool[,] isFunction, int cx, int cy)
    {
        for (int dy = -2; dy <= 2; dy++)
        {
            for (int dx = -2; dx <= 2; dx++)
            {
                int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                SetFunctionModule(modules, isFunction, cx + dx, cy + dy, dist != 1);
            }
        }
    }

    private static void SetFunctionModule(bool[,] modules, bool[,] isFunction, int x, int y, bool dark)
    {
        modules[y, x] = dark;
        isFunction[y, x] = true;
    }

    private static void PlaceCodewords(bool[,] modules, bool[,] isFunction, byte[] data, int size)
    {
        int bitIdx = 0;
        int totalBits = data.Length * 8;
        bool upward = true;

        for (int right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6) right = 5;

            for (int vert = 0; vert < size; vert++)
            {
                int y = upward ? size - 1 - vert : vert;
                for (int j = 0; j < 2; j++)
                {
                    int x = right - j;
                    if (isFunction[y, x]) continue;

                    bool dark = false;
                    if (bitIdx < totalBits)
                    {
                        dark = ((data[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1) != 0;
                        bitIdx++;
                    }
                    modules[y, x] = dark;
                }
            }

            upward = !upward;
        }
    }

    private static void ApplyMask(bool[,] modules, bool[,] isFunction, int mask, int size)
    {
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x < size; x++)
            {
                if (isFunction[y, x]) continue;
                bool invert = mask switch
                {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => ((y / 2) + (x / 3)) % 2 == 0,
                    5 => (x * y) % 2 + (x * y) % 3 == 0,
                    6 => (((x * y) % 2) + ((x * y) % 3)) % 2 == 0,
                    7 => (((x + y) % 2) + ((x * y) % 3)) % 2 == 0,
                    _ => false
                };
                if (invert)
                {
                    modules[y, x] = !modules[y, x];
                }
            }
        }
    }

    private static void DrawFormatBits(bool[,] modules, int bits, int size)
    {
        for (int i = 0; i <= 5; i++)
            modules[i, 8] = ((bits >> i) & 1) != 0;
        modules[7, 8] = ((bits >> 6) & 1) != 0;
        modules[8, 8] = ((bits >> 7) & 1) != 0;
        modules[8, 7] = ((bits >> 8) & 1) != 0;
        for (int i = 9; i < 15; i++)
            modules[8, 14 - i] = ((bits >> i) & 1) != 0;

        for (int i = 0; i < 8; i++)
            modules[8, size - 1 - i] = ((bits >> i) & 1) != 0;
        for (int i = 8; i < 15; i++)
            modules[size - 15 + i, 8] = ((bits >> i) & 1) != 0;
        modules[size - 8, 8] = true;
    }

    private static void DrawVersionBits(bool[,] modules, int version, int size)
    {
        int rem = version;
        for (int i = 0; i < 12; i++)
        {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        }
        int bits = (version << 12) | rem;

        for (int i = 0; i < 18; i++)
        {
            bool dark = ((bits >> i) & 1) != 0;
            int a = size - 11 + (i % 3);
            int b = i / 3;
            modules[b, a] = dark;
            modules[a, b] = dark;
        }
    }

    private static bool[,] CloneMatrix(bool[,] src, int size)
    {
        var copy = new bool[size, size];
        Array.Copy(src, copy, src.Length);
        return copy;
    }

    private static int ComputePenaltyScore(bool[,] modules, int size)
    {
        int penalty = 0;

        // Adjacent modules in row/column
        for (int y = 0; y < size; y++)
        {
            int runLen = 1;
            for (int x = 1; x < size; x++)
            {
                if (modules[y, x] == modules[y, x - 1])
                {
                    runLen++;
                    if (runLen == 5) penalty += 3;
                    else if (runLen > 5) penalty += 1;
                }
                else
                {
                    runLen = 1;
                }
            }
        }

        for (int x = 0; x < size; x++)
        {
            int runLen = 1;
            for (int y = 1; y < size; y++)
            {
                if (modules[y, x] == modules[y - 1, x])
                {
                    runLen++;
                    if (runLen == 5) penalty += 3;
                    else if (runLen > 5) penalty += 1;
                }
                else
                {
                    runLen = 1;
                }
            }
        }

        // 2x2 same-color blocks
        for (int y = 0; y < size - 1; y++)
        {
            for (int x = 0; x < size - 1; x++)
            {
                bool c = modules[y, x];
                if (c == modules[y, x + 1] && c == modules[y + 1, x] && c == modules[y + 1, x + 1])
                {
                    penalty += 3;
                }
            }
        }

        return penalty;
    }
}
