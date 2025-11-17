using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using ProcessMemoryDataFinder.Misc;

namespace ProcessMemoryDataFinder.API
{
#if !NET8_0_OR_GREATER
    //Slightly modified (by Milkitic) signature scanner (reduce GC)
    //Slightly modified (by Piotrekol) signature scanner (added ability of scanning memory without need of mask usage)
    //
    //Original changelog and credits follow:
    //
    // sigScan C# Implementation - Written by atom0s [aka Wiccaan]
    // Class Version: 2.0.0
    //
    // [ CHANGE LOG ] -------------------------------------------------------------------------
    //
    //      2.0.0
    //          - Updated to no longer require unsafe or fixed code.
    //          - Removed unneeded methods and code.
    //
    //      1.0.0
    //          - First version written and release.
    //
    // [ CREDITS ] ----------------------------------------------------------------------------
    //
    // sigScan is based on the FindPattern code written by
    // dom1n1k and Patrick at GameDeception.net
    //
    // Full credit to them for the purpose of this code. I, atom0s, simply
    // take credit for converting it to C#.
    internal class SigScan
    {
        /// <summary>
        /// ReadProcessMemory
        /// 
        ///     API import definition for ReadProcessMemory.
        /// </summary>
        /// <param name="hProcess">Handle to the process we want to read from.</param>
        /// <param name="lpBaseAddress">The base address to start reading from.</param>
        /// <param name="lpBuffer">The return buffer to write the read data to.</param>
        /// <param name="dwSize">The size of data we wish to read.</param>
        /// <param name="lpNumberOfBytesRead">The number of bytes successfully read.</param>
        /// <returns></returns>
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ReadProcessMemory(
            IntPtr hProcess,
            IntPtr lpBaseAddress,
            [Out] byte[] lpBuffer,
            int dwSize,
            out int lpNumberOfBytesRead
            );

        /// <summary>
        /// m_vDumpedRegion
        /// 
        ///     The memory dumped from the external process.
        /// </summary>
        private byte[] m_vDumpedRegion;

        private bool m_vDumpedRegionInitialized = false;
        /// <summary>
        /// m_vProcess
        /// 
        ///     The process we want to read the memory of.
        /// </summary>
        private Process m_vProcess;

        /// <summary>
        /// m_vAddress
        /// 
        ///     The starting address we want to begin reading at.
        /// </summary>
        private IntPtr m_vAddress;

        /// <summary>
        /// m_vSize
        /// 
        ///     The number of bytes we wish to read from the process.
        /// </summary>
        private Int32 m_vSize;

        private List<Sig> m_SigQueue;


        #region "sigScan Class Construction"
        /// <summary>
        /// SigScan
        /// 
        ///     Main class constructor that uses no params. 
        ///     Simply initializes the class properties and 
        ///     expects the user to set them later.
        /// </summary>
        public SigScan()
        {
            m_vProcess = null;
            m_vAddress = IntPtr.Zero;
            m_vSize = 0;
            m_vDumpedRegion = null;
            m_SigQueue = new List<Sig>();
        }
        /// <summary>
        /// SigScan
        /// 
        ///     Overloaded class constructor that sets the class
        ///     properties during construction.
        /// </summary>
        /// <param name="proc">The process to dump the memory from.</param>
        /// <param name="addr">The started address to begin the dump.</param>
        /// <param name="size">The size of the dump.</param>
        public SigScan(Process proc, IntPtr addr, int size)
        {
            m_vProcess = proc;
            m_vAddress = addr;
            m_vSize = size;
            m_SigQueue = new List<Sig>();
        }
        #endregion

        #region "sigScan Class Private Methods"

        /// <summary>
        /// DumpMemory
        /// 
        ///     Internal memory dump function that uses the set class
        ///     properties to dump a memory region.
        /// </summary>
        /// <returns>Boolean based on RPM results and valid properties.</returns>
        private bool DumpMemory()
        {
            try
            {
                // Checks to ensure we have valid data.
                if (m_vProcess == null)
                    return false;
                if (m_vProcess.SafeHasExited())
                    return false;
                if (m_vAddress == IntPtr.Zero)
                    return false;
                if (m_vSize == 0)
                    return false;

                // Create the region space to dump into.
                CreateRegionBuffer();

                bool bReturn = false;
                int nBytesRead = 0;

                // Dump the memory.
                bReturn = ReadProcessMemory(
                    m_vProcess.Handle, m_vAddress, m_vDumpedRegion, m_vSize, out nBytesRead
                    );

                // Validation checks.
                if (bReturn == false || nBytesRead != m_vSize)
                    return false;
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private void CreateRegionBuffer()
        {
            if (m_vDumpedRegion == null)
            {
                m_vDumpedRegion = new byte[m_vSize];
            }
            else if (m_vDumpedRegion.Length < m_vSize)
            {
                m_vDumpedRegion = new byte[m_vSize];
            }

            m_vDumpedRegionInitialized = true;
        }

        /// <summary>
        /// MaskCheck
        /// 
        ///     Compares the current pattern byte to the current memory dump
        ///     byte to check for a match. Uses wildcards to skip bytes that
        ///     are deemed unneeded in the compares.
        /// </summary>
        /// <param name="nOffset">Offset in the dump to start at.</param>
        /// <param name="btPattern">Pattern to scan for.</param>
        /// <param name="strMask">Mask to compare against.</param>
        /// <returns>Boolean depending on if the pattern was found.</returns>
        private bool MaskCheck(int nOffset, byte[] btPattern, string strMask)
        {
            // Loop the pattern and compare to the mask and dump.
            for (int x = 0; x < btPattern.Length; x++)
            {
                // If the mask char is a wildcard, just continue.
                if (strMask[x] == '?')
                    continue;

                // If the mask char is not a wildcard, ensure a match is made in the pattern.
                if ((strMask[x] == 'x') && (btPattern[x] != m_vDumpedRegion[nOffset + x]))
                    return false;
            }

            // The loop was successful so we found the pattern.
            return true;
        }
        #endregion

        #region "sigScan Class Public Methods"
        /// <summary>
        /// FindPattern
        /// 
        ///     Attempts to locate the given pattern inside the dumped memory region
        ///     compared against the given mask. If the pattern is found, the offset
        ///     is added to the located address and returned to the user.
        /// </summary>
        /// <param name="btPattern">Byte pattern to look for in the dumped region.</param>
        /// <param name="strMask">The mask string to compare against.</param>
        /// <param name="nOffset">The offset added to the result address.</param>
        /// <returns>IntPtr - zero if not found, address if found.</returns>
        public IntPtr FindPattern(byte[] btPattern, string strMask, int nOffset)
        {
            try
            {
                // Dump the memory region if we have not dumped it yet.
                if (!m_vDumpedRegionInitialized)
                {
                    if (!DumpMemory())
                        return IntPtr.Zero;
                }

                // Ensure the mask and pattern lengths match.
                if (strMask.Length != btPattern.Length)
                    return IntPtr.Zero;

                // Loop the region and look for the pattern.
                for (int x = 0; x < m_vSize; x++)
                {
                    if (MaskCheck(x, btPattern, strMask))
                    {
                        // The pattern was found, return it.
                        return m_vAddress + (x + nOffset);
                    }
                }

                // Pattern was not found.
                return IntPtr.Zero;
            }
            catch (Exception)
            {
                return IntPtr.Zero;
            }
        }

        /// <summary>
        /// FindPattern
        /// 
        ///     Attempts to locate all the patterns in SigQueue inside the dumped
        ///     memory region compared against the given mask. If the pattern is
        ///     found, the offset is added to the located address and the Sig's
        ///     Address will be set.
        /// </summary>
        public void FindPattern()
        {
            try
            {
                // Dump the memory region if we have not dumped it yet.
                if (!m_vDumpedRegionInitialized)
                {
                    if (!DumpMemory())
                        return;
                }

                // Ensure the mask and pattern lengths match.
                foreach (var sig in SigQueue)
                {
                    if (sig.Mask.Length != sig.Pattern.Length)
                        return;
                }


                // Loop the region and look for the patterns.
                for (int x = 0; x < m_vSize; x++)
                {
                    foreach (var sig in m_SigQueue)
                    {
                        if (MaskCheck(x, sig.Pattern, sig.Mask))
                        {
                            // The pattern was found, set it.
                            sig.Address = m_vAddress + (x + sig.Offset);
                        }
                    }
                }

            }
            catch (Exception)
            {
            }
        }

        /// <summary>
        /// ResetRegion
        /// 
        ///     Resets the memory dump array to nothing to allow
        ///     the class to redump the memory.
        /// </summary>
        public void ResetRegion()
        {
            m_vDumpedRegionInitialized = false;
        }
        #endregion

        #region "sigScan Class Properties"
        public Process Process
        {
            get { return m_vProcess; }
            set { m_vProcess = value; }
        }
        public IntPtr Address
        {
            get { return m_vAddress; }
            set { m_vAddress = value; }
        }
        public Int32 Size
        {
            get { return m_vSize; }
            set { m_vSize = value; }
        }
        public List<Sig> SigQueue
        {
            get { return m_SigQueue; }
            set { m_SigQueue = value; }
        }
        #endregion
        /// <summary>
        /// Faster FindPattern implementation that doesn't use mask<para/>
        /// Instead of 4~5s scans with mask this can do same byte length scan in about half a second
        /// </summary>
        public IntPtr FindPattern(byte[] patternBytes, int nOffset)
        {
            // Dump the memory region if we have not dumped it yet.
            if (!m_vDumpedRegionInitialized)
            {
                if (!DumpMemory())
                    return IntPtr.Zero;
            }
            var result = Scan(m_vDumpedRegion, m_vSize, patternBytes);
            if (result == -1)
                return IntPtr.Zero;

            return m_vAddress + (nOffset + result);
        }

        private static int Scan(byte[] sIn, int sInLen, byte[] sFor)
        {
            if (sIn == null)
            {
                return -1;
            }

            int[] sBytes = new int[256];
            int end = sFor.Length - 1;
            for (int i = 0; i < 256; i++)
            {
                sBytes[i] = sFor.Length;
            }

            for (int i = 0; i < end; i++)
            {
                sBytes[sFor[i]] = end - i;
            }

            int pool = 0;
            while (pool <= sInLen - sFor.Length)
            {
                for (int i = end; (sIn[pool + i] == sFor[i]); i--)
                {
                    if (i == 0)
                    {
                        return pool;
                    }
                }

                pool += sBytes[sIn[pool + end]];
            }
            return -1;
        }
    }
#else
    using System.Buffers;
    using System.Runtime.CompilerServices;
    using System.Runtime.Intrinsics;
    using System.Runtime.Intrinsics.X86;

    internal partial class SigScan : IDisposable
    {
        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool ReadProcessMemory(
            IntPtr hProcess,
            IntPtr lpBaseAddress,
            [Out] byte[] lpBuffer,
            int dwSize,
            out int lpNumberOfBytesRead
        );

        private byte[] m_vDumpedRegion;
        private bool m_vDumpedRegionInitialized = false;
        private Process m_vProcess;
        private IntPtr m_vAddress;
        private int m_vSize;
        private List<Sig> m_SigQueue;
        private readonly object m_lockObject = new object();
        private bool m_disposed = false;
        private bool m_useArrayPool = false;

        // 分块扫描配置
        private const int CHUNK_SIZE = 4 * 1024 * 1024; // 4MB chunks
        private const int LOH_THRESHOLD = 85000;

        #region "构造函数"

        public SigScan()
        {
            m_vProcess = null;
            m_vAddress = IntPtr.Zero;
            m_vSize = 0;
            m_vDumpedRegion = null;
            m_SigQueue = new List<Sig>();
        }

        public SigScan(Process proc, IntPtr addr, int size, bool useArrayPool = false)
        {
            m_vProcess = proc;
            m_vAddress = addr;
            m_vSize = size;
            m_SigQueue = new List<Sig>();
            m_useArrayPool = useArrayPool && size >= LOH_THRESHOLD;
        }

        #endregion

        #region "内存管理"

        private bool DumpMemory()
        {
            lock (m_lockObject)
            {
                try
                {
                    if (m_vProcess == null || m_vProcess.SafeHasExited())
                        return false;
                    if (m_vAddress == IntPtr.Zero || m_vSize == 0)
                        return false;

                    CreateRegionBuffer();

                    bool bReturn = ReadProcessMemory(
                        m_vProcess.Handle, m_vAddress, m_vDumpedRegion, m_vSize, out int nBytesRead
                    );

                    if (!bReturn || nBytesRead != m_vSize)
                        return false;

                    m_vDumpedRegionInitialized = true;
                    return true;
                }
                catch
                {
                    return false;
                }
            }
        }

        private void CreateRegionBuffer()
        {
            if (m_vDumpedRegion != null && m_vDumpedRegion.Length >= m_vSize)
                return;

            // 清理旧缓冲区
            if (m_vDumpedRegion != null && m_useArrayPool)
            {
                ArrayPool<byte>.Shared.Return(m_vDumpedRegion);
            }

            // 分配新缓冲区
            if (m_useArrayPool)
            {
                m_vDumpedRegion = ArrayPool<byte>.Shared.Rent(m_vSize);
            }
            else
            {
                m_vDumpedRegion = new byte[m_vSize];
            }
        }

        #endregion

        #region "Unsafe 核心优化 - 移除边界检查"

        /// <summary>
        /// 使用 unsafe 指针的高性能 MaskCheck
        /// 避免数组边界检查和字符串索引开销
        /// </summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private unsafe bool MaskCheckUnsafe(int offset, byte[] pattern, byte[] mask)
        {
            int patternLength = pattern.Length;

            if (offset + patternLength > m_vSize)
                return false;

            fixed (byte* pDumped = &m_vDumpedRegion[offset])
            fixed (byte* pPattern = pattern)
            fixed (byte* pMask = mask)
            {
                for (int i = 0; i < patternLength; i++)
                {
                    // 0 = 通配符, 1 = 必须匹配
                    if (pMask[i] != 0 && pDumped[i] != pPattern[i])
                        return false;
                }
            }

            return true;
        }

        /// <summary>
        /// 预处理 mask 字符串为 byte[]，避免运行时字符串操作
        /// '?' -> 0, 'x' -> 1
        /// </summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static byte[] PreprocessMask(string strMask)
        {
            byte[] mask = new byte[strMask.Length];
            for (int i = 0; i < strMask.Length; i++)
            {
                mask[i] = (byte)(strMask[i] == '?' ? 0 : 1);
            }

            return mask;
        }

        #endregion

        #region "SIMD 加速搜索 (AVX2/SSE4)"

        /// <summary>
        /// 使用 SIMD 加速的模式搜索 (适用于无通配符或少量通配符的场景)
        /// </summary>
        private unsafe IntPtr FindPatternSIMD(byte[] pattern, byte[] mask, int offset)
        {
            if (!m_vDumpedRegionInitialized && !DumpMemory())
                return IntPtr.Zero;

            int scanLength = m_vSize - pattern.Length;
            if (scanLength <= 0)
                return IntPtr.Zero;

            // 查找第一个非通配符字节作为锚点
            int anchorIndex = -1;

            // 优化锚点选择：避免 0x00/0xFF
            for (int i = 0; i < mask.Length; i++)
            {
                if (mask[i] != 0 && pattern[i] != 0x00 && pattern[i] != 0xFF)
                {
                    anchorIndex = i;
                    break;
                }
            }

            // 如果没找到好锚点，退化回第一个有效字节
            for (int i = 0; i < mask.Length; i++)
            {
                if (mask[i] != 0)
                {
                    anchorIndex = i;
                    break;
                }
            }

            if (anchorIndex == -1)
                return IntPtr.Zero; // 全是通配符

            byte anchorByte = pattern[anchorIndex];

            fixed (byte* pData = m_vDumpedRegion)
            {
                byte* pEnd = pData + scanLength;
                byte* pCurrent = pData;

                // 使用 SIMD 快速定位锚点字节
                if (Avx2.IsSupported)
                {
                    Vector256<byte> vAnchor = Vector256.Create(anchorByte);

                    while (pCurrent + 32 <= pEnd)
                    {
                        Vector256<byte> vData = Avx2.LoadVector256(pCurrent + anchorIndex);
                        Vector256<byte> vCmp = Avx2.CompareEqual(vData, vAnchor);
                        int matchMask = Avx2.MoveMask(vCmp);

                        if (matchMask != 0)
                        {
                            // 找到潜在匹配，逐个验证
                            for (int i = 0; i < 32; i++)
                            {
                                if ((matchMask & (1 << i)) != 0)
                                {
                                    int pos = (int)(pCurrent - pData) + i;
                                    if (MaskCheckUnsafe(pos, pattern, mask))
                                    {
                                        return m_vAddress + (pos + offset);
                                    }
                                }
                            }
                        }

                        pCurrent += 32;
                    }
                }
                else if (Sse2.IsSupported)
                {
                    Vector128<byte> vAnchor = Vector128.Create(anchorByte);

                    while (pCurrent + 16 <= pEnd)
                    {
                        Vector128<byte> vData = Sse2.LoadVector128(pCurrent + anchorIndex);
                        Vector128<byte> vCmp = Sse2.CompareEqual(vData, vAnchor);
                        int matchMask = Sse2.MoveMask(vCmp);

                        if (matchMask != 0)
                        {
                            for (int i = 0; i < 16; i++)
                            {
                                if ((matchMask & (1 << i)) != 0)
                                {
                                    int pos = (int)(pCurrent - pData) + i;
                                    if (MaskCheckUnsafe(pos, pattern, mask))
                                    {
                                        return m_vAddress + (pos + offset);
                                    }
                                }
                            }
                        }

                        pCurrent += 16;
                    }
                }

                // 处理剩余字节 (标量扫描)
                while (pCurrent <= pEnd)
                {
                    int pos = (int)(pCurrent - pData);
                    if (pCurrent[anchorIndex] == anchorByte && MaskCheckUnsafe(pos, pattern, mask))
                    {
                        return m_vAddress + (pos + offset);
                    }

                    pCurrent++;
                }
            }

            return IntPtr.Zero;
        }

        #endregion

        #region "优化的 Boyer-Moore-Horspool (无通配符)"

        [MethodImpl(MethodImplOptions.AggressiveOptimization)]
        private unsafe int BoyerMooreHorspoolUnsafe(byte[] pattern)
        {
            if (pattern == null || pattern.Length == 0 || pattern.Length > m_vSize)
                return -1;

            int patternLen = pattern.Length;
            int* badCharTable = stackalloc int[256];

            // 初始化坏字符表
            for (int i = 0; i < 256; i++)
                badCharTable[i] = patternLen;

            for (int i = 0; i < patternLen - 1; i++)
                badCharTable[pattern[i]] = patternLen - 1 - i;

            fixed (byte* pData = m_vDumpedRegion)
            fixed (byte* pPattern = pattern)
            {
                byte* pEnd = pData + m_vSize - patternLen;
                byte* pCurrent = pData;

                while (pCurrent <= pEnd)
                {
                    int i = patternLen - 1;

                    // 从后向前匹配
                    while (i >= 0 && pCurrent[i] == pPattern[i])
                        i--;

                    if (i < 0)
                        return (int)(pCurrent - pData); // 找到匹配

                    pCurrent += badCharTable[pCurrent[patternLen - 1]];
                }
            }

            return -1;
        }

        #endregion

        #region "公共接口"

        /// <summary>
        /// 优化的带 Mask 搜索 (推荐使用 SIMD 版本)
        /// </summary>
        public IntPtr FindPattern(byte[] pattern, string strMask, int offset)
        {
            lock (m_lockObject)
            {
                try
                {
                    if (strMask.Length != pattern.Length)
                        return IntPtr.Zero;

                    byte[] mask = PreprocessMask(strMask);
                    return FindPatternSIMD(pattern, mask, offset);
                }
                catch
                {
                    return IntPtr.Zero;
                }
            }
        }

        /// <summary>
        /// 无通配符的超高速搜索
        /// </summary>
        public IntPtr FindPattern(byte[] pattern, int offset)
        {
            lock (m_lockObject)
            {
                if (!m_vDumpedRegionInitialized && !DumpMemory())
                    return IntPtr.Zero;

                int result = BoyerMooreHorspoolUnsafe(pattern);
                if (result == -1)
                    return IntPtr.Zero;

                return m_vAddress + (result + offset);
            }
        }

        /// <summary>
        /// 批量搜索 (优化版)
        /// </summary>
        public void FindPattern()
        {
            lock (m_lockObject)
            {
                try
                {
                    if (!m_vDumpedRegionInitialized && !DumpMemory())
                        return;

                    foreach (var sig in m_SigQueue)
                    {
                        if (sig.Address != IntPtr.Zero)
                            continue; // 已找到

                        if (sig.Mask.Length != sig.Pattern.Length)
                            continue;

                        byte[] mask = PreprocessMask(sig.Mask);
                        sig.Address = FindPatternSIMD(sig.Pattern, mask, sig.Offset);
                    }
                }
                catch
                {
                    // 静默处理
                }
            }
        }

        #endregion

        #region "资源管理"

        public void ResetRegion()
        {
            lock (m_lockObject)
            {
                m_vDumpedRegionInitialized = false;

                if (m_vDumpedRegion != null)
                {
                    if (m_useArrayPool)
                        ArrayPool<byte>.Shared.Return(m_vDumpedRegion);

                    m_vDumpedRegion = null;
                }
            }
        }

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!m_disposed)
            {
                if (disposing)
                {
                    ResetRegion();
                    m_SigQueue?.Clear();
                }

                m_disposed = true;
            }
        }

        ~SigScan() => Dispose(false);

        #endregion

        #region "属性"

        public Process Process
        {
            get => m_vProcess;
            set => m_vProcess = value;
        }

        public IntPtr Address
        {
            get => m_vAddress;
            set => m_vAddress = value;
        }

        public int Size
        {
            get => m_vSize;
            set => m_vSize = value;
        }

        public List<Sig> SigQueue
        {
            get => m_SigQueue;
            set => m_SigQueue = value;
        }

        #endregion
    }
#endif
}