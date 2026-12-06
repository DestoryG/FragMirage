using System.Runtime.InteropServices;

namespace FragMirage.Ingress.Windows;

public enum WinDivertLayer : uint
{
    Network = 0,
    NetworkForward = 1,
    Flow = 2,
    Socket = 3,
    Reflect = 4
}

[Flags]
public enum WinDivertOpenFlags : ulong
{
    None = 0,
    Sniff = 0x0001,
    Drop = 0x0002,
    RecvOnly = 0x0004,
    SendOnly = 0x0008,
    NoInstall = 0x0010,
    Fragments = 0x0020
}

public enum WinDivertShutdownHow : uint
{
    Recv = 0x1,
    Send = 0x2,
    Both = 0x3
}

[Flags]
public enum WinDivertChecksumFlags : ulong
{
    All = 0,
    NoIpChecksum = 1,
    NoIcmpChecksum = 2,
    NoIcmpv6Checksum = 4,
    NoTcpChecksum = 8,
    NoUdpChecksum = 16
}

/// <summary>
/// Matches WinDivert 2.2 WINDIVERT_ADDRESS (80 bytes exact layout).
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 80)]
public struct WinDivertAddress
{
    [FieldOffset(0)] public long Timestamp;
    [FieldOffset(8)] public byte Layer;
    [FieldOffset(9)] public byte Event;
    [FieldOffset(10)] public byte Flags;
    [FieldOffset(11)] public byte Reserved1;
    [FieldOffset(12)] public uint Reserved2;

    // WINDIVERT_DATA_NETWORK union starts at offset 16
    [FieldOffset(16)] public uint NetworkIfIdx;
    [FieldOffset(20)] public uint NetworkSubIfIdx;

    public bool Sniffed
    {
        readonly get => (Flags & 0x01) != 0;
        set => Flags = value ? (byte)(Flags | 0x01) : (byte)(Flags & ~0x01);
    }

    public bool Outbound
    {
        readonly get => (Flags & 0x02) != 0;
        set => Flags = value ? (byte)(Flags | 0x02) : (byte)(Flags & ~0x02);
    }

    public bool Loopback
    {
        readonly get => (Flags & 0x04) != 0;
        set => Flags = value ? (byte)(Flags | 0x04) : (byte)(Flags & ~0x04);
    }

    public bool Impostor
    {
        readonly get => (Flags & 0x08) != 0;
        set => Flags = value ? (byte)(Flags | 0x08) : (byte)(Flags & ~0x08);
    }

    public bool IPv6
    {
        readonly get => (Flags & 0x10) != 0;
        set => Flags = value ? (byte)(Flags | 0x10) : (byte)(Flags & ~0x10);
    }

    public bool IPChecksum
    {
        readonly get => (Flags & 0x20) != 0;
        set => Flags = value ? (byte)(Flags | 0x20) : (byte)(Flags & ~0x20);
    }

    public bool TCPChecksum
    {
        readonly get => (Flags & 0x40) != 0;
        set => Flags = value ? (byte)(Flags | 0x40) : (byte)(Flags & ~0x40);
    }

    public bool UDPChecksum
    {
        readonly get => (Flags & 0x80) != 0;
        set => Flags = value ? (byte)(Flags | 0x80) : (byte)(Flags & ~0x80);
    }
}

/// <summary>
/// WinDivert 2.2 native P/Invoke bindings.
/// </summary>
public static unsafe class WinDivertNative
{
    private const string DllName = "WinDivert.dll";

    public static readonly nint InvalidHandleValue = -1;

    [DllImport(DllName, EntryPoint = "WinDivertOpen", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    public static extern nint WinDivertOpen(
        [MarshalAs(UnmanagedType.LPStr)] string filter,
        WinDivertLayer layer,
        short priority,
        WinDivertOpenFlags flags);

    [DllImport(DllName, EntryPoint = "WinDivertRecvEx", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertRecvEx(
        nint handle,
        byte* pPacket,
        uint packetLen,
        out uint pRecvLen,
        ulong flags,
        WinDivertAddress* pAddr,
        ref uint pAddrLen,
        nint lpOverlapped);

    [DllImport(DllName, EntryPoint = "WinDivertSendEx", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertSendEx(
        nint handle,
        byte* pPacket,
        uint packetLen,
        out uint pSendLen,
        ulong flags,
        WinDivertAddress* pAddr,
        uint addrLen,
        nint lpOverlapped);

    [DllImport(DllName, EntryPoint = "WinDivertShutdown", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertShutdown(
        nint handle,
        WinDivertShutdownHow how);

    [DllImport(DllName, EntryPoint = "WinDivertClose", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertClose(nint handle);

    [DllImport(DllName, EntryPoint = "WinDivertHelperCalcChecksums", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertHelperCalcChecksums(
        byte* pPacket,
        uint packetLen,
        WinDivertAddress* pAddr,
        WinDivertChecksumFlags flags);

    public static bool CalcChecksums(
        Span<byte> packet,
        ref WinDivertAddress address,
        WinDivertChecksumFlags flags = WinDivertChecksumFlags.All)
    {
        // CRITICAL: WinDivertHelperCalcChecksums skips recalculating IPv4/TCP/UDP checksums if the
        // corresponding flag on WINDIVERT_ADDRESS is already 1 (e.g. from RX offload or a prior packet
        // sharing the same localAddr struct). Reset flags to 0 first just like GoodbyeDPI does.
        if ((flags & WinDivertChecksumFlags.NoIpChecksum) == 0)
        {
            address.IPChecksum = false;
        }

        if ((flags & WinDivertChecksumFlags.NoTcpChecksum) == 0)
        {
            address.TCPChecksum = false;
        }

        if ((flags & WinDivertChecksumFlags.NoUdpChecksum) == 0)
        {
            address.UDPChecksum = false;
        }

        fixed (byte* pPacket = packet)
        fixed (WinDivertAddress* pAddr = &address)
        {
            return WinDivertHelperCalcChecksums(pPacket, (uint)packet.Length, pAddr, flags);
        }
    }
}
