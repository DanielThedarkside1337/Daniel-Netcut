using Xunit;

namespace NetControl.Tests
{
    /// <summary>
    /// Adapter picker policy. The adapter names and addresses below are the ones this machine
    /// actually reports — picking the Bluetooth shim is exactly what broke the first scan.
    /// </summary>
    public class NetInterfaceSelectionTests
    {
        [Theory]
        [InlineData("RZ616 Wi-Fi 6E 160MHz #2", "10.45.66.163", true)]          // real Wi-Fi on the LAN
        [InlineData("Realtek PCIe GbE Family Controller", "192.168.1.20", true)]
        [InlineData("Bluetooth Device (Personal Area Network) #2", "169.254.223.122", false)]
        [InlineData("Microsoft Wi-Fi Direct Virtual Adapter #4", "169.254.243.140", false)]
        [InlineData("VirtualBox Host-Only Ethernet Adapter", "169.254.49.5", false)]
        [InlineData("VMware Virtual Ethernet Adapter for VMnet8", "192.168.10.1", false)]
        [InlineData("Cloudflare WARP Interface Tunnel", "172.16.0.2", false)]
        [InlineData("Adapter for loopback traffic capture", "127.0.0.1", false)]
        [InlineData("WAN Miniport (IP)", null, false)]
        [InlineData("Wi-Fi", "0.0.0.0", false)]
        public void IsScannable_ShouldOnlyAcceptRealLanAdapters(string description, string ipv4, bool expected)
        {
            Assert.Equal(expected, NetInterfaceOption.IsScannable(description, ipv4));
        }
    }
}
