using System;
using System.Net;
using System.Net.NetworkInformation;
using Xunit;

namespace NetControl.Tests
{
    /// <summary>
    /// The device list prunes entries that stop answering ARP, so a freshly added device must get
    /// a fresh "last seen" stamp — otherwise it would be dropped the moment it appears.
    /// </summary>
    public class DeviceLivenessTests
    {
        private static PC NewPc(string ip, string mac)
        {
            return new PC
            {
                Ip = IPAddress.Parse(ip),
                Mac = PhysicalAddress.Parse(mac)
            };
        }

        [Fact]
        public void AddDevice_ShouldStampFreshDevicesAsJustSeen()
        {
            using var list = new PcList();
            var pc = NewPc("192.168.1.50", "001122334455");

            var before = DateTime.Now;
            Assert.True(list.AddDevice(pc));

            Assert.True(pc.TimeSinceLastArp >= before,
                $"expected a fresh timestamp, got {pc.TimeSinceLastArp:O}");
        }

        [Fact]
        public void AddDevice_ShouldRefreshTimestampWhenDeviceIsSeenAgain()
        {
            using var list = new PcList();
            var first = NewPc("192.168.1.60", "001122334466");
            list.AddDevice(first);

            first.TimeSinceLastArp = DateTime.Now - TimeSpan.FromMinutes(10);
            list.AddDevice(NewPc("192.168.1.60", "001122334466"));

            Assert.True(DateTime.Now - first.TimeSinceLastArp < TimeSpan.FromSeconds(5),
                $"expected the existing entry to be refreshed, got {first.TimeSinceLastArp:O}");
        }

        [Fact]
        public void RemoveDevice_ShouldDropTheEntryForThatIp()
        {
            using var list = new PcList();
            list.AddDevice(NewPc("192.168.1.70", "001122334477"));

            Assert.True(list.RemoveDevice(NewPc("192.168.1.70", "001122334477")));
            Assert.Null(list.GetDeviceByIp(IPAddress.Parse("192.168.1.70")));
            Assert.Empty(list.Devices);
        }
    }
}
