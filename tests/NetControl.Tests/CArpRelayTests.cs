using System;
using Xunit;

namespace NetControl.Tests
{
    /// <summary>
    /// Guards the loop-prevention rule of the Windows relay: a frame whose source MAC is ours
    /// was injected by us, so relaying it again would duplicate traffic forever.
    /// </summary>
    public class CArpRelayTests
    {
        private static readonly byte[] LocalMac = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };

        private static byte[] EthernetFrame(byte[] srcMac)
        {
            byte[] frame = new byte[42];
            Array.Copy(srcMac, 0, frame, 6, 6);
            return frame;
        }

        [Fact]
        public void IsOwnEgress_ShouldDetectOwnRelayedFrames()
        {
            Assert.True(CArp.IsOwnEgress(EthernetFrame(LocalMac), LocalMac));
        }

        [Fact]
        public void IsOwnEgress_ShouldAllowForeignFrames()
        {
            byte[] victim = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
            Assert.False(CArp.IsOwnEgress(EthernetFrame(victim), LocalMac));
        }

        [Fact]
        public void IsOwnEgress_ShouldRefuseUnverifiableFrames()
        {
            Assert.True(CArp.IsOwnEgress(null, LocalMac));
            Assert.True(CArp.IsOwnEgress(new byte[] { 1, 2, 3 }, LocalMac));
            Assert.True(CArp.IsOwnEgress(EthernetFrame(LocalMac), null));
        }
    }
}
