using System.Collections.Concurrent;
using Xunit;

namespace NetControl.Tests
{
    /// <summary>
    /// Protocol attribution and filtering for the per-device monitor panel: the editor users asked
    /// for is TCP / UDP / ICMP / HTTP / HTTPS, so those buckets must be counted exactly.
    /// </summary>
    public class ProtocolFilterTests
    {
        private static PeerStat Peer(int port, int ipProtocol, int remotePort)
        {
            var peer = new PeerStat("93.184.216.34", port);
            peer.Count(ipProtocol, remotePort, remotePort);
            peer.Count(ipProtocol, remotePort, remotePort);
            return peer;
        }

        [Fact]
        public void Count_ShouldBucketHttpAndHttpsInsideTcp()
        {
            var http = Peer(80, 6, 80);
            Assert.Equal(2, http.Tcp);
            Assert.Equal(2, http.Http);
            Assert.Equal(0, http.Https);

            var https = Peer(443, 6, 443);
            Assert.Equal(2, https.Tcp);
            Assert.Equal(2, https.Https);
            Assert.Equal(0, https.Http);

            var altHttps = Peer(8443, 6, 8443);
            Assert.Equal(2, altHttps.Https);
        }

        [Fact]
        public void Count_ShouldBucketUdpAndIcmp()
        {
            var udp = Peer(53, 17, 53);
            Assert.Equal(2, udp.Udp);
            Assert.Equal(0, udp.Tcp);

            var icmp = new PeerStat("8.8.8.8", 0);
            icmp.Count(1, 0, 0);
            Assert.Equal(1, icmp.Icmp);
            Assert.Equal("8.8.8.8", icmp.Endpoint);   // no port shown for ICMP
        }

        [Fact]
        public void Matches_ShouldBeExactForEachFilter()
        {
            var httpsOnly = Peer(443, 6, 443);

            Assert.True(httpsOnly.Matches(TrafficFilter.All));
            Assert.True(httpsOnly.Matches(TrafficFilter.Tcp));
            Assert.True(httpsOnly.Matches(TrafficFilter.Https));
            Assert.False(httpsOnly.Matches(TrafficFilter.Http));
            Assert.False(httpsOnly.Matches(TrafficFilter.Udp));
            Assert.False(httpsOnly.Matches(TrafficFilter.Icmp));
        }

        [Fact]
        public void Totals_ShouldSumEveryProtocolBucket()
        {
            var peers = new ConcurrentDictionary<string, PeerStat>();
            Monitoring.RecordPeer(peers, "1.1.1.1", 443, 100, 6);
            Monitoring.RecordPeer(peers, "1.1.1.1", 443, 100, 6);
            Monitoring.RecordPeer(peers, "8.8.8.8", 53, 100, 17);
            Monitoring.RecordPeer(peers, "8.8.4.4", 0, 100, 1);

            var (tcp, udp, icmp, http, https) = Monitoring.Totals(peers.Values);

            Assert.Equal(2, tcp);
            Assert.Equal(1, udp);
            Assert.Equal(1, icmp);
            Assert.Equal(0, http);
            Assert.Equal(2, https);
        }

        [Fact]
        public void RecordPeer_ShouldMergeIcmpIntoASinglePortlessRow()
        {
            var peers = new ConcurrentDictionary<string, PeerStat>();
            Monitoring.RecordPeer(peers, "8.8.8.8", 0, 74, 1);
            Monitoring.RecordPeer(peers, "8.8.8.8", 0, 74, 1);

            Assert.Single(peers);
            Assert.Equal("8.8.8.8", peers["8.8.8.8"].Endpoint);
            Assert.Equal(2, peers["8.8.8.8"].Icmp);
        }

        [Theory]
        [InlineData("192.168.1.10", true)]
        [InlineData("10.45.66.163", true)]
        [InlineData("172.16.0.2", true)]
        [InlineData("169.254.1.1", true)]
        [InlineData("127.0.0.1", true)]
        [InlineData("224.0.0.251", true)]
        [InlineData("162.159.198.2", false)]
        [InlineData("8.8.8.8", false)]
        public void IsPrivateAddress_ShouldClassify(string ip, bool expected)
        {
            Assert.Equal(expected, Monitoring.IsPrivateAddress(ip));
        }
    }
}
