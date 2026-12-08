using System.Collections.Generic;
using Xunit;

namespace NetControl.Tests
{
    public class ConnectionMapTests
    {
        private static PeerStat Peer(string ip, int port, long bytes, long https = 1, long http = 0, long icmp = 0)
        {
            var peer = new PeerStat(ip, port) { Bytes = bytes, Https = https, Http = http, Icmp = icmp };
            return peer;
        }

        [Fact]
        public void Select_ShouldTakeTheBusiestEndpointsAndCapTheCount()
        {
            var peers = new List<PeerStat>();
            for (int i = 0; i < 10; i++)
            {
                peers.Add(Peer($"10.0.0.{i}", 443, 100 * i));
            }

            var chosen = ConnectionMap.Select(peers);

            Assert.Equal(ConnectionMap.MaxNodes, chosen.Count);
            Assert.Equal("10.0.0.9", chosen[0].Ip);            // busiest first
            Assert.DoesNotContain(chosen, p => p.Bytes == 0);
        }

        [Fact]
        public void Select_ShouldDropEndpointsWithNoTraffic()
        {
            var peers = new List<PeerStat> { Peer("10.0.0.1", 443, 0), Peer("10.0.0.2", 443, 2048) };

            var chosen = ConnectionMap.Select(peers);

            Assert.Single(chosen);
            Assert.Equal("10.0.0.2", chosen[0].Ip);
        }

        [Theory]
        [InlineData(1000, 1000, 9.0)]     // the peak gets the largest node
        [InlineData(0, 1000, 3.0)]        // nothing transferred: the floor
        [InlineData(500, 1000, 6.0)]      // half the traffic: half the range
        [InlineData(4000, 1000, 9.0)]     // over the peak is clamped, never larger than the max
        [InlineData(10, 0, 3.0)]          // a zero peak must not divide by zero
        public void RadiusFor_ShouldScaleBetweenThreeAndNine(long bytes, long peak, double expected)
        {
            Assert.Equal(expected, ConnectionMap.RadiusFor(bytes, peak), 3);
        }

        [Theory]
        [InlineData(1000, 1000, 4.0)]
        [InlineData(0, 1000, 1.0)]
        [InlineData(500, 1000, 2.5)]
        public void ThicknessFor_ShouldScaleBetweenOneAndFour(long bytes, long peak, double expected)
        {
            Assert.Equal(expected, ConnectionMap.ThicknessFor(bytes, peak), 3);
        }

        [Fact]
        public void NodeY_ShouldCentreASingleEndpointAndSpreadSeveral()
        {
            Assert.Equal(75.0, ConnectionMap.NodeY(0, 1, 150));

            double first = ConnectionMap.NodeY(0, 3, 150);
            double middle = ConnectionMap.NodeY(1, 3, 150);
            double last = ConnectionMap.NodeY(2, 3, 150);

            Assert.True(first < middle && middle < last);
            Assert.Equal(75.0, middle);
            Assert.True(first >= 0 && last <= 150);
        }

        [Fact]
        public void NodeX_ShouldSitInsideTheRightEdge()
        {
            Assert.Equal(198.0, ConnectionMap.NodeX(232.0));
        }

        [Fact]
        public void Build_ShouldNameNodesFromTheDetectedApp()
        {
            var peers = new List<PeerStat>
            {
                Peer("162.159.198.2", 443, 5000),
                Peer("142.250.4.100", 443, 1000)
            };

            var nodes = ConnectionMap.Build(peers, 232, 152, p => "Ponsel");

            Assert.Equal(2, nodes.Count);
            Assert.Equal("Cloudflare ~", nodes[0].Label);
            Assert.Equal("Google ~", nodes[1].Label);
            Assert.True(nodes[0].Radius > nodes[1].Radius);     // busiest endpoint draws bigger
        }

        [Fact]
        public void Build_ShouldBeEmptyWithoutTraffic()
        {
            Assert.Empty(ConnectionMap.Build(new List<PeerStat>(), 232, 152));
        }

        [Fact]
        public void ColorFor_ShouldLeadWithTheAccentOnEncryptedWebTraffic()
        {
            Assert.Equal("#38BDF8", ConnectionMap.ColorFor(Peer("1.1.1.1", 443, 10, https: 5)));
            Assert.Equal("#F59E0B", ConnectionMap.ColorFor(Peer("1.1.1.1", 80, 10, https: 0, http: 5)));
            Assert.Equal("#94A3B8", ConnectionMap.ColorFor(Peer("1.1.1.1", 0, 10, https: 0, icmp: 5)));
        }
    }
}
