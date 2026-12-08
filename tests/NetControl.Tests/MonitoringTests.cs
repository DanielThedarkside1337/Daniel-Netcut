using System.Collections.Concurrent;
using Xunit;

namespace NetControl.Tests
{
    public class TrafficHistoryTests
    {
        [Fact]
        public void Snapshot_ShouldReturnOldestFirstAndKeepOnlyTheRingSize()
        {
            var history = new TrafficHistory(capacity: 3);
            history.Add(1, 0);
            history.Add(2, 0);
            history.Add(3, 0);
            history.Add(4, 0);   // overwrites the oldest sample

            var samples = history.Snapshot(10);

            Assert.Equal(3, samples.Length);
            Assert.Equal(2, samples[0].down);
            Assert.Equal(3, samples[1].down);
            Assert.Equal(4, samples[2].down);   // newest last
        }

        [Fact]
        public void Snapshot_ShouldBeEmptyBeforeAnySample()
        {
            Assert.Empty(new TrafficHistory().Snapshot(60));
        }
    }

    public class MonitoringTests
    {
        [Theory]
        [InlineData(8009, "Chromecast")]
        [InlineData(3389, "RDP")]
        [InlineData(5900, "VNC")]
        [InlineData(443, "HTTPS")]
        [InlineData(4444, "—")]
        public void ServiceNameOf_ShouldMapKnownPorts(int port, string expected)
        {
            Assert.Equal(expected, Monitoring.ServiceNameOf(port));
        }

        [Theory]
        [InlineData(8009, true)]
        [InlineData(3389, true)]
        [InlineData(7236, true)]
        [InlineData(80, false)]
        public void IsScreenPort_ShouldFlagOnlyScreenCarriers(int port, bool expected)
        {
            Assert.Equal(expected, Monitoring.IsScreenPort(port));
        }

        [Fact]
        public void RecordPeer_ShouldAggregatePacketsAndBytesPerEndpoint()
        {
            var peers = new ConcurrentDictionary<string, PeerStat>();

            Monitoring.RecordPeer(peers, "192.168.1.20", 443, 100, 6);
            Monitoring.RecordPeer(peers, "192.168.1.20", 443, 50, 6);
            Monitoring.RecordPeer(peers, "192.168.1.20", 80, 10, 6);

            Assert.Equal(2, peers.Count);
            Assert.Equal(2, peers["192.168.1.20:443"].Packets);
            Assert.Equal(150, peers["192.168.1.20:443"].Bytes);
            Assert.Equal("HTTPS", peers["192.168.1.20:443"].Service);
        }

        [Fact]
        public void RecordPeer_ShouldIgnoreEndpointsWithoutAnAddress()
        {
            var peers = new ConcurrentDictionary<string, PeerStat>();

            Monitoring.RecordPeer(peers, null, 443, 10, 6);
            Monitoring.RecordPeer(peers, "", 443, 10, 6);

            Assert.Empty(peers);
        }

        [Fact]
        public void RecordPeer_ShouldBoundTheEndpointMap()
        {
            var peers = new ConcurrentDictionary<string, PeerStat>();

            for (int i = 0; i < 400; i++)
            {
                Monitoring.RecordPeer(peers, $"10.0.{i / 250}.{i % 250}", 1000 + i, 10, 17);
            }

            Assert.True(peers.Count <= 200, $"endpoint map grew to {peers.Count}");
        }

        [Fact]
        public void ScreenPeerOf_ShouldReturnTheScreenEndpointWithMostTraffic()
        {
            var peers = new ConcurrentDictionary<string, PeerStat>();
            Monitoring.RecordPeer(peers, "192.168.1.30", 80, 10, 6);
            Monitoring.RecordPeer(peers, "192.168.1.30", 8009, 500, 6);
            Monitoring.RecordPeer(peers, "192.168.1.30", 5900, 100, 6);

            var screen = Monitoring.ScreenPeerOf(peers);

            Assert.NotNull(screen);
            Assert.Equal(8009, screen.Port);
            Assert.Equal("Chromecast", screen.Service);
        }

        [Fact]
        public void ScreenPeerOf_ShouldReturnNullWhenNothingCarriesAScreen()
        {
            var peers = new ConcurrentDictionary<string, PeerStat>();
            Monitoring.RecordPeer(peers, "192.168.1.30", 443, 900, 6);

            Assert.Null(Monitoring.ScreenPeerOf(peers));
        }
    }
}
