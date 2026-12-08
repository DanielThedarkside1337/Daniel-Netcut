using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Text;
using Xunit;

namespace NetControl.Tests
{
    /// <summary>
    /// App detection reads two plaintext fields: the TLS ClientHello SNI and the HTTP Host header.
    /// Both parsers walk attacker-controlled bytes, so every bounds case matters.
    /// </summary>
    public class AppDetectionTests
    {
        private static byte[] TlsClientHello(string sni)
        {
            byte[] name = Encoding.ASCII.GetBytes(sni);
            var body = new List<byte> { 0x03, 0x03 };
            body.AddRange(new byte[32]);                                  // random
            body.Add(0x00);                                               // session id length
            body.AddRange(new byte[] { 0x00, 0x02, 0x13, 0x01 });         // cipher suites
            body.AddRange(new byte[] { 0x01, 0x00 });                     // compression methods

            // server_name data: list length(2) + type(1) + name length(2) + name
            int extLength = name.Length + 5;
            var extensions = new List<byte>
            {
                0x00, 0x00,                                               // server_name extension
                (byte)(extLength >> 8), (byte)(extLength & 0xFF),
                (byte)((name.Length + 3) >> 8), (byte)((name.Length + 3) & 0xFF),
                0x00,                                                     // host_name
                (byte)(name.Length >> 8), (byte)(name.Length & 0xFF)
            };
            extensions.AddRange(name);

            body.AddRange(new byte[] { (byte)(extensions.Count >> 8), (byte)(extensions.Count & 0xFF) });
            body.AddRange(extensions);

            var handshake = new List<byte> { 0x01,
                (byte)(body.Count >> 16), (byte)((body.Count >> 8) & 0xFF), (byte)(body.Count & 0xFF) };
            handshake.AddRange(body);

            var record = new List<byte> { 0x16, 0x03, 0x01,
                (byte)(handshake.Count >> 8), (byte)(handshake.Count & 0xFF) };
            record.AddRange(handshake);
            return record.ToArray();
        }

        private static byte[] Frame(byte[] payload, int srcPort, int dstPort)
        {
            var frame = new byte[14 + 20 + 20 + payload.Length];
            frame[12] = 0x08;
            frame[13] = 0x00;
            frame[14] = 0x45;                                             // IPv4, 20 byte header
            frame[23] = 6;                                                // TCP
            frame[34] = (byte)(srcPort >> 8);
            frame[35] = (byte)srcPort;
            frame[36] = (byte)(dstPort >> 8);
            frame[37] = (byte)dstPort;
            frame[46] = 0x50;                                             // data offset 5 = 20 byte header
            Array.Copy(payload, 0, frame, 54, payload.Length);
            return frame;
        }

        [Fact]
        public void SniffAppName_ShouldLabelHttpsFromTheSni()
        {
            byte[] frame = Frame(TlsClientHello("api.tiktok.com"), 51000, 443);

            string app = Monitoring.SniffAppName(frame, 20, 51000, 443, out string source);

            Assert.Equal("TikTok", app);
            Assert.Equal("SNI", source);
        }

        [Fact]
        public void SniffAppName_ShouldLabelHttpFromTheHostHeader()
        {
            byte[] payload = Encoding.ASCII.GetBytes("GET /watch HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n");
            byte[] frame = Frame(payload, 51234, 80);

            string app = Monitoring.SniffAppName(frame, 20, 51234, 80, out string source);

            Assert.Equal("YouTube", app);
            Assert.Equal("Host", source);
        }

        [Fact]
        public void SniffAppName_ShouldReturnTheRawHostWhenNothingMatches()
        {
            byte[] frame = Frame(TlsClientHello("internal.example.org"), 51000, 443);

            Assert.Equal("internal.example.org", Monitoring.SniffAppName(frame, 20, 51000, 443, out _));
        }

        [Fact]
        public void SniffAppName_ShouldIgnorePortsThatCarryNoName()
        {
            byte[] frame = Frame(TlsClientHello("api.tiktok.com"), 51000, 9000);

            Assert.Null(Monitoring.SniffAppName(frame, 20, 51000, 9000, out string source));
            Assert.Null(source);
        }

        [Fact]
        public void TlsSni_ShouldSurviveTruncatedFrames()
        {
            byte[] full = TlsClientHello("api.tiktok.com");

            for (int cut = 1; cut < full.Length; cut++)
            {
                var slice = new byte[cut];
                Array.Copy(full, slice, cut);

                var exception = Record.Exception(() => Monitoring.TryParseTlsSni(slice, 0, slice.Length));
                Assert.Null(exception);
            }
        }

        [Fact]
        public void TlsSni_ShouldRejectNonHandshakeTraffic()
        {
            var appData = new byte[] { 0x17, 0x03, 0x03, 0x00, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
            Assert.Null(Monitoring.TryParseTlsSni(appData, 0, appData.Length));
        }

        [Fact]
        public void HttpHost_ShouldRejectPayloadsThatAreNotRequests()
        {
            byte[] binary = { 0x16, 0x03, 0x01, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x50, 0x51 };
            Assert.Null(Monitoring.TryParseHttpHost(binary, 0, binary.Length));
        }

        [Theory]
        [InlineData("api.tiktok.com", "TikTok")]
        [InlineData("rr4---sn-abc.googlevideo.com", "YouTube")]
        [InlineData("cdninstagram.com", "Instagram")]
        [InlineData("web.whatsapp.com", "WhatsApp")]
        [InlineData("ocsp.apple.com", "Apple")]
        [InlineData("github.com", "GitHub")]
        [InlineData("something-unknown.test", null)]
        public void AppNameOf_ShouldMapDomains(string host, string expected)
        {
            Assert.Equal(expected, Monitoring.AppNameOf(host));
        }

        [Theory]
        [InlineData("162.159.198.2", "Cloudflare ~")]
        [InlineData("142.250.4.100", "Google ~")]
        [InlineData("8.8.8.8", "Google DNS ~")]
        [InlineData("157.240.1.1", "Meta ~")]
        [InlineData("10.45.66.5", null)]
        public void ProviderGuess_ShouldOnlyGuessKnownRanges(string ip, string expected)
        {
            Assert.Equal(expected, Monitoring.ProviderGuess(ip));
        }

        [Fact]
        public void PeerAppLabel_ShouldPreferTheSniffedNameOverTheGuess()
        {
            var peers = new ConcurrentDictionary<string, PeerStat>();
            Monitoring.RecordPeer(peers, "162.159.198.2", 443, 500, 6, "TikTok", "SNI");

            Assert.Equal("TikTok", peers["162.159.198.2:443"].AppLabel);
        }

        [Fact]
        public void PeerAppLabel_ShouldFallBackToTheAddressGuess()
        {
            var peers = new ConcurrentDictionary<string, PeerStat>();
            Monitoring.RecordPeer(peers, "162.159.198.2", 443, 500, 6);

            Assert.Equal("Cloudflare ~", peers["162.159.198.2:443"].AppLabel);
        }
    }
}
