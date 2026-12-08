using System.Text;
using Xunit;

namespace NetControl.Tests
{
    /// <summary>
    /// Naming a device that does not answer any probe: the phone's own DHCP name, the model in its
    /// plain-HTTP User-Agent, and the order the label falls back through when neither is there yet.
    /// </summary>
    public class DeviceNamingTests
    {
        /// <summary>A DHCP request as a phone sends it: BOOTP header, magic cookie, options 12 and 60.</summary>
        private static byte[] DhcpRequest(string hostname, string vendorClass)
        {
            var packet = new byte[240 + 2 + hostname.Length + 2 + vendorClass.Length + 1];
            packet[0] = 1;                                                              // BOOTREQUEST
            packet[236] = 0x63; packet[237] = 0x82; packet[238] = 0x53; packet[239] = 0x63;   // magic cookie

            int p = 240;
            packet[p++] = 12; packet[p++] = (byte)hostname.Length;
            Encoding.ASCII.GetBytes(hostname).CopyTo(packet, p); p += hostname.Length;
            packet[p++] = 60; packet[p++] = (byte)vendorClass.Length;
            Encoding.ASCII.GetBytes(vendorClass).CopyTo(packet, p); p += vendorClass.Length;
            packet[p] = 255;                                                            // end
            return packet;
        }

        private static byte[] HttpRequest(string userAgent) =>
            Encoding.ASCII.GetBytes(
                "GET / HTTP/1.1\r\n" +
                "Host: example.com\r\n" +
                "Accept: */*\r\n" +
                $"User-Agent: {userAgent}\r\n" +
                "\r\n");

        [Fact]
        public void DhcpOptions_ShouldYieldTheNameAndVendorClassTheClientSent()
        {
            byte[] packet = DhcpRequest("Galaxy-A54", "android-dhcp-13");

            Assert.True(Monitoring.TryParseDhcpClient(packet, 0, packet.Length, out string hostname, out string vendorClass));
            Assert.Equal("Galaxy-A54", hostname);
            Assert.Equal("android-dhcp-13", vendorClass);
        }

        [Fact]
        public void DhcpOptions_ShouldHonourTheFrameOffset()
        {
            const int ethernetAndIpAndUdp = 42;
            byte[] payload = DhcpRequest("iPhone", "iPhone OS");
            var frame = new byte[payload.Length + ethernetAndIpAndUdp];
            payload.CopyTo(frame, ethernetAndIpAndUdp);

            Assert.True(Monitoring.TryParseDhcpClient(frame, ethernetAndIpAndUdp, payload.Length, out string hostname, out string vendorClass));
            Assert.Equal("iPhone", hostname);
            Assert.Equal("iPhone OS", vendorClass);
        }

        [Fact]
        public void DhcpOptions_ShouldRejectForeignAndTruncatedPayloads()
        {
            var zeros = new byte[400];
            Assert.False(Monitoring.TryParseDhcpClient(zeros, 0, zeros.Length, out _, out _));

            byte[] packet = DhcpRequest("Galaxy-A54", "android-dhcp-13");
            Assert.False(Monitoring.TryParseDhcpClient(packet, 0, 100, out _, out _));
            Assert.False(Monitoring.TryParseDhcpClient(null, 0, 0, out _, out _));
        }

        [Theory]
        [InlineData("Mozilla/5.0 (Linux; Android 13; SM-A546E) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119 Mobile Safari/537.36", "Samsung SM-A546E")]
        [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1", "iPhone")]
        [InlineData("Mozilla/5.0 (Linux; U; Android 10; id-id; Redmi Note 8 Pro Build/QP1A) AppleWebKit/537.36 Mobile Safari/537.36", "Xiaomi Redmi Note 8 Pro")]
        [InlineData("Mozilla/5.0 (Linux; Android 12; 22011119TI) AppleWebKit/537.36 Chrome/112 Mobile Safari/537.36", "Xiaomi 22011119TI")]
        [InlineData("Mozilla/5.0 (Linux; Android 12; CPH2451) AppleWebKit/537.36 Chrome/112 Mobile Safari/537.36", "OPPO CPH2451")]
        [InlineData("Mozilla/5.0 (Linux; Android 12; V2109) AppleWebKit/537.36 Chrome/112 Mobile Safari/537.36", "vivo V2109")]
        [InlineData("Dalvik/2.1.0 (Linux; U; Android 13; SM-A546E Build/TP1A.220624.014)", "Samsung SM-A546E")]
        public void UserAgent_ShouldNameThePhoneModel(string userAgent, string expected)
        {
            Assert.Equal(expected, Monitoring.TryParseUserAgent(HttpRequest(userAgent), 0, HttpRequest(userAgent).Length));
        }

        [Theory]
        [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36")]
        [InlineData("Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/119.0")]
        [InlineData("curl/8.4.0")]
        public void UserAgent_ShouldStaySilentWhenNoModelIsInIt(string userAgent)
        {
            byte[] request = HttpRequest(userAgent);
            Assert.Null(Monitoring.TryParseUserAgent(request, 0, request.Length));
        }

        [Theory]
        [InlineData("android-dhcp-13", DeviceType.Mobile)]
        [InlineData("iPhone OS", DeviceType.Mobile)]
        [InlineData("MSFT 5.0", DeviceType.Desktop)]
        [InlineData("OpenWrt", DeviceType.Router)]
        [InlineData("", DeviceType.Unknown)]
        public void DhcpVendorClass_ShouldTypeTheDevice(string vendorClass, DeviceType expected)
        {
            Assert.Equal(expected, DeviceIdentifierService.TypeFromDhcpVendor(vendorClass));
        }

        [Fact]
        public void Label_ShouldUseThePhonesOwnDhcpNameOverTheMacAddress()
        {
            var pc = new PC { DeviceCategory = DeviceType.Mobile, DhcpHostname = "Galaxy-A54" };

            Assert.Equal("Ponsel — Galaxy-A54", pc.DeviceLabel);
        }

        [Fact]
        public void Label_ShouldUseTheUserAgentModelWhenThereIsNoName()
        {
            var pc = new PC { DeviceCategory = DeviceType.Mobile, ModelHint = "Samsung SM-A546E" };

            Assert.Equal("Ponsel — Samsung SM-A546E", pc.DeviceLabel);
        }

        [Fact]
        public void Label_ShouldPreferTheResolvedNameAndIgnoreAnArpaAnswer()
        {
            var pc = new PC
            {
                DeviceCategory = DeviceType.Mobile,
                Hostname = "redmi-note-12",
                DhcpHostname = "Galaxy-A54",
                ModelHint = "Samsung SM-A546E"
            };
            Assert.Equal("Ponsel — redmi-note-12", pc.DeviceLabel);

            // A reverse-DNS answer is not a name: the DHCP name has to win over it.
            pc.Hostname = "5.0.168.192.in-addr.arpa";
            Assert.Equal("Ponsel — Galaxy-A54", pc.DeviceLabel);
        }

        [Fact]
        public void Label_ShouldStillFallBackToTheMacAddressWhenNothingWasLearned()
        {
            var pc = new PC
            {
                Mac = System.Net.NetworkInformation.PhysicalAddress.Parse("F61EA280E780"),
                Vendor = "Randomized MAC"
            };

            Assert.Equal("Acak F6:1E:A2:80:E7:80", pc.DeviceLabel);
        }

        [Theory]
        [InlineData("api.micloud.xiaomi.net", "Xiaomi")]
        [InlineData("cdn.samsungapps.com", "Samsung")]
        [InlineData("gslb.allawnos.com", "OPPO")]
        [InlineData("api.vivoglobal.com", "vivo")]
        [InlineData("eu.hicloud.com", "Huawei")]
        [InlineData("17.188.166.12.courier.push.apple.com", "Apple")]
        [InlineData("cdn.example.org", null)]
        public void BrandOfHost_ShouldNameThePhoneMaker(string host, string expected)
        {
            Assert.Equal(expected, Monitoring.BrandOfHost(host));
        }

        [Fact]
        public void Label_ShouldUseTheMakerLearnedFromThePhonesCloudTraffic()
        {
            var pc = new PC { DeviceCategory = DeviceType.Mobile, BrandHint = "Xiaomi", DhcpHostname = "Android-4" };
            Assert.Equal("Ponsel Xiaomi — Android-4", pc.DeviceLabel);

            // No name at all: the make still beats a randomized MAC address.
            var bare = new PC { BrandHint = "Samsung", Vendor = "Randomized MAC", Mac = System.Net.NetworkInformation.PhysicalAddress.Parse("F61EA280E780") };
            Assert.Equal("Samsung", bare.DeviceLabel);
        }

        [Fact]
        public void Label_ShouldNotRepeatTheMakerInTheModel()
        {
            var pc = new PC { DeviceCategory = DeviceType.Mobile, BrandHint = "Samsung", ModelHint = "Samsung SM-A546E" };
            Assert.Equal("Ponsel — Samsung SM-A546E", pc.DeviceLabel);
        }

        [Fact]
        public void Label_ShouldReadLikeTheFieldReportOnceTheVendorResolved()
        {
            // 192.168.0.5: a Xiaomi handset that calls itself "Android-4" in DHCP.
            var pc = new PC
            {
                DeviceCategory = DeviceType.Mobile,
                DhcpHostname = "Android-4",
                Vendor = OuiDatabase.Lookup(new byte[] { 0x2C, 0xD0, 0x66 })
            };

            Assert.Equal("Ponsel — Android-4 (Xiaomi)", pc.DeviceLabel);
        }

        [Theory]
        [InlineData(new byte[] { 0x2C, 0xD0, 0x66 }, "Xiaomi")]      // the phone in the field report
        [InlineData(new byte[] { 0x58, 0xD9, 0xD5 }, "Tenda")]       // the gateway
        [InlineData(new byte[] { 0xF4, 0xF5, 0xD8 }, "Google")]      // curated name wins over the registry
        public void Oui_ShouldNameTheVendorFromTheRegistry(byte[] mac, string expected)
        {
            Assert.Equal(expected, OuiDatabase.Lookup(mac));
        }

        [Fact]
        public void Oui_ShouldStaySilentOnRandomizedAddresses()
        {
            var randomized = new byte[] { 0xF6, 0x1E, 0xA2 };

            Assert.True(OuiDatabase.IsRandomizedMac(randomized));
            Assert.Null(OuiDatabase.Lookup(randomized));
        }
    }
}
