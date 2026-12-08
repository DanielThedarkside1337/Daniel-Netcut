using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Text;

namespace NetControl
{
    /// <summary>Protocol buckets, mirroring the filters people expect from a packet analyser.</summary>
    public enum TrafficFilter
    {
        All = 0,
        Tcp = 1,
        Udp = 2,
        Icmp = 3,
        Http = 4,
        Https = 5
    }

    /// <summary>One remote endpoint a monitored device talks to (ip:port), with what was seen on it.</summary>
    public sealed class PeerStat
    {
        public string Ip { get; }
        public int Port { get; }
        public long Packets;
        public long Bytes;
        public DateTime LastSeenUtc = DateTime.UtcNow;

        // What the endpoint actually carried, so the UI can filter like a packet analyser does.
        public long Tcp;
        public long Udp;
        public long Icmp;
        public long Http;
        public long Https;

        /// <summary>Hostname for this endpoint: reverse DNS for internet addresses, device label on the LAN.</summary>
        public string Name;

        /// <summary>App or site this endpoint belongs to, read from the wire (SNI / Host header).</summary>
        public string App;

        /// <summary>Where <see cref="App"/> came from: SNI, Host, or DNS.</summary>
        public string AppSource;

        public string Key => Port > 0 ? $"{Ip}:{Port}" : Ip;
        public string Endpoint => Port > 0 ? $"{Ip}:{Port}" : Ip;
        public string Service => Monitoring.ServiceNameOf(Port);

        public PeerStat(string ip, int port)
        {
            Ip = ip;
            Port = port;
        }

        /// <summary>Attributes one observed packet to the right protocol bucket (TCP+HTTP overlap on purpose).</summary>
        public void Count(int ipProtocol, int srcPort, int dstPort)
        {
            switch (ipProtocol)
            {
                case 6:
                    Tcp++;
                    if (srcPort == 80 || dstPort == 80 || srcPort == 8080 || dstPort == 8080) Http++;
                    if (srcPort == 443 || dstPort == 443 || srcPort == 8443 || dstPort == 8443) Https++;
                    break;
                case 17:
                    Udp++;
                    break;
                case 1:
                    Icmp++;
                    break;
            }
        }

        public bool Matches(TrafficFilter filter) => filter switch
        {
            TrafficFilter.Tcp => Tcp > 0,
            TrafficFilter.Udp => Udp > 0,
            TrafficFilter.Icmp => Icmp > 0,
            TrafficFilter.Http => Http > 0,
            TrafficFilter.Https => Https > 0,
            _ => true
        };

        /// <summary>One protocol token per row: the one that matters, not a wall of counters.</summary>
        public string ProtocolCompact
        {
            get
            {
                if (Https > 0) return "HTTPS";
                if (Http > 0) return "HTTP";
                if (Tcp > 0) return "TCP";
                if (Udp > 0) return "UDP";
                if (Icmp > 0) return "ICMP";
                return "—";
            }
        }

        /// <summary>App or site behind this endpoint: read off the wire, else guessed from the address.</summary>
        public string AppLabel
        {
            get
            {
                if (!string.IsNullOrEmpty(App)) return App;
                return Monitoring.ProviderGuess(Ip) ?? "—";
            }
        }

        public string Display(string name) =>
            $"{Fit(name ?? "—", 14)} {Fit(Endpoint, 20)} {Fit(AppLabel, 12)} {Fit(ProtocolCompact, 8)} {Monitoring.FormatBytes(Bytes),7}";

        /// <summary>Pads or trims to a fixed width so every row stays in its column.</summary>
        private static string Fit(string value, int width)
        {
            string text = value ?? string.Empty;
            return text.Length <= width ? text.PadRight(width) : text[..width];
        }
    }

    /// <summary>
    /// Fixed-size ring buffer of per-cycle transfer samples for the sparkline. The monitor thread
    /// writes, the UI timer reads a copy; the lock is held for array copies only.
    /// </summary>
    public sealed class TrafficHistory
    {
        private readonly (double down, double up)[] _samples;
        private readonly object _lock = new object();
        private int _next;
        private int _count;

        public TrafficHistory(int capacity = 60)
        {
            _samples = new (double, double)[Math.Max(1, capacity)];
        }

        public void Add(double downKbps, double upKbps)
        {
            lock (_lock)
            {
                _samples[_next] = (downKbps, upKbps);
                _next = (_next + 1) % _samples.Length;
                if (_count < _samples.Length) _count++;
            }
        }

        /// <summary>Newest-last copy of the last <paramref name="max"/> samples.</summary>
        public (double down, double up)[] Snapshot(int max)
        {
            lock (_lock)
            {
                int take = Math.Min(Math.Min(max, _count), _samples.Length);
                var result = new (double down, double up)[take];
                int start = (_next - take + _samples.Length) % _samples.Length;
                for (int i = 0; i < take; i++)
                {
                    result[i] = _samples[(start + i) % _samples.Length];
                }
                return result;
            }
        }
    }

    public static class Monitoring
    {
        public static readonly ConcurrentDictionary<string, PeerStat> NoPeers = new();

        /// <summary>Ports that carry a screen: casting, remote desktop, screen share, camera streams.</summary>
        private static readonly int[] ScreenPorts = { 7236, 7000, 7100, 8008, 8009, 5900, 3389, 5555, 554, 8554, 1935 };

        public static bool IsScreenPort(int port)
        {
            foreach (int p in ScreenPorts)
            {
                if (p == port) return true;
            }
            return false;
        }

        public static string ServiceNameOf(int port) => port switch
        {
            7236 => "Miracast",
            7000 => "AirPlay",
            7100 => "AirPlay",
            8008 => "Chromecast",
            8009 => "Chromecast",
            5900 => "VNC",
            3389 => "RDP",
            5555 => "ADB",
            554 => "RTSP",
            8554 => "RTSP",
            1935 => "RTMP",
            53 => "DNS",
            80 => "HTTP",
            443 => "HTTPS",
            22 => "SSH",
            23 => "Telnet",
            137 => "NetBIOS",
            1900 => "SSDP",
            5353 => "mDNS",
            67 => "DHCP",
            68 => "DHCP",
            _ => "—"
        };

        public static string FormatBytes(long bytes)
        {
            if (bytes < 1024) return $"{bytes} B";
            if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
            return $"{bytes / (1024.0 * 1024.0):F1} MB";
        }

        public static string AgeText(DateTime utc)
        {
            TimeSpan age = DateTime.UtcNow - utc;
            if (age.TotalSeconds < 10) return "baru saja";
            if (age.TotalSeconds < 60) return $"{(int)age.TotalSeconds} dtk lalu";
            if (age.TotalMinutes < 60) return $"{(int)age.TotalMinutes} mnt lalu";
            return $"{(int)age.TotalHours} jam lalu";
        }

        /// <summary>
        /// Records one observed endpoint for a device. Called from the capture loop; the dictionary
        /// is concurrent so no lock is needed and the UI can read it at any time.
        /// </summary>
        public static void RecordPeer(
            ConcurrentDictionary<string, PeerStat> peers,
            string ip,
            int port,
            int packetSize,
            int ipProtocol,
            string app = null,
            string appSource = null)
        {
            if (peers == null || string.IsNullOrEmpty(ip)) return;

            // ICMP and friends carry no ports: one row per address instead of a bogus ip:0.
            if (ipProtocol != 6 && ipProtocol != 17) port = 0;
            if (port < 0) port = 0;

            var stat = peers.GetOrAdd(port > 0 ? $"{ip}:{port}" : ip, key => new PeerStat(ip, port));
            stat.Packets++;
            stat.Bytes += packetSize;
            stat.LastSeenUtc = DateTime.UtcNow;
            stat.Count(ipProtocol, port, port);   // remote port: what made this endpoint http/https

            // First name wins: a packet analyser reads the same SNI/Host for every packet in a flow.
            if (!string.IsNullOrEmpty(app) && string.IsNullOrEmpty(stat.App))
            {
                stat.App = app;
                stat.AppSource = appSource;
            }

            // Bound the map so a long session cannot grow it without limit.
            if (peers.Count > 200)
            {
                foreach (var stale in peers.Values.OrderBy(p => p.LastSeenUtc).Take(50))
                {
                    peers.TryRemove(stale.Key, out _);
                }
            }
        }

        /// <summary>
        /// Reads the app or site name out of a TCP segment: the TLS ClientHello SNI on port 443, the
        /// Host header on port 80. Both travel in the clear, which is the only reason this works.
        /// Returns null when the flow is encrypted end to end (QUIC/ECH) or carries neither.
        /// </summary>
        public static string SniffAppName(byte[] frame, int ipHeaderLength, int srcPort, int dstPort, out string source)
        {
            source = null;

            string host = SniffHost(frame, ipHeaderLength, srcPort, dstPort);
            if (string.IsNullOrEmpty(host)) return null;

            source = dstPort == 443 || srcPort == 443 ? "SNI" : "Host";
            return AppNameOf(host) ?? host;
        }

        /// <summary>Raw SNI (port 443) or Host header (port 80) of a TCP segment, before any mapping.</summary>
        public static string SniffHost(byte[] frame, int ipHeaderLength, int srcPort, int dstPort)
        {
            if (frame == null) return null;

            int l4 = 14 + ipHeaderLength;
            if (l4 + 20 > frame.Length) return null;

            int tcpHeaderLength = (frame[l4 + 12] >> 4) * 4;
            if (tcpHeaderLength < 20) return null;

            int payload = l4 + tcpHeaderLength;
            if (payload >= frame.Length) return null;
            int payloadLength = frame.Length - payload;

            if (dstPort == 443 || srcPort == 443) return TryParseTlsSni(frame, payload, payloadLength);
            if (dstPort == 80 || srcPort == 80) return TryParseHttpHost(frame, payload, payloadLength);
            return null;
        }

        /// <summary>Server name from a TLS ClientHello. Every read is bounds-checked: a truncated
        /// frame must return null, never throw.</summary>
        public static string TryParseTlsSni(byte[] data, int offset, int length)
        {
            int end = offset + length;
            if (length < 5 || end > data.Length) return null;

            int p = offset;
            if (data[p] != 0x16 || data[p + 1] != 0x03) return null;   // handshake, TLS 1.x

            int recordLength = (data[p + 3] << 8) | data[p + 4];
            p += 5;
            int recordEnd = Math.Min(Math.Min(end, data.Length), p + recordLength);

            if (p + 4 > recordEnd) return null;
            if (data[p] != 0x01) return null;                          // ClientHello

            int handshakeLength = (data[p + 1] << 16) | (data[p + 2] << 8) | data[p + 3];
            p += 4;
            recordEnd = Math.Min(recordEnd, p + handshakeLength);

            if (p + 34 > recordEnd) return null;                       // version + 32 byte random
            p += 34;

            if (p + 1 > recordEnd) return null;
            int sessionLength = data[p];
            p += 1 + sessionLength;

            if (p + 2 > recordEnd) return null;
            int cipherLength = (data[p] << 8) | data[p + 1];
            p += 2 + cipherLength;

            if (p + 1 > recordEnd) return null;
            int compressionLength = data[p];
            p += 1 + compressionLength;

            if (p + 2 > recordEnd) return null;
            int extensionsLength = (data[p] << 8) | data[p + 1];
            p += 2;
            int extensionsEnd = Math.Min(recordEnd, p + extensionsLength);

            while (p + 4 <= extensionsEnd)
            {
                int extensionType = (data[p] << 8) | data[p + 1];
                int extensionLength = (data[p + 2] << 8) | data[p + 3];
                p += 4;
                if (p + extensionLength > extensionsEnd) return null;

                if (extensionType == 0x0000 && extensionLength >= 5)
                {
                    // server_name: list length(2), then one entry of type(1) + name length(2) + name
                    int listLength = (data[p] << 8) | data[p + 1];
                    int nameLength = (data[p + 3] << 8) | data[p + 4];
                    int nameStart = p + 5;
                    if (data[p + 2] == 0 && listLength >= 3 && nameStart + nameLength <= p + extensionLength)
                    {
                        return Encoding.ASCII.GetString(data, nameStart, nameLength).Trim();
                    }
                }
                p += extensionLength;
            }
            return null;
        }

        /// <summary>Host header from a plain HTTP request.</summary>
        public static string TryParseHttpHost(byte[] data, int offset, int length)
        {
            if (length < 16) return null;

            int limit = Math.Min(offset + length, Math.Min(data.Length, offset + 1024));
            string text = Encoding.ASCII.GetString(data, offset, limit - offset);

            if (!text.StartsWith("GET ") && !text.StartsWith("POST ") && !text.StartsWith("HEAD ") &&
                !text.StartsWith("PUT ") && !text.StartsWith("OPTIONS "))
            {
                return null;
            }

            int hostIndex = text.IndexOf("Host:", StringComparison.OrdinalIgnoreCase);
            if (hostIndex < 0) return null;

            int start = hostIndex + 5;
            int lineEnd = text.IndexOf('\r', start);
            if (lineEnd < 0) lineEnd = text.IndexOf('\n', start);
            if (lineEnd < 0) lineEnd = text.Length;

            string host = text.Substring(start, lineEnd - start).Trim();
            int colon = host.IndexOf(':');
            if (colon > 0) host = host.Substring(0, colon);
            return host.Length > 0 ? host : null;
        }

        /// <summary>
        /// Name a client gives itself in a DHCP request: option 12 is that name (a phone sends the
        /// name you set on it, which is why this is the one place its real name reaches the network),
        /// option 60 the OS/vendor class ("android-dhcp-13", "iPhone OS", "MSFT 5.0").
        /// </summary>
        public static bool TryParseDhcpClient(byte[] data, int offset, int length, out string hostname, out string vendorClass)
        {
            hostname = null;
            vendorClass = null;

            if (data == null) return false;
            int end = Math.Min(offset + length, data.Length);
            if (offset + 240 > end) return false;                                  // BOOTP header + magic cookie

            if (data[offset + 236] != 0x63 || data[offset + 237] != 0x82 ||
                data[offset + 238] != 0x53 || data[offset + 239] != 0x63) return false;

            int p = offset + 240;
            while (p < end)
            {
                byte code = data[p++];
                if (code == 0) continue;                                           // pad
                if (code == 255) break;                                            // end
                if (p >= end) break;

                int optionLength = data[p++];
                if (p + optionLength > end) break;

                if (code == 12) hostname = DhcpString(data, p, optionLength);
                else if (code == 60) vendorClass = DhcpString(data, p, optionLength);
                p += optionLength;
            }
            return hostname != null || vendorClass != null;
        }

        private static string DhcpString(byte[] data, int offset, int length)
        {
            string text = Encoding.ASCII.GetString(data, offset, length).Trim('\0', ' ');
            return text.Length == 0 ? null : text;
        }

        /// <summary>
        /// Phone model out of a plain-HTTP User-Agent, or null when nothing recognisable is in it.
        /// Android pads the platform token with the model ("Android 13; SM-A546E"), Apple with the
        /// product ("iPhone; CPU iPhone OS 17_1 ..."), and both also ship the marketing name sometimes
        /// ("Redmi Note 8 Pro"). Encrypted flows carry no User-Agent, so this only fires on port 80.
        /// </summary>
        public static string TryParseUserAgent(byte[] data, int offset, int length)
        {
            if (data == null || length < 16) return null;

            int limit = Math.Min(offset + length, Math.Min(data.Length, offset + 1024));
            if (limit <= offset) return null;
            string text = Encoding.ASCII.GetString(data, offset, limit - offset);

            int index = text.IndexOf("User-Agent:", StringComparison.OrdinalIgnoreCase);
            if (index < 0) return null;

            int start = index + 11;
            int lineEnd = text.IndexOf('\r', start);
            if (lineEnd < 0) lineEnd = text.IndexOf('\n', start);
            if (lineEnd < 0) lineEnd = text.Length;

            return DeviceFromUserAgent(text.Substring(start, lineEnd - start)).name;
        }

        /// <summary>Brand plus model token of the device behind a User-Agent, or (null, null).</summary>
        public static (string name, DeviceType kind) DeviceFromUserAgent(string userAgent)
        {
            if (string.IsNullOrWhiteSpace(userAgent)) return (null, DeviceType.Unknown);

            if (userAgent.Contains("iPhone", StringComparison.OrdinalIgnoreCase)) return ("iPhone", DeviceType.Mobile);
            if (userAgent.Contains("iPad", StringComparison.OrdinalIgnoreCase)) return ("iPad", DeviceType.Tablet);

            int open = userAgent.IndexOf('(');
            int close = open >= 0 ? userAgent.IndexOf(')', open) : -1;
            string platform = open >= 0 && close > open ? userAgent.Substring(open + 1, close - open - 1) : userAgent;

            foreach (string token in platform.Split(';'))
            {
                string model = token.Trim();
                int build = model.IndexOf(" Build", StringComparison.OrdinalIgnoreCase);
                if (build > 0) model = model.Substring(0, build).Trim();   // "SM-A546E Build/TP1A…" -> "SM-A546E"

                DeviceType kind = model.Contains("Mobile", StringComparison.OrdinalIgnoreCase) ? DeviceType.Mobile : DeviceType.Unknown;
                string brand = BrandOfModelToken(model);
                if (brand != null) return ($"{brand} {model}", kind == DeviceType.Unknown ? DeviceType.Mobile : kind);
            }
            return (null, DeviceType.Unknown);
        }

        /// <summary>
        /// Model tokens that identify a brand on their own. Kept deliberately narrow: an unknown token
        /// returns null so a device is left unnamed rather than mislabelled.
        /// </summary>
        private static string BrandOfModelToken(string token)
        {
            if (string.IsNullOrEmpty(token) || token.Length < 3) return null;

            string t = token.ToUpperInvariant();
            if (t.StartsWith("BUILD") || t.StartsWith("LINUX") || t.StartsWith("ANDROID") ||
                t.StartsWith("MOZILLA") || t.StartsWith("APPLEWEBKIT") || t.StartsWith("KHTML") ||
                t.StartsWith("CHROME") || t.StartsWith("SAFARI") || t.StartsWith("GECKO")) return null;

            if (t.StartsWith("SM-") || t.StartsWith("GT-") || t.StartsWith("SC-")) return "Samsung";
            if (t.StartsWith("PIXEL") || t.Contains("NEXUS")) return "Google";
            if (t.StartsWith("CPH")) return "OPPO";
            if (t.StartsWith("RMX")) return "realme";
            if (t.StartsWith("VIVO") || (t.Length >= 5 && t[0] == 'V' && char.IsDigit(t[1]) && char.IsDigit(t[2]))) return "vivo";
            if (t.StartsWith("XT") && t.Length >= 5 && char.IsDigit(t[2])) return "Motorola";
            if (t.Contains("REDMI") || t.Contains("POCO") || t.StartsWith("MI ") || t.StartsWith("MI-")) return "Xiaomi";
            if (t.StartsWith("INFINIX")) return "Infinix";
            if (t.StartsWith("TECNO")) return "Tecno";
            if (t.StartsWith("ITEL")) return "itel";
            if (t.StartsWith("HONOR")) return "Honor";
            if (t.StartsWith("HUAWEI")) return "Huawei";
            if (HuaweiToken(t)) return "Huawei";
            if (XiaomiCode(t)) return "Xiaomi";
            return null;
        }

        /// <summary>Xiaomi model codes look like 22011119TI: eight digits then two letters.</summary>
        private static bool XiaomiCode(string token)
        {
            if (token.Length != 10) return false;
            for (int i = 0; i < 8; i++)
            {
                if (!char.IsDigit(token[i])) return false;
            }
            return char.IsLetter(token[8]) && char.IsLetter(token[9]);
        }

        /// <summary>Huawei model codes: ANE-LX1, MAR-LX1A, VOG-L29, ELS-NX9 …</summary>
        private static bool HuaweiToken(string token)
        {
            string[] prefixes = { "ANE-", "MAR-", "VOG-", "ELS-", "JNY-", "POT-", "INE-", "STK-", "FIG-", "WAS-", "LYA-", "BLA-", "CLT-", "ELE-", "VTR-", "YAL-" };
            foreach (string prefix in prefixes)
            {
                if (token.StartsWith(prefix, StringComparison.Ordinal)) return true;
            }
            return false;
        }

        // Domain patterns, most specific first. Matching the registered name is enough to label a flow.
        private static readonly (string needle, string app)[] AppPatterns =
        {
            ("googlevideo", "YouTube"), ("youtube", "YouTube"), ("ytimg", "YouTube"), ("yt3.ggpht", "YouTube"),
            ("tiktok", "TikTok"), ("musical.ly", "TikTok"), ("bytedance", "TikTok"),
            ("cdninstagram", "Instagram"), ("instagram", "Instagram"),
            ("fbcdn", "Facebook"), ("fbsbx", "Facebook"), ("facebook", "Facebook"),
            ("whatsapp", "WhatsApp"),
            ("nflxvideo", "Netflix"), ("nflxso", "Netflix"), ("netflix", "Netflix"),
            ("scdn.co", "Spotify"), ("spotify", "Spotify"),
            ("discord", "Discord"),
            ("roblox", "Roblox"),
            ("telegram", "Telegram"), ("t.me", "Telegram"),
            ("twimg", "X"), ("twitter", "X"), ("x.com", "X"),
            ("reddit", "Reddit"),
            ("github", "GitHub"),
            ("wikipedia", "Wikipedia"),
            ("shopee", "Shopee"),
            ("tokopedia", "Tokopedia"),
            ("lazada", "Lazada"),
            ("garena", "Garena"), ("mobilelegends", "Garena"),
            ("moonton", "Moonton"),
            ("krafton", "PUBG"), ("pubgmobile", "PUBG"),
            ("zoom.us", "Zoom"),
            ("teams.microsoft", "Teams"), ("office", "Microsoft"), ("microsoft", "Microsoft"), ("live.com", "Microsoft"),
            ("icloud", "Apple"), ("mzstatic", "Apple"), ("apple", "Apple"),
            ("gstatic", "Google"), ("googleapis", "Google"), ("ggpht", "Google"), ("google", "Google"),
            ("cloudflare", "Cloudflare"), ("akamaiedge", "Akamai"), ("akamai", "Akamai"),
            ("amazonaws", "Amazon"), ("cloudfront", "Amazon"),
            ("vidio", "Vidio"), ("wetv", "WeTV"), ("viu", "Viu"),
            ("disneyplus", "Disney+"), ("hbomax", "HBO Max"), ("max.com", "HBO Max"),
            ("gojek", "Gojek"), ("grab.com", "Grab"),
            ("speedtest", "Speedtest"), ("ookla", "Speedtest"),
            ("mozilla", "Mozilla"),
            ("warp", "Cloudflare WARP"), ("cloudflareclient", "Cloudflare WARP")
        };

        /// <summary>App or site label for a hostname, or null when nothing recognisable is in it.</summary>
        public static string AppNameOf(string host)
        {
            if (string.IsNullOrEmpty(host)) return null;

            string lowered = host.ToLowerInvariant();
            foreach (var (needle, app) in AppPatterns)
            {
                if (lowered.Contains(needle)) return app;
            }
            return null;
        }

        // Handset vendors' own cloud endpoints. A phone whose MAC is randomized and whose DHCP name is
        // a generic "Android-4" still calls home to its maker all day, and that hostname names the make.
        private static readonly (string needle, string brand)[] PhoneCloudPatterns =
        {
            ("xiaomi.com", "Xiaomi"), ("micloud", "Xiaomi"), ("miui.com", "Xiaomi"), ("mi.com", "Xiaomi"),
            ("samsungapps", "Samsung"), ("samsungcloud", "Samsung"), ("samsung.com", "Samsung"),
            ("allawnos", "OPPO"), ("heytapmobi", "OPPO"), ("oppomobile", "OPPO"), ("oppo.com", "OPPO"),
            ("vivoglobal", "vivo"), ("vivo.com", "vivo"),
            ("realmemobile", "realme"), ("realme.com", "realme"),
            ("hicloud", "Huawei"), ("huawei.com", "Huawei"), ("hwcloud", "Huawei"),
            ("honor.com", "Honor"),
            ("oneplus.com", "OnePlus"), ("oneplus.net", "OnePlus"),
            ("motorola.com", "Motorola"), ("moto.com", "Motorola"),
            ("transsion", "Transsion"), ("infinix", "Infinix"), ("tecno", "Tecno"),
            ("nothing.tech", "Nothing"),
            ("sonymobile", "Sony"), ("sony.net", "Sony"),
            ("asuscloud", "Asus"), ("asus.com", "Asus"),
            ("push.apple.com", "Apple"), ("courier.push", "Apple")
        };

        /// <summary>Handset make behind a hostname, or null when it says nothing about the maker.</summary>
        public static string BrandOfHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return null;

            string lowered = host.ToLowerInvariant();
            foreach (var (needle, brand) in PhoneCloudPatterns)
            {
                if (lowered.Contains(needle)) return brand;
            }
            return null;
        }

        // Address ranges of the providers that fill most of a real network's traffic. Marked "~" in
        // the UI because it is inference from the address, not something read off the wire.
        private static readonly (string prefix, string label)[] ProviderPrefixes =
        {
            ("162.159.", "Cloudflare"), ("172.64.", "Cloudflare"), ("104.16.", "Cloudflare"),
            ("104.17.", "Cloudflare"), ("104.18.", "Cloudflare"), ("188.114.", "Cloudflare"),
            ("1.1.1.1", "Cloudflare DNS"), ("1.0.0.1", "Cloudflare DNS"),
            ("142.250.", "Google"), ("172.217.", "Google"), ("216.58.", "Google"),
            ("74.125.", "Google"), ("209.85.", "Google"), ("8.8.8.8", "Google DNS"), ("8.8.4.4", "Google DNS"),
            ("157.240.", "Meta"), ("31.13.", "Meta"), ("179.60.", "Meta"),
            ("13.107.", "Microsoft"),
            ("3.", "AWS"), ("18.", "AWS"), ("34.", "AWS"), ("54.", "AWS"),
            ("17.", "Apple")
        };

        /// <summary>Provider guess from the address alone, or null when it is not a known range.</summary>
        public static string ProviderGuess(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return null;

            foreach (var (prefix, label) in ProviderPrefixes)
            {
                if (ip.StartsWith(prefix, StringComparison.Ordinal)) return label + " ~";
            }
            return null;
        }

        /// <summary>Packet totals per protocol for the filter line ("TCP 120 · UDP 30 · ...").</summary>
        public static (long tcp, long udp, long icmp, long http, long https) Totals(System.Collections.Generic.IEnumerable<PeerStat> peers)
        {
            long tcp = 0, udp = 0, icmp = 0, http = 0, https = 0;
            if (peers == null) return (0, 0, 0, 0, 0);

            foreach (var peer in peers)
            {
                tcp += peer.Tcp;
                udp += peer.Udp;
                icmp += peer.Icmp;
                http += peer.Http;
                https += peer.Https;
            }
            return (tcp, udp, icmp, http, https);
        }

        private static readonly ConcurrentDictionary<string, string> s_nameCache = new();

        public static string CachedName(string ip) =>
            s_nameCache.TryGetValue(ip, out string name) && name.Length > 0 ? name : null;

        /// <summary>Internet reachability of an address; private ones get their name from the device list.</summary>
        public static bool IsPrivateAddress(string ip)
        {
            if (!IPAddress.TryParse(ip, out var parsed)) return true;

            byte[] bytes = parsed.GetAddressBytes();
            if (bytes.Length != 4) return true;
            if (bytes[0] == 10) return true;
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
            if (bytes[0] == 192 && bytes[1] == 168) return true;
            if (bytes[0] == 169 && bytes[1] == 254) return true;
            if (bytes[0] == 127) return true;
            if (bytes[0] >= 224) return true;
            return false;
        }

        /// <summary>
        /// Names internet endpoints by reverse DNS, one lookup per address, off the UI thread. Called
        /// every refresh: lookups in flight are skipped, and a resolved name is copied onto the peer.
        /// </summary>
        public static void KickReverseDns(System.Collections.Generic.IEnumerable<PeerStat> peers)
        {
            if (peers == null) return;

            foreach (var peer in peers)
            {
                if (peer == null || string.IsNullOrEmpty(peer.Ip)) continue;
                if (IsPrivateAddress(peer.Ip)) continue;

                string cached = CachedName(peer.Ip);
                if (cached != null)
                {
                    peer.Name = cached;
                    continue;
                }
                if (s_nameCache.ContainsKey(peer.Ip)) continue;   // lookup already running

                string ip = peer.Ip;
                s_nameCache.TryAdd(ip, string.Empty);
                _ = System.Threading.Tasks.Task.Run(async () =>
                {
                    try
                    {
                        var entry = await Dns.GetHostEntryAsync(ip)
                            .WaitAsync(TimeSpan.FromMilliseconds(900)).ConfigureAwait(false);
                        string host = entry?.HostName;
                        if (!string.IsNullOrWhiteSpace(host) &&
                            !host.Equals(ip, StringComparison.OrdinalIgnoreCase))
                        {
                            s_nameCache[ip] = host;
                        }
                    }
                    catch
                    {
                        // No PTR record, or the lookup timed out: the address stays unnamed.
                    }
                });
            }
        }

        /// <summary>
        /// The endpoint that carries this device's screen, if any is being talked to. Empty when the
        /// device is not mirroring/casting anything.
        /// </summary>
        public static PeerStat ScreenPeerOf(ConcurrentDictionary<string, PeerStat> peers)
        {
            if (peers == null) return null;

            PeerStat best = null;
            foreach (var peer in peers.Values)
            {
                if (!IsScreenPort(peer.Port)) continue;
                if (best == null || peer.Bytes > best.Bytes) best = peer;
            }
            return best;
        }
    }
}