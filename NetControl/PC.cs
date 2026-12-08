using System;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.CompilerServices;
using System.Threading;
using Avalonia.Threading;

namespace NetControl
{
    public class PC : INotifyPropertyChanged
    {
        // ── Display properties (XAML bindings) ──

        public string IpDisplay => Ip?.ToString() ?? "—";
        public string MacDisplay => Mac?.ToString() ?? "—";

        /// <summary>
        /// Formatted colon-delimited MAC address (e.g. "74:D8:3E:6E:1B:C6") for tabular readability.
        /// </summary>
        public string MacFormatted
        {
            get
            {
                if (Mac == null) return "—";
                string macStr = Mac.ToString();
                if (macStr.Length == 12)
                {
                    return $"{macStr[0..2]}:{macStr[2..4]}:{macStr[4..6]}:{macStr[6..8]}:{macStr[8..10]}:{macStr[10..12]}";
                }
                return macStr;
            }
        }

        // ── Core network properties ──

        private IPAddress _ip;
        public IPAddress Ip
        {
            get => _ip;
            set { if (_ip != value) { _ip = value; OnPropertyChanged(); OnPropertyChanged(nameof(IpDisplay)); } }
        }

        private PhysicalAddress _mac;
        public PhysicalAddress Mac
        {
            get => _mac;
            set { if (_mac != value) { _mac = value; OnPropertyChanged(); OnPropertyChanged(nameof(MacDisplay)); OnPropertyChanged(nameof(MacFormatted)); OnPropertyChanged(nameof(DeviceLabel)); } }
        }

        public string Name { get; set; } = "Unknown";

        // ── Device identification ──

        private string _vendor;
        public string Vendor
        {
            get => _vendor;
            set { if (_vendor != value) { _vendor = value; OnPropertyChanged(); OnPropertyChanged(nameof(DeviceLabel)); } }
        }

        private string _hostname;
        public string Hostname
        {
            get => _hostname;
            set { if (_hostname != value) { _hostname = value; OnPropertyChanged(); OnPropertyChanged(nameof(DeviceLabel)); } }
        }

        private string _dhcpHostname;
        /// <summary>Name the device gives itself in its DHCP request — how a phone names itself.</summary>
        public string DhcpHostname
        {
            get => _dhcpHostname;
            set { if (_dhcpHostname != value) { _dhcpHostname = value; OnPropertyChanged(); OnPropertyChanged(nameof(DeviceLabel)); } }
        }

        private string _dhcpVendorClass;
        /// <summary>DHCP option 60: "android-dhcp-13", "iPhone OS", "MSFT 5.0" … names the OS family.</summary>
        public string DhcpVendorClass
        {
            get => _dhcpVendorClass;
            set { if (_dhcpVendorClass != value) { _dhcpVendorClass = value; OnPropertyChanged(); } }
        }

        private string _modelHint;
        /// <summary>Model read from a plain-HTTP User-Agent, e.g. "Samsung SM-A546E".</summary>
        public string ModelHint
        {
            get => _modelHint;
            set { if (_modelHint != value) { _modelHint = value; OnPropertyChanged(); OnPropertyChanged(nameof(DeviceLabel)); } }
        }

        private string _brandHint;
        /// <summary>Handset make read from the vendor cloud the device talks to (Xiaomi, Samsung, OPPO…).</summary>
        public string BrandHint
        {
            get => _brandHint;
            set { if (_brandHint != value) { _brandHint = value; OnPropertyChanged(); OnPropertyChanged(nameof(DeviceLabel)); } }
        }

        private DeviceType _deviceCategory = DeviceType.Unknown;
        public DeviceType DeviceCategory
        {
            get => _deviceCategory;
            set { if (_deviceCategory != value) { _deviceCategory = value; OnPropertyChanged(); OnPropertyChanged(nameof(DeviceLabel)); OnPropertyChanged(nameof(CategoryName)); } }
        }

        public string CategoryName => CategoryLabel(_deviceCategory) ?? "Perangkat";

        /// <summary>
        /// Computed display label for UI: combines device type, vendor, and hostname.
        /// Falls back to formatted MAC address when no identification is available.
        /// </summary>
        public string DeviceLabel
        {
            get
            {
                if (IsLocalPc)
                {
                    string localHostName = !string.IsNullOrEmpty(_hostname) &&
                                          !_hostname.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase) &&
                                          !IPAddress.TryParse(_hostname, out _)
                                          ? _hostname.Trim()
                                          : Environment.MachineName;

                    return TruncateWithEllipsis($"{localHostName} (Host Lokal)", 55);
                }

                string type = CategoryLabel(_deviceCategory);
                string name = FirstName(_hostname, _dhcpHostname, _modelHint);
                bool isRandomized = string.Equals(_vendor, "Randomized MAC", StringComparison.Ordinal);
                string vendor = !string.IsNullOrEmpty(_vendor) && !isRandomized ? _vendor.Trim() : null;

                // A make learned from the phone's own cloud traffic beats a bare MAC address, but it must
                // not repeat a make the name or the OUI already carries.
                if (!string.IsNullOrEmpty(_brandHint) &&
                    !string.Equals(_brandHint, vendor, StringComparison.OrdinalIgnoreCase) &&
                    (name == null || !name.Contains(_brandHint, StringComparison.OrdinalIgnoreCase)))
                {
                    type = string.IsNullOrEmpty(type) ? _brandHint : $"{type} {_brandHint}";
                }

                bool vendorRedundant = false;
                if (name != null && vendor != null)
                {
                    if (name.Contains(vendor, StringComparison.OrdinalIgnoreCase) ||
                        vendor.Contains(name, StringComparison.OrdinalIgnoreCase))
                    {
                        vendorRedundant = true;
                    }
                    else
                    {
                        var tokens = vendor.Split(new[] { ' ', ',', '-', '.', '_' }, StringSplitOptions.RemoveEmptyEntries);
                        if (tokens.Length > 0 && tokens[0].Length >= 3 && name.Contains(tokens[0], StringComparison.OrdinalIgnoreCase))
                        {
                            vendorRedundant = true;
                        }
                    }
                }

                string rawLabel;
                if (type != null && name != null && vendor != null)
                {
                    if (vendorRedundant)
                        rawLabel = $"{type} — {name}";
                    else
                        rawLabel = $"{type} — {name} ({vendor})";
                }
                else if (type != null && name != null)
                {
                    rawLabel = $"{type} — {name}";
                }
                else if (type != null && vendor != null)
                {
                    rawLabel = $"{type} ({vendor})";
                }
                else if (name != null && vendor != null)
                {
                    if (vendorRedundant)
                        rawLabel = name;
                    else
                        rawLabel = $"{name} ({vendor})";
                }
                else if (name != null)
                {
                    rawLabel = name;
                }
                else if (vendor != null)
                {
                    rawLabel = vendor;
                }
                else if (type != null)
                {
                    // A category beats a MAC address nobody can read — the MAC has its own column.
                    rawLabel = type;
                }
                else if (Mac != null)
                {
                    string macStr = Mac.ToString();
                    if (macStr.Length == 12)
                    {
                        string prefix = isRandomized ? "Acak " : "";
                        rawLabel = $"{prefix}{macStr[0..2]}:{macStr[2..4]}:{macStr[4..6]}:{macStr[6..8]}:{macStr[8..10]}:{macStr[10..12]}";
                    }
                    else
                    {
                        rawLabel = "Perangkat Tak Dikenal";
                    }
                }
                else
                {
                    rawLabel = "Perangkat Tak Dikenal";
                }

                return TruncateWithEllipsis(rawLabel, 55);
            }
        }

        /// <summary>
        /// First name that is actually a name: what the resolver heard (mDNS/NetBIOS/DNS), then the
        /// device's own DHCP name, then the model from its User-Agent. A phone only ever shows up in
        /// the last two, which is why a randomized-MAC phone used to read as "Acak xx:xx:…".
        /// </summary>
        private static string FirstName(params string[] candidates)
        {
            foreach (string candidate in candidates)
            {
                if (string.IsNullOrWhiteSpace(candidate)) continue;

                string trimmed = candidate.Trim();
                if (trimmed.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase)) continue;
                if (IPAddress.TryParse(trimmed, out _)) continue;
                return trimmed;
            }
            return null;
        }

        /// <summary>Indonesian display name for a device category (null when still unknown).</summary>
        public static string CategoryLabel(DeviceType category) => category switch
        {
            DeviceType.Router => "Router",
            DeviceType.Desktop => "Komputer",
            DeviceType.Mobile => "Ponsel",
            DeviceType.Tablet => "Tablet",
            DeviceType.SmartTV => "Smart TV",
            DeviceType.Console => "Konsol",
            DeviceType.IoT => "IoT",
            DeviceType.Printer => "Printer",
            DeviceType.NetworkInfra => "Infrastruktur Jaringan",
            _ => null
        };

        private static string TruncateWithEllipsis(string value, int maxLen = 55)
        {
            if (string.IsNullOrEmpty(value) || value.Length <= maxLen) return value;
            return string.Concat(value.AsSpan(0, maxLen - 1), "…");
        }

        private bool _redirect = false;
        public bool Redirect
        {
            get => _redirect;
            set
            {
                if (CanControl && _redirect != value)
                {
                    _redirect = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(IsThrottlingEnabled));
                    if (_redirect && _block)
                    {
                        _block = false;
                        OnPropertyChanged(nameof(Block));
                    }
                }
            }
        }

        private bool _block = false;
        public bool Block
        {
            get => _block;
            set
            {
                if (CanControl && _block != value)
                {
                    _block = value;
                    OnPropertyChanged();
                    if (_block && _redirect)
                    {
                        _redirect = false;
                        OnPropertyChanged(nameof(Redirect));
                        OnPropertyChanged(nameof(IsThrottlingEnabled));
                    }
                }
            }
        }

        private int _bandwidthLimitKb = 0;
        /// <summary>Allowed bandwidth limit in KB/s (0 = Unlimited).</summary>
        public int BandwidthLimitKb
        {
            get => _bandwidthLimitKb;
            set
            {
                int clamped = Math.Max(0, value);
                if (_bandwidthLimitKb != clamped)
                {
                    _bandwidthLimitKb = clamped;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(BandwidthLimitDisplay));
                }
            }
        }

        public string BandwidthLimitDisplay => _bandwidthLimitKb == 0 ? "Tanpa batas" : $"{_bandwidthLimitKb} KB/s";

        private bool _isGateway;
        public bool IsGateway
        {
            get => _isGateway;
            set
            {
                if (_isGateway != value)
                {
                    _isGateway = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(CanControl));
                    OnPropertyChanged(nameof(IsThrottlingEnabled));
                    OnPropertyChanged(nameof(HasRoleBadge));
                    OnPropertyChanged(nameof(RoleBadgeText));
                }
            }
        }

        private bool _isLocalPc;
        public bool IsLocalPc
        {
            get => _isLocalPc;
            set
            {
                if (_isLocalPc != value)
                {
                    _isLocalPc = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(CanControl));
                    OnPropertyChanged(nameof(IsThrottlingEnabled));
                    OnPropertyChanged(nameof(HasRoleBadge));
                    OnPropertyChanged(nameof(RoleBadgeText));
                }
            }
        }

        public bool HasRoleBadge => IsLocalPc || IsGateway;
        public string RoleBadgeText => IsLocalPc ? "YOU" : (IsGateway ? "GATEWAY" : "");

        public bool CanControl => !IsLocalPc && !IsGateway;

        public bool IsThrottlingEnabled => CanControl && _redirect;

        // ── Tracking ──

        private DateTime _timeSinceLastArp = DateTime.Now;
        public DateTime TimeSinceLastArp
        {
            get => _timeSinceLastArp;
            set
            {
                if (_timeSinceLastArp != value)
                {
                    _timeSinceLastArp = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(LastSeenDisplay));
                }
            }
        }

        /// <summary>
        /// Reader-facing liveness of the device: "Now" right after hearing from it, then the age.
        /// Rows go stale on their own because the engine prunes anything silent past 120 s.
        /// </summary>
        public string LastSeenDisplay
        {
            get
            {
                TimeSpan age = DateTime.Now - _timeSinceLastArp;
                if (age < TimeSpan.Zero) age = TimeSpan.Zero;
                if (age.TotalSeconds < 10) return "Baru saja";
                if (age.TotalSeconds < 60) return $"{(int)age.TotalSeconds} dtk";
                if (age.TotalMinutes < 60) return $"{(int)age.TotalMinutes} mnt";
                return $"{(int)age.TotalHours} jam";
            }
        }

        /// <summary>Re-evaluates the age label without pretending the device was just seen.</summary>
        public void RefreshLastSeenDisplay() => OnPropertyChanged(nameof(LastSeenDisplay));

        // ── Per-device monitoring (traffic detail + screen source) ──

        /// <summary>Remote endpoints this device talked to, filled by the capture loop.</summary>
        public ConcurrentDictionary<string, PeerStat> Peers { get; } = new();

        /// <summary>Traffic history for the sparkline, one sample per monitor cycle.</summary>
        public TrafficHistory History { get; } = new TrafficHistory();

        /// <summary>Latest sparkline: newest sample last, down/up pairs.</summary>
        public (double down, double up)[] HistorySamples(int max = 60) => History.Snapshot(max);

        /// <summary>Endpoint carrying this device's screen, or null when it mirrors nothing.</summary>
        public PeerStat ScreenPeer
        {
            get
            {
                var peer = Monitoring.ScreenPeerOf(Peers);
                return peer != null && peer.Bytes > 0 ? peer : null;
            }
        }

        public bool HasScreenPeer => ScreenPeer != null;

        public string ScreenPeerDescription =>
            ScreenPeer is PeerStat p ? $"{p.Service} — {p.Ip}:{p.Port} ({Monitoring.FormatBytes(p.Bytes)})" : "—";

        /// <summary>
        /// Re-reads peers/screen state and raises change notifications for the detail panel.
        /// Called by the UI timer, not by the capture loop — the properties are computed, so this
        /// is what makes them re-evaluate.
        /// </summary>
        public void RefreshMonitorState()
        {
            OnPropertyChanged(nameof(ScreenPeerDescription));
            OnPropertyChanged(nameof(HasScreenPeer));
        }

        private long _bytesSent;
        private long _bytesReceived;

        /// <summary>Bytes sent in current monitoring cycle.</summary>
        public long BytesSent
        {
            get => Interlocked.Read(ref _bytesSent);
            set => Interlocked.Exchange(ref _bytesSent, value);
        }

        /// <summary>Bytes received in current monitoring cycle.</summary>
        public long BytesReceived
        {
            get => Interlocked.Read(ref _bytesReceived);
            set => Interlocked.Exchange(ref _bytesReceived, value);
        }

        public void AddBytesSent(long count) => Interlocked.Add(ref _bytesSent, count);
        public void AddBytesReceived(long count) => Interlocked.Add(ref _bytesReceived, count);

        public (long rx, long tx) ResetByteAccumulators()
        {
            long rx = Interlocked.Exchange(ref _bytesReceived, 0);
            long tx = Interlocked.Exchange(ref _bytesSent, 0);
            return (rx, tx);
        }

        // ── Smoothed Rate Tracking Properties ──

        private double _downloadSpeedKbps = 0.0;
        public double DownloadSpeedKbps
        {
            get => _downloadSpeedKbps;
            set
            {
                if (Math.Abs(_downloadSpeedKbps - value) > 0.01)
                {
                    _downloadSpeedKbps = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(DownloadSpeedFormatted));
                    OnPropertyChanged(nameof(DownloadSpeed));
                    OnPropertyChanged(nameof(HasActiveTraffic));
                    OnPropertyChanged(nameof(HasActiveDownload));
                    OnPropertyChanged(nameof(DownloadTrafficBrushHex));
                    OnPropertyChanged(nameof(TrafficBrushHex));
                }
            }
        }

        private double _uploadSpeedKbps = 0.0;
        public double UploadSpeedKbps
        {
            get => _uploadSpeedKbps;
            set
            {
                if (Math.Abs(_uploadSpeedKbps - value) > 0.01)
                {
                    _uploadSpeedKbps = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(UploadSpeedFormatted));
                    OnPropertyChanged(nameof(DownloadSpeed));
                    OnPropertyChanged(nameof(HasActiveTraffic));
                    OnPropertyChanged(nameof(HasActiveUpload));
                    OnPropertyChanged(nameof(UploadTrafficBrushHex));
                    OnPropertyChanged(nameof(TrafficBrushHex));
                }
            }
        }

        public string DownloadSpeedFormatted => FormatSpeed(_downloadSpeedKbps);
        public string UploadSpeedFormatted => FormatSpeed(_uploadSpeedKbps);

        // ── Bindable download / combined speed ──

        private string _downloadSpeed = "—";
        public string DownloadSpeed
        {
            get => _downloadSpeed;
            set
            {
                if (_downloadSpeed != value)
                {
                    _downloadSpeed = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(HasActiveTraffic));
                    OnPropertyChanged(nameof(TrafficBrushHex));
                }
            }
        }

        public bool HasActiveTraffic => _downloadSpeedKbps >= 0.1 || _uploadSpeedKbps >= 0.1 || (!string.IsNullOrEmpty(_downloadSpeed) && _downloadSpeed != "—" && !_downloadSpeed.Contains("0 KB/s"));
        public bool HasActiveDownload => _downloadSpeedKbps >= 0.1;
        public bool HasActiveUpload => _uploadSpeedKbps >= 0.1;

        public string DownloadTrafficBrushHex => HasActiveDownload ? "#34D399" : "#64748B";
        public string UploadTrafficBrushHex => HasActiveUpload ? "#A78BFA" : "#64748B";
        public string TrafficBrushHex => HasActiveTraffic ? "#34D399" : "#64748B";

        public void UpdateTransferRates(double downloadKbps, double uploadKbps)
        {
            double down = downloadKbps < 0.05 ? 0.0 : downloadKbps;
            double up = uploadKbps < 0.05 ? 0.0 : uploadKbps;

            string prevDownText = FormatSpeed(_downloadSpeedKbps);
            string prevUpText = FormatSpeed(_uploadSpeedKbps);
            string newDownText = FormatSpeed(down);
            string newUpText = FormatSpeed(up);

            bool textChanged = prevDownText != newDownText || prevUpText != newUpText;
            bool rateChanged = Math.Abs(_downloadSpeedKbps - down) > 0.05 || Math.Abs(_uploadSpeedKbps - up) > 0.05;

            if (textChanged || rateChanged)
            {
                _downloadSpeedKbps = down;
                _uploadSpeedKbps = up;
                _downloadSpeed = $"↓{newDownText} ↑{newUpText}";

                OnPropertyChanged(nameof(DownloadSpeedKbps));
                OnPropertyChanged(nameof(UploadSpeedKbps));
                OnPropertyChanged(nameof(DownloadSpeedFormatted));
                OnPropertyChanged(nameof(UploadSpeedFormatted));
                OnPropertyChanged(nameof(DownloadSpeed));
                OnPropertyChanged(nameof(HasActiveTraffic));
                OnPropertyChanged(nameof(HasActiveDownload));
                OnPropertyChanged(nameof(HasActiveUpload));
                OnPropertyChanged(nameof(DownloadTrafficBrushHex));
                OnPropertyChanged(nameof(UploadTrafficBrushHex));
                OnPropertyChanged(nameof(TrafficBrushHex));
            }
        }

        public static string FormatSpeed(double kbps)
        {
            if (kbps < 0.1) return "0 KB/s";
            if (kbps >= 1024.0) return $"{kbps / 1024.0:F1} MB/s";
            return $"{kbps:F1} KB/s";
        }

        // ── INotifyPropertyChanged ──

        public event PropertyChangedEventHandler PropertyChanged;

        protected void OnPropertyChanged([CallerMemberName] string propertyName = null)
        {
            var handler = PropertyChanged;
            if (handler == null) return;

            if (Dispatcher.UIThread != null && !Dispatcher.UIThread.CheckAccess())
            {
                try
                {
                    Dispatcher.UIThread.Post(() => handler(this, new PropertyChangedEventArgs(propertyName)), DispatcherPriority.Background);
                }
                catch
                {
                    handler(this, new PropertyChangedEventArgs(propertyName));
                }
            }
            else
            {
                handler(this, new PropertyChangedEventArgs(propertyName));
            }
        }
    }
}