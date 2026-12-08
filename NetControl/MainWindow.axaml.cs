using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;
using SharpPcap.LibPcap;
using System;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Net;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading.Tasks;

namespace NetControl
{
    public partial class MainWindow : Window, INotifyPropertyChanged
    {
        private CArp _engine;
        private IDeviceIdentifierService _identifierService;
        public ObservableCollection<PC> DetectedPCs { get; set; }

        // ── Dashboard Metrics Properties ──

        private int _totalDevicesCount = 0;
        public int TotalDevicesCount
        {
            get => _totalDevicesCount;
            set
            {
                if (_totalDevicesCount != value)
                {
                    _totalDevicesCount = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(HasNoDevices));
                    OnPropertyChanged(nameof(HasDevices));
                }
            }
        }

        public bool HasNoDevices => _totalDevicesCount == 0;
        public bool HasDevices => _totalDevicesCount > 0;

        private int _spoofedCount = 0;
        public int SpoofedCount
        {
            get => _spoofedCount;
            set { if (_spoofedCount != value) { _spoofedCount = value; OnPropertyChanged(); } }
        }

        private int _blockedCount = 0;
        public int BlockedCount
        {
            get => _blockedCount;
            set { if (_blockedCount != value) { _blockedCount = value; OnPropertyChanged(); } }
        }

        private string _gatewayIpDisplay = "—";
        public string GatewayIpDisplay
        {
            get => _gatewayIpDisplay;
            set { if (_gatewayIpDisplay != value) { _gatewayIpDisplay = value; OnPropertyChanged(); } }
        }

        // ── Warning & Disclaimer Banner Properties ──

        private bool _isElevationWarningVisible;
        public bool IsElevationWarningVisible
        {
            get => _isElevationWarningVisible;
            set { if (_isElevationWarningVisible != value) { _isElevationWarningVisible = value; OnPropertyChanged(); } }
        }

        private string _elevationGuidance = string.Empty;
        public string ElevationGuidance
        {
            get => _elevationGuidance;
            set { if (_elevationGuidance != value) { _elevationGuidance = value; OnPropertyChanged(); } }
        }

        private bool _isDisclaimerVisible = true;
        public bool IsDisclaimerVisible
        {
            get => _isDisclaimerVisible;
            set { if (_isDisclaimerVisible != value) { _isDisclaimerVisible = value; OnPropertyChanged(); } }
        }

        // ── Per-Device Monitor Panel State ──

        private PC _selectedDevice;
        private DispatcherTimer _monitorTimer;
        private PcList _pcList;
        private string _localIpText = string.Empty;
        private string _gatewayIpText = string.Empty;
        private TrafficFilter _monitorFilter = TrafficFilter.All;

        private string _monitorTotalsText = "TCP 0 · UDP 0 · ICMP 0 · HTTP 0 · HTTPS 0 pkt";
        public string MonitorTotalsText
        {
            get => _monitorTotalsText;
            set { if (_monitorTotalsText != value) { _monitorTotalsText = value; OnPropertyChanged(); } }
        }

        private string _monitorHeader = "—";
        public string MonitorHeader
        {
            get => _monitorHeader;
            set { if (_monitorHeader != value) { _monitorHeader = value; OnPropertyChanged(); } }
        }

        private string _monitorDetail = "Pilih satu perangkat di tabel untuk memonitor trafiknya.";
        public string MonitorDetail
        {
            get => _monitorDetail;
            set { if (_monitorDetail != value) { _monitorDetail = value; OnPropertyChanged(); } }
        }

        private string _monitorRateText = "↓ 0 KB/s   ↑ 0 KB/s";
        public string MonitorRateText
        {
            get => _monitorRateText;
            set { if (_monitorRateText != value) { _monitorRateText = value; OnPropertyChanged(); } }
        }

        private string _screenPeerText = "—";
        public string ScreenPeerText
        {
            get => _screenPeerText;
            set { if (_screenPeerText != value) { _screenPeerText = value; OnPropertyChanged(); } }
        }

        public bool HasScreenPeer => _selectedDevice?.HasScreenPeer == true;

        public string ScreenHint =>
            "Cast/Miracast/AirPlay butuh penerima (Windows: Win+K). VNC, RDP, dan ADB dibuka lewat viewer masing-masing. " +
            "Pixel layar tidak bisa diambil mentah dari ARP/MITM — yang bisa dideteksi adalah koneksi sumber layarnya.";

        private Geometry _downloadSparkGeometry;
        public Geometry DownloadSparkGeometry
        {
            get => _downloadSparkGeometry;
            set { if (_downloadSparkGeometry != value) { _downloadSparkGeometry = value; OnPropertyChanged(); } }
        }

        private Geometry _uploadSparkGeometry;
        public Geometry UploadSparkGeometry
        {
            get => _uploadSparkGeometry;
            set { if (_uploadSparkGeometry != value) { _uploadSparkGeometry = value; OnPropertyChanged(); } }
        }

        /// <summary>Row selected in the device table becomes the monitored device.</summary>
        public void OnPcSelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            _selectedDevice = (sender as ListBox)?.SelectedItem as PC;
            OnPropertyChanged(nameof(HasScreenPeer));
            RefreshMonitorPanel();
        }

        /// <summary>
        /// Rail switches the visible view. Both views stay in the tree, so the chart and map keep
        /// their canvas sizes and the per-second refresh never needs to re-resolve them.
        /// </summary>
        public void OnRailSelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            int index = (sender as ListBox)?.SelectedIndex ?? 0;
            var devices = FindOrNull<Control>("ViewDevices");
            var traffic = FindOrNull<Control>("ViewTraffic");
            if (devices != null) devices.IsVisible = index == 0;
            if (traffic != null) traffic.IsVisible = index != 0;
        }

        /// <summary>Protocol filter for the endpoint list (Semua / TCP / UDP / ICMP / HTTP / HTTPS).</summary>
        public void OnMonitorFilterChanged(object sender, SelectionChangedEventArgs e)
        {
            // Triggered from XAML before this panel's name scope exists, so use the sender, not FindControl.
            int index = (sender as ComboBox)?.SelectedIndex ?? 0;
            _monitorFilter = (TrafficFilter)Math.Clamp(index, 0, (int)TrafficFilter.Https);
            RefreshMonitorPanel();
        }

        /// <summary>
        /// Human label for an endpoint address: the identified device on the LAN, this host, the
        /// gateway, or the reverse-DNS name for an internet address.
        /// </summary>
        private string NameFor(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return "—";

            if (IPAddress.TryParse(ip, out var parsed))
            {
                PC known = _pcList?.GetDeviceByIp(parsed);
                if (known != null)
                {
                    if (known.IsLocalPc) return "Perangkat ini";
                    if (known.IsGateway) return "Gateway (router)";
                    return known.DeviceLabel;
                }
            }

            if (string.Equals(ip, _localIpText, StringComparison.Ordinal)) return "Perangkat ini";
            if (string.Equals(ip, _gatewayIpText, StringComparison.Ordinal)) return "Gateway (router)";

            return Monitoring.CachedName(ip) ?? "—";
        }

        /// <summary>
        /// Rebuilds the detail panel for the monitored device: sparkline from the history ring
        /// buffer, endpoint table, and the screen-source line.
        /// </summary>
        private void RefreshMonitorPanel()
        {
            var pc = _selectedDevice;
            if (pc == null)
            {
                MonitorDetail = "Pilih satu perangkat di tabel untuk memonitor trafiknya.";
                ScreenPeerText = "—";
                DownloadSparkGeometry = null;
                UploadSparkGeometry = null;
                RenderConnectionMap(new List<PeerStat>());   // keep the map box from sitting blank
                return;
            }

            pc.RefreshMonitorState();

            // Peers: name them (device list / reverse DNS), total the protocols, then apply the filter.
            var peers = pc.Peers.Values.ToList();
            Monitoring.KickReverseDns(peers);

            var (tcp, udp, icmp, http, https) = Monitoring.Totals(peers);
            MonitorTotalsText = $"TCP {tcp} · UDP {udp} · ICMP {icmp} · HTTP {http} · HTTPS {https} pkt";

            var samples = pc.HistorySamples(60);
            double peak = 1;
            foreach (var (down, up) in samples)
            {
                if (down > peak) peak = down;
                if (up > peak) peak = up;
            }

            // The chart canvas is sized in XAML (the 60s panel is wider than the old strip);
            // fall back to the original 232x52 if it is missing.
            var spark = FindOrNull<Canvas>("SparkCanvas");
            double chartWidth = spark is { Width: > 0 } ? spark.Width : 232;
            double chartHeight = spark is { Height: > 0 } ? spark.Height : 52;

            DownloadSparkGeometry = BuildSparkline(samples, s => s.down, peak, chartWidth, chartHeight);
            UploadSparkGeometry = BuildSparkline(samples, s => s.up, peak, chartWidth, chartHeight);

            RenderConnectionMap(peers);

            MonitorHeader = $"{pc.IpDisplay} — {pc.DeviceLabel}";
            MonitorRateText = $"↓ {pc.DownloadSpeedFormatted}   ↑ {pc.UploadSpeedFormatted}";
            var rows = peers.Where(p => p.Matches(_monitorFilter))
                            .OrderByDescending(p => p.Bytes)
                            .Take(8)
                            .Select(p => p.Display(NameFor(p.Ip)))
                            .ToList();

            MonitorDetail = rows.Count > 0
                ? string.Join("\n", rows)
                : (_monitorFilter == TrafficFilter.All
                    ? "Belum ada peer terlihat. Trafik perangkat ini belum terekam."
                    : "Tidak ada paket yang cocok dengan filter ini.");
            ScreenPeerText = pc.HasScreenPeer
                ? pc.ScreenPeerDescription
                : "Tidak ada aktivitas casting / remote-desktop terlihat pada perangkat ini.";
            OnPropertyChanged(nameof(HasScreenPeer));
        }

        /// <summary>
        /// Lookup that can miss: FindControl throws while the XAML is still being populated (no name
        /// scope yet), and handlers like the filter's SelectionChanged run exactly then.
        /// </summary>
        private T FindOrNull<T>(string name) where T : Control
        {
            try { return this.FindControl<T>(name); }
            catch (InvalidOperationException) { return null; }
        }

        /// <summary>
        /// Draws the live map: the device on the left, its busiest endpoints fanned out on the right,
        /// link weight by traffic, colour by protocol. Rebuilt each tick; six nodes is cheap.
        /// </summary>
        private void RenderConnectionMap(List<PeerStat> peers)
        {
            var canvas = FindOrNull<Canvas>("ConnectionMapCanvas");
            if (canvas == null) return;

            canvas.Children.Clear();

            double width = canvas.Width;
            double height = canvas.Height;
            double centerY = height / 2;

            var nodes = ConnectionMap.Build(peers, width, height, peer => NameFor(peer.Ip));
            if (nodes.Count == 0)
            {
                canvas.Children.Add(new TextBlock
                {
                    Text = "Belum ada koneksi",
                    FontSize = 11,
                    Foreground = new SolidColorBrush(Color.Parse("#94A3B8"))
                });
                Canvas.SetLeft(canvas.Children[0] as Control, 14);
                Canvas.SetTop(canvas.Children[0] as Control, centerY - 8);
                return;
            }

            var lines = new Avalonia.Controls.Shapes.Path
            {
                Stroke = new SolidColorBrush(Color.Parse("#33FFFFFF")),
                StrokeThickness = 1
            };
            var geometry = new StreamGeometry();
            using (var context = geometry.Open())
            {
                foreach (var node in nodes)
                {
                    context.BeginFigure(new Point(ConnectionMap.DeviceX, centerY), false);
                    context.LineTo(new Point(node.X, node.Y));
                }
            }
            lines.Data = geometry;
            canvas.Children.Add(lines);

            var device = new Avalonia.Controls.Shapes.Ellipse
            {
                Width = ConnectionMap.DeviceRadius * 2,
                Height = ConnectionMap.DeviceRadius * 2,
                Fill = new SolidColorBrush(Color.Parse("#38BDF8"))
            };
            Canvas.SetLeft(device, ConnectionMap.DeviceX - ConnectionMap.DeviceRadius);
            Canvas.SetTop(device, centerY - ConnectionMap.DeviceRadius);
            canvas.Children.Add(device);

            foreach (var node in nodes)
            {
                var color = new SolidColorBrush(Color.Parse(node.ColorHex));

                var dot = new Avalonia.Controls.Shapes.Ellipse
                {
                    Width = node.Radius * 2,
                    Height = node.Radius * 2,
                    Fill = color,
                    Opacity = 0.9
                };
                Canvas.SetLeft(dot, node.X - node.Radius);
                Canvas.SetTop(dot, node.Y - node.Radius);
                canvas.Children.Add(dot);

                var label = new TextBlock
                {
                    Text = node.Label,
                    FontSize = 10.5,
                    Width = node.X - 46,
                    TextAlignment = TextAlignment.Right,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                    Foreground = new SolidColorBrush(Color.Parse("#B3FFFFFF"))
                };
                Canvas.SetLeft(label, 8);
                Canvas.SetTop(label, node.Y - 8);
                canvas.Children.Add(label);
            }
        }

        /// <summary>Maps a sample series onto the chart canvas, newest sample at the right edge.</summary>
        private static Geometry BuildSparkline((double down, double up)[] samples, Func<(double down, double up), double> pick, double peak, double width, double height)
        {
            var geometry = new StreamGeometry();

            using (var context = geometry.Open())
            {
                if (samples.Length == 0)
                {
                    context.BeginFigure(new Point(0, height), false);
                    context.LineTo(new Point(width, height));
                    return geometry;
                }

                double step = samples.Length > 1 ? width / (samples.Length - 1) : 0;
                context.BeginFigure(new Point(0, SparkY(pick(samples[0]), peak, height)), false);
                for (int i = 1; i < samples.Length; i++)
                {
                    context.LineTo(new Point(i * step, SparkY(pick(samples[i]), peak, height)));
                }
            }
            return geometry;
        }

        public static double SparkY(double value, double peak, double height)
        {
            double ratio = peak <= 0 ? 0 : Math.Clamp(value / peak, 0, 1);
            return height - ratio * height;
        }

        /// <summary>Opens whatever carries the monitored device's screen, if anything does.</summary>
        public void OnOpenScreenClick(object sender, RoutedEventArgs e)
        {
            var peer = _selectedDevice?.ScreenPeer;
            if (peer == null)
            {
                SetStatus("Belum ada sumber layar terdeteksi untuk perangkat ini.", "warning");
                return;
            }

            try
            {
                switch (peer.Port)
                {
                    case 3389:
                        Process.Start(new ProcessStartInfo("mstsc", $"/v:{peer.Ip}") { UseShellExecute = true });
                        break;
                    case 5900:
                        Process.Start(new ProcessStartInfo($"vnc://{peer.Ip}") { UseShellExecute = true });
                        break;
                    case 5555:
                        Process.Start(new ProcessStartInfo("cmd.exe", $"/k adb connect {peer.Ip}:5555") { UseShellExecute = true });
                        break;
                    case 7236:
                    case 7000:
                    case 7100:
                        SetStatus($"{peer.Service} aktif di {peer.Ip}:{peer.Port}. Miracast/AirPlay butuh penerima — di Windows tekan Win+K lalu pilih perangkatnya.", "info");
                        return;
                    default:
                        Process.Start(new ProcessStartInfo($"http://{peer.Ip}") { UseShellExecute = true });
                        break;
                }
                SetStatus($"Membuka {peer.Service} di {peer.Ip}:{peer.Port}...", "info");
            }
            catch (Exception ex)
            {
                SetStatus($"Gagal membuka {peer.Service}: {ex.Message}", "error");
            }
        }

        public MainWindow()
        {
            InitializeComponent();
            DataContext = this;

            // Proactively verify privileges and capabilities
            bool elevated = PrivilegeDetector.IsElevated();
            bool hasCaps = PrivilegeDetector.HasCaptureCapabilities();
            if (!elevated && !hasCaps)
            {
                IsElevationWarningVisible = true;
                ElevationGuidance = PrivilegeDetector.GetElevationGuidance();
            }

            DetectedPCs = new ObservableCollection<PC>();
            DetectedPCs.CollectionChanged += OnDetectedPcsCollectionChanged;

            var listBox = this.FindControl<ListBox>("PcListBox");
            if (listBox != null)
            {
                listBox.ItemsSource = DetectedPCs;
            }

            AppDomain.CurrentDomain.ProcessExit += (s, e) => Cleanup();

            try
            {
                System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += (s, e) =>
                {
                    Dispatcher.UIThread.InvokeAsync(LoadInterfaces);
                };
            }
            catch { }

            LoadInterfaces();

            // One refresh per second, only for the selected device — the capture loop stays untouched.
            _monitorTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _monitorTimer.Tick += (s, e) => RefreshMonitorPanel();
            _monitorTimer.Start();

            if (IsElevationWarningVisible)
            {
                SetStatus("Peringatan: butuh hak administrator (atau CAP_NET_RAW di Linux).", "warning");
            }
        }

        public void OnDismissDisclaimerClick(object sender, RoutedEventArgs e)
        {
            IsDisclaimerVisible = false;
        }

        private void OnDetectedPcsCollectionChanged(object sender, NotifyCollectionChangedEventArgs e)
        {
            if (e.NewItems != null)
            {
                foreach (PC pc in e.NewItems)
                {
                    pc.PropertyChanged += OnPcPropertyChanged;
                    if (pc.IsGateway && pc.Ip != null)
                    {
                        GatewayIpDisplay = pc.Ip.ToString();
                    }
                }
            }

            if (e.OldItems != null)
            {
                foreach (PC pc in e.OldItems)
                {
                    pc.PropertyChanged -= OnPcPropertyChanged;
                    if (ReferenceEquals(pc, _selectedDevice))
                    {
                        _selectedDevice = null;
                        RefreshMonitorPanel();
                    }
                }
            }

            RecalculateDashboardMetrics();
        }

        private void OnPcPropertyChanged(object sender, PropertyChangedEventArgs e)
        {
            if (e.PropertyName == nameof(PC.Redirect) ||
                e.PropertyName == nameof(PC.Block) ||
                e.PropertyName == nameof(PC.IsGateway))
            {
                RecalculateDashboardMetrics();
            }
        }

        private void RecalculateDashboardMetrics()
        {
            TotalDevicesCount = DetectedPCs.Count;
            SpoofedCount = DetectedPCs.Count(p => p.Redirect);
            BlockedCount = DetectedPCs.Count(p => p.Block);

            var gateway = DetectedPCs.FirstOrDefault(p => p.IsGateway);
            if (gateway?.Ip != null)
            {
                GatewayIpDisplay = gateway.Ip.ToString();
            }
        }

        private void LoadInterfaces()
        {
            try
            {
                // Only offer adapters that can actually hold hosts, LAN adapter first: the raw
                // \Device\NPF_{GUID} paths made it easy to scan a Bluetooth or VirtualBox shim.
                var validDevices = NetInterfaceOption.Candidates(
                    SharpPcap.CaptureDeviceList.Instance.OfType<LibPcapLiveDevice>());

                var combo = this.FindControl<ComboBox>("NetInterfacesBox");
                if (combo != null)
                {
                    combo.ItemsSource = validDevices;

                    if (validDevices.Count > 0)
                    {
                        combo.SelectedIndex = 0;
                        SetStatus($"{validDevices.Count} antarmuka jaringan terdeteksi. Terpilih: {validDevices[0].Label}", "success");
                    }
                    else
                    {
                        SetStatus("Tidak ada antarmuka jaringan yang bisa dipakai.", "warning");
                    }
                }
            }
            catch (Exception ex)
            {
                SetStatus($"Gagal memuat antarmuka: {ex.Message}", "error");
            }
        }

        public async void OnScanClick(object sender, RoutedEventArgs e)
        {
            var option = this.FindControl<ComboBox>("NetInterfacesBox")?.SelectedItem as NetInterfaceOption;
            var device = option?.Device;
            if (device == null)
            {
                SetStatus("Pilih antarmuka jaringan dulu.", "warning");
                return;
            }

            var btnScan = this.FindControl<Button>("BtnScan");
            var btnSpoof = this.FindControl<Button>("BtnSpoof");
            var spoofText = this.FindControl<TextBlock>("SpoofButtonText");
            var spoofIcon = this.FindControl<Avalonia.Controls.PathIcon>("SpoofButtonIcon");

            if (btnScan != null) btnScan.IsEnabled = false;
            if (btnSpoof != null) btnSpoof.IsEnabled = false;

            // If engine exists, stop previous operations asynchronously
            if (_engine != null || _identifierService != null)
            {
                SetStatus("Menghentikan pemindaian sebelumnya & melepas resource jaringan...", "warning");
                var oldEngine = _engine;
                var oldIdService = _identifierService;
                if (oldEngine != null)
                {
                    oldEngine.OnInterfaceDisconnected -= OnEngineInterfaceDisconnected;
                }
                _engine = null;
                _identifierService = null;

                await Task.Run(() =>
                {
                    try
                    {
                        oldIdService?.StopMdnsListener();
                        oldIdService?.Dispose();
                        oldEngine?.StopArpListener();
                        oldEngine?.StopDiscovery();
                        oldEngine?.StopSpoofing();
                        oldEngine?.StopTrafficMonitor();
                        oldEngine?.Dispose();
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"[CLEANUP ERROR] {ex.Message}");
                    }
                });

                if (btnSpoof != null)
                {
                    btnSpoof.Classes.Clear();
                    btnSpoof.Classes.Add("danger");
                }
                if (spoofText != null) spoofText.Text = "Mulai spoof ARP";
                if (spoofIcon != null && Application.Current?.Resources.TryGetResource("IconZap", null, out var zapGeom) == true)
                {
                    spoofIcon.Data = zapGeom as Geometry;
                }
            }

            DetectedPCs.Clear();
            GatewayIpDisplay = "—";

            try
            {
                SetStatus("Menyiapkan pemindaian jaringan...", "info");

                var deviceList = new PcList();
                deviceList.SetOnDeviceAdded((newPc) =>
                {
                    Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        DetectedPCs.Add(newPc);
                        SetStatus($"{DetectedPCs.Count} perangkat terdeteksi di jaringan.", "success");
                    });
                });

                deviceList.SetOnDeviceRemoved((removedPc) =>
                {
                    Dispatcher.UIThread.InvokeAsync(() => DetectedPCs.Remove(removedPc));
                });

                CArp newEngine = null;
                IDeviceIdentifierService newIdService = null;

                await Task.Run(() =>
                {
                    newEngine = new CArp(device, deviceList);
                    newIdService = new DeviceIdentifierService(device, deviceList);
                    deviceList.SetIdentifierService(newIdService);

                    newEngine.StartArpListener();
                    newEngine.StartArpDiscovery();
                    newEngine.StartTrafficMonitor();
                    newIdService.StartMdnsListener();
                });

                _pcList = deviceList;
                _engine = newEngine;
                _identifierService = newIdService;
                _engine.OnInterfaceDisconnected += OnEngineInterfaceDisconnected;

                // Show detected network info in metadata footer
                string localIp = _engine.LocalIp != null ? new System.Net.IPAddress(_engine.LocalIp).ToString() : "N/A";
                string routerIp = _engine.RouterIp != null ? new System.Net.IPAddress(_engine.RouterIp).ToString() : "N/A";
                string subnet = _engine.SubnetMask != null ? new System.Net.IPAddress(_engine.SubnetMask).ToString() : "/24 (fallback)";

                if (!string.IsNullOrEmpty(routerIp) && routerIp != "N/A")
                {
                    GatewayIpDisplay = routerIp;
                }

                var localIpText = this.FindControl<TextBlock>("LocalIpText");
                _localIpText = localIp == "N/A" ? string.Empty : localIp;
                _gatewayIpText = routerIp == "N/A" ? string.Empty : routerIp;

                if (localIpText != null) localIpText.Text = $"Lokal: {localIp}";

                var subnetText = this.FindControl<TextBlock>("SubnetText");
                if (subnetText != null) subnetText.Text = $"Subnet: {subnet}";

                if (_engine.IsGatewayInferred)
                {
                    SetStatus($"Gateway tidak terdeteksi — ditebak {routerIp}. Spoof bisa salah sasaran, pastikan ini jaringan yang benar.", "warning");
                }
                else
                {
                    SetStatus($"Pemindaian aktif di {option.Label}", "info");
                }
            }
            catch (Exception ex)
            {
                SetStatus($"Gagal memulai pemindaian: {ex.Message}", "error");
                Console.WriteLine($"[SCAN ERROR] {ex}");
            }
            finally
            {
                if (btnScan != null) btnScan.IsEnabled = true;
                if (btnSpoof != null) btnSpoof.IsEnabled = true;
            }
        }

        public async void OnSpoofClick(object sender, RoutedEventArgs e)
        {
            if (!PrivilegeDetector.HasCaptureCapabilities())
            {
                SetStatus("Tidak bisa memulai spoof: butuh hak administrator (atau CAP_NET_RAW di Linux).", "error");
                IsElevationWarningVisible = true;
                return;
            }

            if (_engine == null)
            {
                SetStatus("Pindai jaringan dulu sebelum memulai spoof.", "warning");
                return;
            }

            var btn = this.FindControl<Button>("BtnSpoof");
            var spoofText = this.FindControl<TextBlock>("SpoofButtonText");
            var spoofIcon = this.FindControl<Avalonia.Controls.PathIcon>("SpoofButtonIcon");
            if (btn == null) return;
            btn.IsEnabled = false;

            try
            {
                bool isStarting = spoofText?.Text?.Contains("Mulai") == true;

                if (isStarting)
                {
                    if (_engine.RouterMac == null)
                    {
                        SetStatus("MAC gateway tidak terdeteksi. Pindai ulang.", "error");
                        return;
                    }

                    await Task.Run(() => _engine.StartSpoofing());

                    btn.Classes.Clear();
                    btn.Classes.Add("active-stop");
                    if (spoofText != null) spoofText.Text = "Hentikan spoof";
                    if (spoofIcon != null && Application.Current?.Resources.TryGetResource("IconStopCircle", null, out var stopGeom) == true)
                    {
                        spoofIcon.Data = stopGeom as Geometry;
                    }

                    SetStatus("Spoof ARP aktif — trafik sedang diintersepsi.", "error");
                }
                else
                {
                    SetStatus("Menghentikan spoof & memulihkan tabel ARP jaringan...", "warning");
                    await Task.Run(() => _engine.StopSpoofing());

                    btn.Classes.Clear();
                    btn.Classes.Add("danger");
                    if (spoofText != null) spoofText.Text = "Mulai spoof ARP";
                    if (spoofIcon != null && Application.Current?.Resources.TryGetResource("IconZap", null, out var zapGeom) == true)
                    {
                        spoofIcon.Data = zapGeom as Geometry;
                    }

                    SetStatus("Spoof dihentikan. Jaringan dipulihkan.", "success");
                }
            }
            finally
            {
                btn.IsEnabled = true;
            }
        }

        /// <summary>
        /// Updates the status pill with a message and semantic level (success, info, warning, error).
        /// Thread-safe: can be called from any thread.
        /// </summary>
        private void SetStatus(string message, string level = "info")
        {
            if (Dispatcher.UIThread.CheckAccess())
            {
                var status = this.FindControl<TextBlock>("StatusText");
                var dot = this.FindControl<Avalonia.Controls.Shapes.Ellipse>("StatusDot");
                var border = this.FindControl<Border>("StatusPillBorder");

                if (status != null)
                {
                    status.Text = message;
                }

                Color dotColor;
                Color borderBg;

                switch (level.ToLowerInvariant())
                {
                    case "success":
                        dotColor = Color.Parse("#34D399");
                        borderBg = Color.Parse("#1A34D399");
                        break;
                    case "warning":
                        dotColor = Color.Parse("#F59E0B");
                        borderBg = Color.Parse("#1FF59E0B");
                        break;
                    case "error":
                        dotColor = Color.Parse("#EF4444");
                        borderBg = Color.Parse("#1FEF4444");
                        break;
                    case "info":
                    default:
                        dotColor = Color.Parse("#38BDF8");
                        borderBg = Color.Parse("#1A38BDF8");
                        break;
                }

                if (dot != null)
                {
                    dot.Fill = new SolidColorBrush(dotColor);
                }
                if (border != null)
                {
                    border.Background = new SolidColorBrush(borderBg);
                }
            }
            else
            {
                Dispatcher.UIThread.InvokeAsync(() => SetStatus(message, level));
            }
        }

        private void OnEngineInterfaceDisconnected(string reason)
        {
            Dispatcher.UIThread.InvokeAsync(() =>
            {
                SetStatus($"Jaringan terputus: {reason}", "error");

                var btnSpoof = this.FindControl<Button>("BtnSpoof");
                var spoofText = this.FindControl<TextBlock>("SpoofButtonText");
                var spoofIcon = this.FindControl<Avalonia.Controls.PathIcon>("SpoofButtonIcon");

                if (btnSpoof != null)
                {
                    btnSpoof.Classes.Clear();
                    btnSpoof.Classes.Add("danger");
                    btnSpoof.IsEnabled = true;
                }
                if (spoofText != null) spoofText.Text = "Mulai spoof ARP";
                if (spoofIcon != null && Application.Current?.Resources.TryGetResource("IconZap", null, out var zapGeom) == true)
                {
                    spoofIcon.Data = zapGeom as Geometry;
                }

                LoadInterfaces();
            });
        }

        private void Cleanup()
        {
            try
            {
                if (_engine != null)
                {
                    _engine.OnInterfaceDisconnected -= OnEngineInterfaceDisconnected;
                }
                _identifierService?.StopMdnsListener();
                _identifierService?.Dispose();
                _identifierService = null;
                _engine?.Dispose();
                _engine = null;
            }
            catch { }
        }

        protected override void OnClosed(EventArgs e)
        {
            Cleanup();
            base.OnClosed(e);
        }

        // ── INotifyPropertyChanged ──

        public new event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged([CallerMemberName] string propertyName = null)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }
    }
}