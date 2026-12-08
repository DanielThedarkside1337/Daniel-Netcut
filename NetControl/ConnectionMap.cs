using System;
using System.Collections.Generic;
using System.Linq;

namespace NetControl
{
    /// <summary>One endpoint placed on the live connection map.</summary>
    public readonly struct MapNode
    {
        public MapNode(double x, double y, double radius, double thickness, string label, string colorHex)
        {
            X = x;
            Y = y;
            Radius = radius;
            Thickness = thickness;
            Label = label;
            ColorHex = colorHex;
        }

        public double X { get; }
        public double Y { get; }
        public double Radius { get; }
        public double Thickness { get; }
        public string Label { get; }
        public string ColorHex { get; }
    }

    /// <summary>
    /// Layout maths for the live connection map: the monitored device sits on the left, its busiest
    /// endpoints fan out on the right. Deliberately free of Avalonia types so the geometry is testable.
    /// </summary>
    public static class ConnectionMap
    {
        public const int MaxNodes = 6;
        public const double DeviceX = 30;
        public const double DeviceRadius = 9;

        /// <summary>Busiest endpoints first, so the map shows where the traffic actually goes.</summary>
        public static List<PeerStat> Select(IEnumerable<PeerStat> peers, int max = MaxNodes)
        {
            if (peers == null) return new List<PeerStat>();

            return peers.Where(p => p != null && p.Bytes > 0)
                        .OrderByDescending(p => p.Bytes)
                        .Take(Math.Max(1, max))
                        .ToList();
        }

        public static double RadiusFor(long bytes, long peak) => 3.0 + 6.0 * Share(bytes, peak);

        public static double ThicknessFor(long bytes, long peak) => 1.0 + 3.0 * Share(bytes, peak);

        private static double Share(long bytes, long peak)
        {
            if (peak <= 0 || bytes <= 0) return 0;
            double ratio = (double)bytes / peak;
            return ratio > 1 ? 1 : ratio;
        }

        /// <summary>Vertical fan down the right edge; a lone endpoint sits at mid height.</summary>
        public static double NodeY(int index, int count, double height, double inset = 18)
        {
            if (count <= 1) return height / 2;

            int clamped = index < 0 ? 0 : (index >= count ? count - 1 : index);
            double top = inset;
            double bottom = height - inset;
            return top + (bottom - top) * clamped / (count - 1);
        }

        public static double NodeX(double width, double inset = 34) => width - inset;

        /// <summary>
        /// Colour carries meaning, not decoration: the accent is the encrypted web traffic that fills
        /// any real network, plain HTTP takes the warning tone, everything else stays muted.
        /// </summary>
        public static string ColorFor(PeerStat peer)
        {
            if (peer == null) return "#64748B";
            if (peer.Https > 0) return "#38BDF8";
            if (peer.Http > 0) return "#F59E0B";
            if (peer.Icmp > 0) return "#94A3B8";
            return "#64748B";
        }

        /// <summary>Node text: the detected app, else the address.</summary>
        public static string LabelFor(PeerStat peer, string name)
        {
            if (peer == null) return name ?? string.Empty;

            string app = peer.AppLabel;
            return app == "—" ? peer.Endpoint : app;
        }

        /// <summary>
        /// Places every node on the canvas. <paramref name="nameFor"/> supplies the human name of the
        /// endpoint, which comes from the device list and reverse DNS in the UI layer.
        /// </summary>
        public static List<MapNode> Build(
            IEnumerable<PeerStat> peers,
            double width,
            double height,
            Func<PeerStat, string> nameFor = null,
            int max = MaxNodes)
        {
            var chosen = Select(peers, max);
            var nodes = new List<MapNode>(chosen.Count);
            if (chosen.Count == 0) return nodes;

            long peak = chosen[0].Bytes;

            for (int i = 0; i < chosen.Count; i++)
            {
                PeerStat peer = chosen[i];
                string label = LabelFor(peer, nameFor?.Invoke(peer));
                nodes.Add(new MapNode(
                    NodeX(width),
                    NodeY(i, chosen.Count, height),
                    RadiusFor(peer.Bytes, peak),
                    ThicknessFor(peer.Bytes, peak),
                    label,
                    ColorFor(peer)));
            }
            return nodes;
        }
    }
}
