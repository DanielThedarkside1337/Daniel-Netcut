using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using SharpPcap.LibPcap;

namespace NetControl
{
    /// <summary>
    /// A capture adapter offered to the user by name and IPv4 address. The raw "\Device\NPF_{GUID}"
    /// path gives no hint which adapter is on the LAN — that is how you end up scanning a Bluetooth
    /// or VirtualBox shim that can never see another host.
    /// </summary>
    public class NetInterfaceOption
    {
        public LibPcapLiveDevice Device { get; }
        public string Address { get; }
        public string Description { get; }
        public string Label => $"{Description} — {Address}";

        public NetInterfaceOption(LibPcapLiveDevice device, string address)
        {
            Device = device;
            Address = address;
            Description = string.IsNullOrWhiteSpace(device.Description) ? device.Name : device.Description;
        }

        public override string ToString() => Label;

        /// <summary>IPv4 address of the adapter, or null when it has none.</summary>
        public static string Ipv4Of(LibPcapLiveDevice device)
        {
            foreach (var addr in device.Addresses)
            {
                if (addr.Addr?.ipAddress != null &&
                    addr.Addr.ipAddress.AddressFamily == AddressFamily.InterNetwork)
                {
                    return addr.Addr.ipAddress.ToString();
                }
            }
            return null;
        }

        /// <summary>True when the adapter owns an IPv4 default gateway — i.e. the one on the LAN.</summary>
        public static bool HasGateway(LibPcapLiveDevice device)
        {
            foreach (var gw in device.Interface.GatewayAddresses)
            {
                if (gw.AddressFamily == AddressFamily.InterNetwork) return true;
            }
            return false;
        }

        private static readonly string[] NonLanKeywords =
        {
            "vmware", "virtualbox", "hyper-v", "virtual", "loopback", "bluetooth",
            "wan miniport", "wi-fi direct", "warp", "tunnel", "teredo", "isatap"
        };

        /// <summary>
        /// True when hosts could actually be found on this adapter: it holds a routable local IPv4
        /// address (not link-local, not loopback) and is not a virtual/VPN/Bluetooth shim.
        /// </summary>
        public static bool IsScannable(string description, string ipv4)
        {
            if (string.IsNullOrWhiteSpace(ipv4)) return false;
            if (!IPAddress.TryParse(ipv4, out var ip)) return false;
            if (IPAddress.IsLoopback(ip)) return false;

            byte[] bytes = ip.GetAddressBytes();
            if (bytes.Length != 4) return false;
            if (bytes[0] == 0) return false;
            if (bytes[0] == 169 && bytes[1] == 254) return false;   // link-local: no DHCP, nobody there

            string desc = (description ?? string.Empty).ToLowerInvariant();
            foreach (string keyword in NonLanKeywords)
            {
                if (desc.Contains(keyword)) return false;
            }
            return true;
        }

        /// <summary>
        /// Adapters worth offering, most likely LAN adapter first (owns a gateway, then alphabetical).
        /// Falls back to every adapter that has an IPv4 so the picker is never empty.
        /// </summary>
        public static List<NetInterfaceOption> Candidates(IEnumerable<LibPcapLiveDevice> devices)
        {
            var scannable = new List<NetInterfaceOption>();
            var fallback = new List<NetInterfaceOption>();

            foreach (var device in devices)
            {
                string ipv4 = Ipv4Of(device);
                if (ipv4 == null) continue;

                var option = new NetInterfaceOption(device, ipv4);
                fallback.Add(option);

                if (IsScannable(option.Description, ipv4))
                {
                    scannable.Add(option);
                }
            }

            var chosen = scannable.Count > 0 ? scannable : fallback;

            return chosen
                .OrderByDescending(o => HasGateway(o.Device))
                .ThenBy(o => o.Description, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
    }
}
