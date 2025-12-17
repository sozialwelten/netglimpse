#!/usr/bin/env python3
"""
netglimpse - Network Topology Mapper
Scans local network and visualizes topology as ASCII art
A glimpse into your network
"""

import argparse
import ipaddress
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import List, Set, Optional
import time
import netifaces

try:
    from scapy.all import ARP, Ether, srp, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("Warning: scapy not available. Install with: pip install scapy")

try:
    import netifaces
    NETIFACES_AVAILABLE = True
except ImportError:
    NETIFACES_AVAILABLE = False
    print("Warning: netifaces not available. Install with: pip install netifaces")


@dataclass
class Host:
    """Represents a discovered host"""
    ip: str
    mac: str = "unknown"
    hostname: str = "unknown"
    open_ports: List[int] = None
    
    def __post_init__(self):
        if self.open_ports is None:
            self.open_ports = []


class NetworkMapper:
    """Main network mapper class"""
    
    def __init__(self, network: str, timeout: float = 0.5, max_workers: int = 50):
        self.network = network
        self.timeout = timeout
        self.max_workers = max_workers
        self.hosts: List[Host] = []
        
    def discover_hosts_arp(self) -> List[Host]:
        """Discover hosts using ARP (requires scapy and root)"""
        if not SCAPY_AVAILABLE:
            return []
            
        print(f"[*] Scanning network {self.network} with ARP...")
        conf.verb = 0  # Suppress scapy output
        
        try:
            arp = ARP(pdst=self.network)
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = ether/arp
            result = srp(packet, timeout=3, verbose=0)[0]
            
            hosts = []
            for sent, received in result:
                host = Host(ip=received.psrc, mac=received.hwsrc)
                hosts.append(host)
                
            return hosts
        except PermissionError:
            print("[!] ARP scan requires root privileges. Falling back to ping scan.")
            return []
        except Exception as e:
            print(f"[!] ARP scan failed: {e}")
            return []
    
    def discover_hosts_ping(self) -> List[Host]:
        """Discover hosts using ping (fallback method)"""
        print(f"[*] Scanning network {self.network} with ping...")
        
        network = ipaddress.ip_network(self.network, strict=False)
        hosts = []
        total_ips = sum(1 for _ in network.hosts())
        print(f"[*] Will scan {total_ips} IP addresses...")
        
        scanned = 0
        
        def ping_host(ip):
            """Ping a single host"""
            try:
                # Use platform-appropriate ping command
                param = '-n' if sys.platform.startswith('win') else '-c'
                # Linux uses -W, macOS uses -t
                timeout_param = '-W' if sys.platform.startswith('linux') else '-t'
                cmd = ['ping', param, '1', timeout_param, str(int(self.timeout)), str(ip)]
                result = subprocess.run(cmd, stdout=subprocess.PIPE, 
                                       stderr=subprocess.PIPE, timeout=self.timeout + 1)
                if result.returncode == 0:
                    return Host(ip=str(ip))
            except Exception as e:
                # Debug: uncomment to see errors
                # print(f"  [DEBUG] Error pinging {ip}: {e}")
                pass
            return None
        
        # Ping hosts in parallel
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(ping_host, ip): ip for ip in network.hosts()}
            
            for future in as_completed(futures):
                scanned += 1
                if scanned % 10 == 0:
                    print(f"  [*] Progress: {scanned}/{total_ips} scanned...", end='\r')
                host = future.result()
                if host:
                    hosts.append(host)
                    print(f"  [+] Found: {host.ip}                    ")
        
        print()  # New line after progress
        return hosts
    
    def resolve_hostname(self, ip: str) -> str:
        """Resolve hostname for an IP"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except:
            return "unknown"
    
    def scan_ports(self, host: Host, ports: List[int]):
        """Scan common ports on a host"""
        open_ports = []
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((host.ip, port))
                sock.close()
                
                if result == 0:
                    open_ports.append(port)
            except:
                pass
        
        return open_ports
    
    def enrich_hosts(self, scan_ports: bool = True):
        """Enrich host information with hostnames and ports"""
        common_ports = [21, 22, 23, 25, 80, 443, 445, 3389, 5900, 8080, 8443]
        
        print("\n[*] Enriching host information...")
        
        for host in self.hosts:
            # Resolve hostname
            print(f"  [*] Resolving {host.ip}...", end=" ")
            host.hostname = self.resolve_hostname(host.ip)
            print(f"{host.hostname}")
            
            # Scan ports if requested
            if scan_ports:
                print(f"  [*] Scanning ports on {host.ip}...", end=" ")
                host.open_ports = self.scan_ports(host, common_ports)
                print(f"Found {len(host.open_ports)} open ports")
    
    def scan(self, use_arp: bool = True, scan_ports: bool = True):
        """Perform full network scan"""
        # Try ARP first if available and requested
        if use_arp and SCAPY_AVAILABLE:
            self.hosts = self.discover_hosts_arp()
        
        # Fall back to ping if ARP didn't work
        if not self.hosts:
            self.hosts = self.discover_hosts_ping()
        
        if not self.hosts:
            print("[!] No hosts discovered")
            return
        
        print(f"\n[+] Discovered {len(self.hosts)} hosts")
        
        # Enrich with additional information
        self.enrich_hosts(scan_ports=scan_ports)


class TopologyVisualizer:
    """Visualizes network topology as ASCII art"""
    
    def __init__(self, hosts: List[Host]):
        self.hosts = sorted(hosts, key=lambda h: ipaddress.ip_address(h.ip))
    
    def draw_simple(self):
        """Simple list view"""
        print("\n" + "="*70)
        print("NETWORK TOPOLOGY - SIMPLE VIEW")
        print("="*70 + "\n")
        
        for host in self.hosts:
            print(f"┌─ {host.ip}")
            print(f"│  Hostname: {host.hostname}")
            if host.mac != "unknown":
                print(f"│  MAC: {host.mac}")
            if host.open_ports:
                ports_str = ", ".join(map(str, host.open_ports))
                print(f"│  Open Ports: {ports_str}")
            print("│")
    
    def draw_tree(self):
        """Tree view with gateway at top"""
        print("\n" + "="*70)
        print("NETWORK TOPOLOGY - TREE VIEW")
        print("="*70 + "\n")
        
        # Assume first IP or .1 is gateway
        network = ipaddress.ip_network(self.hosts[0].ip + "/24", strict=False)
        gateway_ip = str(network.network_address + 1)
        
        # Find gateway in hosts
        gateway = None
        others = []
        for host in self.hosts:
            if host.ip == gateway_ip:
                gateway = host
            else:
                others.append(host)
        
        # Draw gateway
        if gateway:
            print(f"        ┌─────────────────────┐")
            print(f"        │   GATEWAY/ROUTER    │")
            print(f"        │   {gateway.ip:^17}   │")
            print(f"        └─────────────────────┘")
            print(f"                 │")
            print(f"        ═════════╪═════════  Network Backbone")
            print(f"                 │")
        
        # Draw other hosts
        for i, host in enumerate(others):
            is_last = (i == len(others) - 1)
            branch = "└──" if is_last else "├──"
            
            print(f"        {branch} {host.ip:15} ({host.hostname[:20]})")
            
            if host.open_ports:
                continuation = "   " if is_last else "│  "
                ports_str = ", ".join(map(str, host.open_ports[:5]))
                if len(host.open_ports) > 5:
                    ports_str += "..."
                print(f"        {continuation}    Ports: {ports_str}")
    
    def draw_graph(self):
        """Graph view showing connections"""
        print("\n" + "="*70)
        print("NETWORK TOPOLOGY - GRAPH VIEW")
        print("="*70 + "\n")
        
        # Group by open ports to show relationships
        servers = [h for h in self.hosts if len(h.open_ports) > 2]
        clients = [h for h in self.hosts if len(h.open_ports) <= 2]
        
        if servers:
            print("SERVERS (>2 open ports):")
            for host in servers:
                print(f"  ╔═══════════════════╗")
                print(f"  ║ {host.ip:^17} ║")
                print(f"  ║ {host.hostname[:17]:^17} ║")
                print(f"  ╚═══════════════════╝")
                if host.open_ports:
                    ports = ", ".join(map(str, host.open_ports[:6]))
                    print(f"    Ports: {ports}")
                print()
        
        if clients:
            print("CLIENTS/DEVICES:")
            for i, host in enumerate(clients):
                print(f"  [{host.ip:15}] {host.hostname[:30]}")
                if host.open_ports:
                    ports = ", ".join(map(str, host.open_ports))
                    print(f"    └─ Ports: {ports}")


def get_active_networks():
    """Detect active network interfaces and their networks"""
    if not NETIFACES_AVAILABLE:
        print("[!] netifaces not available. Cannot auto-detect network.")
        print("[!] Install with: pip install netifaces")
        return []
    
    networks = []
    
    # Get all interfaces
    for interface in netifaces.interfaces():
        # Skip loopback
        if interface.startswith('lo'):
            continue
            
        # Get addresses for this interface
        addrs = netifaces.ifaddresses(interface)
        
        # Check for IPv4 addresses
        if netifaces.AF_INET in addrs:
            for addr_info in addrs[netifaces.AF_INET]:
                ip = addr_info.get('addr')
                netmask = addr_info.get('netmask')
                
                if ip and netmask and not ip.startswith('127.'):
                    try:
                        # Calculate network from IP and netmask
                        network = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
                        networks.append({
                            'interface': interface,
                            'ip': ip,
                            'network': str(network),
                            'netmask': netmask
                        })
                    except ValueError:
                        pass
    
    return networks


def display_network_selection(networks):
    """Display detected networks and let user choose"""
    if not networks:
        print("[!] No active networks detected.")
        return None
    
    if len(networks) == 1:
        net = networks[0]
        print(f"[*] Auto-detected network: {net['network']} on {net['interface']}")
        print(f"[*] Your IP: {net['ip']}")
        return net['network']
    
    print("\n[*] Multiple networks detected:")
    for i, net in enumerate(networks, 1):
        print(f"  {i}. {net['network']:20} on {net['interface']:15} (IP: {net['ip']})")
    
    while True:
        try:
            choice = input("\n[?] Select network to scan (1-{}): ".format(len(networks)))
            idx = int(choice) - 1
            if 0 <= idx < len(networks):
                return networks[idx]['network']
            else:
                print(f"[!] Please enter a number between 1 and {len(networks)}")
        except (ValueError, KeyboardInterrupt):
            print("\n[!] Cancelled.")
            return None


def main():
    parser = argparse.ArgumentParser(
        description="netglimpse - A glimpse into your network topology",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s 192.168.1.0/24              # Scan specific network
  %(prog)s --auto                      # Auto-detect and scan your network
  %(prog)s 192.168.1.0/24 --no-ports   # Skip port scanning (faster)
  %(prog)s 192.168.1.0/24 --view tree  # Use tree visualization
  %(prog)s 10.0.0.0/24 --no-arp        # Use ping instead of ARP

netglimpse - Scan and visualize your network topology
        """
    )
    
    parser.add_argument('network', nargs='?', help='Network to scan (e.g., 192.168.1.0/24)')
    parser.add_argument('--auto', action='store_true',
                       help='Auto-detect active network(s) and scan')
    parser.add_argument('--timeout', type=float, default=0.5, 
                       help='Timeout for connections (default: 0.5s)')
    parser.add_argument('--no-ports', action='store_true', 
                       help='Skip port scanning')
    parser.add_argument('--no-arp', action='store_true',
                       help='Disable ARP scan (use ping instead)')
    parser.add_argument('--view', choices=['simple', 'tree', 'graph', 'all'],
                       default='all', help='Visualization style')
    parser.add_argument('--workers', type=int, default=50,
                       help='Number of parallel workers (default: 50)')
    
    args = parser.parse_args()
    
    # Determine network to scan
    network_to_scan = None
    
    if args.auto:
        # Auto-detect network
        networks = get_active_networks()
        network_to_scan = display_network_selection(networks)
        if not network_to_scan:
            sys.exit(1)
    elif args.network:
        network_to_scan = args.network
    else:
        parser.print_help()
        print("\n[!] Error: Please specify a network or use --auto")
        sys.exit(1)
    
    # Validate network
    try:
        ipaddress.ip_network(network_to_scan, strict=False)
    except ValueError as e:
        print(f"[!] Invalid network: {e}")
        sys.exit(1)
    
    print("""
    ╔═══════════════════════════════════════╗
    ║         netglimpse v1.0              ║
    ║   A glimpse into your network        ║
    ╚═══════════════════════════════════════╝
    """)
    
    # Create mapper and scan
    mapper = NetworkMapper(network_to_scan, timeout=args.timeout, max_workers=args.workers)
    start_time = time.time()
    
    mapper.scan(use_arp=not args.no_arp, scan_ports=not args.no_ports)
    
    elapsed = time.time() - start_time
    
    if not mapper.hosts:
        print("\n[!] No hosts found. Check your network range.")
        sys.exit(1)
    
    # Visualize results
    visualizer = TopologyVisualizer(mapper.hosts)
    
    if args.view == 'all':
        visualizer.draw_simple()
        visualizer.draw_tree()
        visualizer.draw_graph()
    elif args.view == 'simple':
        visualizer.draw_simple()
    elif args.view == 'tree':
        visualizer.draw_tree()
    elif args.view == 'graph':
        visualizer.draw_graph()
    
    print("\n" + "="*70)
    print(f"Scan completed in {elapsed:.2f} seconds")
    print(f"Total hosts discovered: {len(mapper.hosts)}")
    print("="*70 + "\n")


if __name__ == "__main__":
    main()