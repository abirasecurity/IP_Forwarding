#!/usr/bin/env python3

import sys
import time
import os
import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from scapy.all import *
from scapy.layers.inet import IP, ICMP
from scapy.layers.l2 import ARP, Ether
import argparse
import ipaddress
import random
import subprocess
import re

class UniversalIPForwardingDetector:
    def __init__(self, timeout=5, verbose=False, interface=None):
        self.timeout = timeout
        self.verbose = verbose
        self.interface = interface
        self.network_info = None

        # Auto-detect network interface if not specified
        if not self.interface:
            self.interface = self.auto_detect_interface()

        # Set scapy to use detected interface
        conf.iface = self.interface

        self.local_ip = get_if_addr(self.interface)
        self.local_mac = get_if_hwaddr(self.interface)

        self.log(f"Using interface: {self.interface}")
        self.log(f"Local IP: {self.local_ip}")
        self.log(f"Local MAC: {self.local_mac}")

    def log(self, message):
        if self.verbose:
            print(f"[DEBUG] {message}")

    def auto_detect_interface(self):
        """Auto-detect the best network interface to use"""
        try:
            # Method 1: Use scapy's default
            default_iface = conf.iface
            if default_iface and default_iface != 'lo':
                return default_iface

            # Method 2: Find interface with default route
            try:
                result = subprocess.run(['ip', 'route', 'show', 'default'], 
                                      capture_output=True, text=True)
                if result.returncode == 0:
                    # Parse output like: "default via 192.168.1.1 dev eth0"
                    for line in result.stdout.split('\n'):
                        if 'default via' in line:
                            parts = line.split()
                            if 'dev' in parts:
                                dev_index = parts.index('dev')
                                if dev_index + 1 < len(parts):
                                    return parts[dev_index + 1]
            except:
                pass

            # Method 3: Use route command fallback
            try:
                result = subprocess.run(['route', '-n'], capture_output=True, text=True)
                if result.returncode == 0:
                    for line in result.stdout.split('\n'):
                        if line.startswith('0.0.0.0'):
                            parts = line.split()
                            if len(parts) >= 8:
                                return parts[-1]  # Interface is usually last
            except:
                pass

            # Method 4: Get all interfaces and pick first non-loopback
            interfaces = get_if_list()
            for iface in interfaces:
                if iface != 'lo' and not iface.startswith('docker'):
                    try:
                        ip = get_if_addr(iface)
                        if ip and ip != '127.0.0.1':
                            return iface
                    except:
                        continue

            return 'eth0'  # Final fallback

        except Exception as e:
            self.log(f"Interface detection error: {e}")
            return 'eth0'

    def discover_network_topology(self):
        """Comprehensive network topology discovery"""
        try:
            print(f"[*] Discovering network topology on interface {self.interface}...")

            topology = {
                'local_ip': self.local_ip,
                'local_mac': self.local_mac,
                'interface': self.interface,
                'network_ranges': [],
                'gateways': [],
                'dns_servers': []
            }

            # Method 1: Use routing table to find gateways
            gateways = self.get_gateways_from_routes()
            topology['gateways'].extend(gateways)

            # Method 2: Get network ranges from interface configuration
            networks = self.get_network_ranges()
            topology['network_ranges'].extend(networks)

            # Method 3: Discover gateway MACs
            for gateway in topology['gateways']:
                gateway_mac = self.discover_gateway_mac(gateway['ip'])
                if gateway_mac:
                    gateway['mac'] = gateway_mac
                    self.log(f"Discovered gateway {gateway['ip']} MAC: {gateway_mac}")

            # Method 4: Get DNS servers
            dns_servers = self.get_dns_servers()
            topology['dns_servers'] = dns_servers

            self.network_info = topology
            self.print_network_topology(topology)

            return topology

        except Exception as e:
            print(f"[!] Network topology discovery failed: {e}")
            return None

    def get_gateways_from_routes(self):
        """Extract gateway information from routing table"""
        gateways = []

        try:
            # Method 1: Use Scapy's routing table
            for route in conf.route.routes:
                if route[2] != '0.0.0.0':  # Has a gateway
                    gateway_ip = route[2]
                    network = f"{route[0]}/{bin(route[1]).count('1') if route[1] else 0}"
                    gateways.append({
                        'ip': gateway_ip,
                        'network': network,
                        'interface': route[3],
                        'mac': None
                    })
        except Exception as e:
            self.log(f"Scapy route parsing error: {e}")

        try:
            # Method 2: Use system route command
            result = subprocess.run(['ip', 'route'], capture_output=True, text=True)
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if 'via' in line and 'dev' in line:
                        parts = line.split()
                        try:
                            network = parts[0] if '/' in parts[0] else parts[0] + '/32'
                            via_index = parts.index('via')
                            dev_index = parts.index('dev')

                            if via_index + 1 < len(parts) and dev_index + 1 < len(parts):
                                gateway_ip = parts[via_index + 1]
                                interface = parts[dev_index + 1]

                                if interface == self.interface:
                                    gateways.append({
                                        'ip': gateway_ip,
                                        'network': network,
                                        'interface': interface,
                                        'mac': None
                                    })
                        except (ValueError, IndexError):
                            continue
        except Exception as e:
            self.log(f"System route parsing error: {e}")

        # Remove duplicates
        unique_gateways = []
        seen_ips = set()
        for gw in gateways:
            if gw['ip'] not in seen_ips:
                unique_gateways.append(gw)
                seen_ips.add(gw['ip'])

        return unique_gateways

    def get_network_ranges(self):
        """Get network ranges from interface configuration"""
        networks = []

        try:
            # Method 1: Parse from system commands
            result = subprocess.run(['ip', 'addr', 'show', self.interface], 
                                  capture_output=True, text=True)
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if 'inet ' in line and not '127.0.0.1' in line:
                        # Parse line like: "inet 192.168.1.100/24 brd 192.168.1.255 scope global eth0"
                        parts = line.strip().split()
                        for part in parts:
                            if '/' in part and not 'brd' in part:
                                try:
                                    network = ipaddress.ip_network(part, strict=False)
                                    networks.append(str(network))
                                except:
                                    pass
        except Exception as e:
            self.log(f"Network range detection error: {e}")

        # Fallback: Assume /24 based on local IP
        if not networks and self.local_ip:
            try:
                base_ip = '.'.join(self.local_ip.split('.')[:-1]) + '.0'
                networks.append(f"{base_ip}/24")
            except:
                pass

        return networks

    def discover_gateway_mac(self, gateway_ip, retries=3):
        """Discover gateway MAC address with multiple attempts"""
        for attempt in range(retries):
            try:
                self.log(f"ARP request to gateway {gateway_ip} (attempt {attempt + 1})")

                arp_request = ARP(op=1, pdst=gateway_ip)
                broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
                arp_packet = broadcast / arp_request

                result = srp(arp_packet, timeout=self.timeout, verbose=False, retry=2)[0]
                if result:
                    gateway_mac = result[0][1][ARP].hwsrc
                    return gateway_mac

                time.sleep(1)  # Wait between attempts

            except Exception as e:
                self.log(f"Gateway MAC discovery attempt {attempt + 1} failed: {e}")

        return None

    def get_dns_servers(self):
        """Get DNS servers from system configuration"""
        dns_servers = []

        try:
            with open('/etc/resolv.conf', 'r') as f:
                for line in f:
                    if line.startswith('nameserver'):
                        parts = line.strip().split()
                        if len(parts) >= 2:
                            dns_servers.append(parts[1])
        except Exception as e:
            self.log(f"DNS server detection error: {e}")

        return dns_servers

    def print_network_topology(self, topology):
        """Print discovered network topology"""
        print("\n" + "="*60)
        print("DISCOVERED NETWORK TOPOLOGY")
        print("="*60)

        print(f"Local Interface: {topology['interface']}")
        print(f"Local IP: {topology['local_ip']}")
        print(f"Local MAC: {topology['local_mac']}")

        if topology['network_ranges']:
            print(f"\nNetwork Ranges:")
            for network in topology['network_ranges']:
                print(f"  - {network}")

        if topology['gateways']:
            print(f"\nGateways:")
            for gw in topology['gateways']:
                mac_info = f" (MAC: {gw['mac']})" if gw['mac'] else " (MAC: Unknown)"
                print(f"  - {gw['ip']}{mac_info}")
                print(f"    Network: {gw['network']}")

        if topology['dns_servers']:
            print(f"\nDNS Servers:")
            for dns in topology['dns_servers']:
                print(f"  - {dns}")

        print("="*60)

    def universal_arp_proxy_test(self, target_ip):
        """Universal ARP proxy test using discovered network topology"""
        try:
            if not self.network_info:
                return False, "Network topology not discovered", {}

            self.log(f"Running universal ARP proxy test on {target_ip}")

            target_mac = self.get_mac_via_arp(target_ip)
            if not target_mac:
                return False, "Target not responding to ARP", {}

            evidence = {
                'target_mac': target_mac,
                'proxy_responses': {},
                'suspicious_responses': [],
                'gateway_conflicts': []
            }

            # Test against all discovered network ranges
            for network_str in self.network_info['network_ranges']:
                try:
                    network = ipaddress.ip_network(network_str, strict=False)
                    # Sample some hosts from the network
                    all_hosts = list(network.hosts())
                    test_count = min(8, len(all_hosts))
                    test_ips = random.sample([str(ip) for ip in all_hosts], test_count)

                    # Remove our own IP and target IP
                    test_ips = [ip for ip in test_ips if ip not in [target_ip, self.local_ip]]

                    for test_ip in test_ips[:5]:  # Limit tests
                        responding_mac = self.get_mac_via_arp(test_ip, retries=1)
                        if responding_mac:
                            if responding_mac not in evidence['proxy_responses']:
                                evidence['proxy_responses'][responding_mac] = []
                            evidence['proxy_responses'][responding_mac].append(test_ip)

                            # Check if target MAC responds for other IPs
                            if responding_mac == target_mac and test_ip != target_ip:
                                evidence['suspicious_responses'].append(test_ip)

                except Exception as e:
                    self.log(f"Network {network_str} test error: {e}")

            # Check for gateway MAC conflicts
            for gateway in self.network_info['gateways']:
                if gateway['mac'] and gateway['mac'] == target_mac and gateway['ip'] != target_ip:
                    evidence['gateway_conflicts'].append({
                        'gateway_ip': gateway['ip'],
                        'gateway_mac': gateway['mac']
                    })

            # Analyze results
            if evidence['suspicious_responses']:
                detail = f"Target MAC {target_mac} responds for {len(evidence['suspicious_responses'])} other IPs"
                return True, detail, evidence

            if evidence['gateway_conflicts']:
                detail = f"Target MAC matches gateway MAC but different IP: {evidence['gateway_conflicts'][0]['gateway_ip']}"
                return True, detail, evidence

            # Check for general proxy ARP behavior
            for mac, ips in evidence['proxy_responses'].items():
                if len(ips) > 1 and mac == target_mac:
                    detail = f"Target acts as ARP proxy for multiple IPs: {ips[:3]}"
                    return True, detail, evidence

            return False, "No ARP proxy behavior detected", evidence

        except Exception as e:
            self.log(f"Universal ARP proxy test error: {e}")
            return False, f"Error: {e}", {}

    def universal_forwarding_test(self, target_ip):
        """Universal forwarding test using discovered topology"""
        try:
            if not self.network_info:
                return False, "Network topology not discovered", {}

            target_mac = self.get_mac_via_arp(target_ip)
            if not target_mac:
                return False, "Cannot determine target MAC", {}

            evidence = {'tests': [], 'responses': []}

            # Test 1: Forward to known gateways
            for gateway in self.network_info['gateways']:
                if gateway['ip'] != target_ip:
                    try:
                        # Send packet to gateway through target MAC
                        icmp_pkt = Ether(dst=target_mac) / IP(dst=gateway['ip'], ttl=64) / ICMP()
                        resp = srp1(icmp_pkt, timeout=2, verbose=False)

                        if resp:
                            evidence['tests'].append(f"Gateway {gateway['ip']} test got response")
                            if resp.haslayer(ICMP):
                                if resp[ICMP].type == 11:  # TTL exceeded
                                    return True, f"Target forwarded to gateway {gateway['ip']} - TTL exceeded", evidence
                                elif resp[ICMP].type == 0:  # Echo reply
                                    return True, f"Target forwarded to gateway {gateway['ip']} - got reply", evidence
                    except Exception as e:
                        evidence['tests'].append(f"Gateway {gateway['ip']} test error: {e}")

            # Test 2: External destinations
            external_targets = ["8.8.8.8", "1.1.1.1"]
            for ext_ip in external_targets:
                try:
                    tcp_pkt = Ether(dst=target_mac) / IP(dst=ext_ip, ttl=64) / TCP(dport=80, flags="S")
                    resp = srp1(tcp_pkt, timeout=3, verbose=False)

                    if resp:
                        evidence['tests'].append(f"External {ext_ip} test got response")
                        if resp.haslayer(ICMP) and resp[ICMP].type in [3, 11]:
                            return True, f"Target processed packet to {ext_ip} - routing behavior", evidence
                        elif resp.haslayer(TCP):
                            return True, f"Target forwarded packet to {ext_ip} - got TCP response", evidence
                except Exception as e:
                    evidence['tests'].append(f"External {ext_ip} test error: {e}")

            # Test 3: Cross-network tests
            test_networks = ["10.0.0.1", "172.16.0.1", "192.168.0.1"]
            for test_ip in test_networks:
                if test_ip != target_ip and not self.is_in_local_networks(test_ip):
                    try:
                        icmp_pkt = Ether(dst=target_mac) / IP(dst=test_ip, ttl=64) / ICMP()
                        resp = srp1(icmp_pkt, timeout=2, verbose=False)

                        if resp and resp.haslayer(ICMP) and resp[ICMP].type in [3, 11]:
                            return True, f"Target processed cross-network packet to {test_ip}", evidence
                    except Exception as e:
                        evidence['tests'].append(f"Cross-network {test_ip} test error: {e}")

            return False, "No forwarding behavior detected", evidence

        except Exception as e:
            self.log(f"Universal forwarding test error: {e}")
            return False, f"Error: {e}", {}

    def is_in_local_networks(self, ip):
        """Check if IP is in any of our local networks"""
        try:
            for network_str in self.network_info['network_ranges']:
                network = ipaddress.ip_network(network_str, strict=False)
                if ipaddress.ip_address(ip) in network:
                    return True
        except:
            pass
        return False

    def get_mac_via_arp(self, ip, retries=2):
        """Get MAC address via ARP with retries"""
        for attempt in range(retries):
            try:
                arp_req = ARP(op=1, pdst=ip)
                broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
                arp_broadcast = broadcast / arp_req

                result = srp(arp_broadcast, timeout=self.timeout, verbose=False, retry=1)[0]
                if result:
                    return result[0][1][ARP].hwsrc

                if retries > 1:
                    time.sleep(0.5)
            except Exception as e:
                self.log(f"ARP attempt {attempt+1} for {ip} failed: {e}")

        return None

    def comprehensive_universal_test(self, target_ip):
        """Run comprehensive universal IP forwarding detection"""
        results = {
            'target': target_ip,
            'forwarding_detected': False,
            'evidence': [],
            'target_mac': None,
            'tests': {},
            'detailed_evidence': {}
        }

        print(f"\n[*] Testing {target_ip} with universal detection...")

        # Ensure network topology is discovered
        if not self.network_info:
            topology = self.discover_network_topology()
            if not topology:
                results['tests']['topology_discovery'] = {'result': False, 'detail': 'Network topology discovery failed'}
                return results

        # Get target MAC
        results['target_mac'] = self.get_mac_via_arp(target_ip)
        if not results['target_mac']:
            results['tests']['target_reachable'] = {'result': False, 'detail': 'Target not responding to ARP'}
            return results

        print(f"[*] Target MAC: {results['target_mac']}")

        # Test 1: Universal ARP Proxy Detection
        proxy_result, proxy_detail, proxy_evidence = self.universal_arp_proxy_test(target_ip)
        results['tests']['arp_proxy'] = {'result': proxy_result, 'detail': proxy_detail}
        results['detailed_evidence']['arp_proxy'] = proxy_evidence
        if proxy_result:
            results['forwarding_detected'] = True
            results['evidence'].append(f"ARP Proxy: {proxy_detail}")

        # Test 2: Universal Forwarding Test
        forward_result, forward_detail, forward_evidence = self.universal_forwarding_test(target_ip)
        results['tests']['forwarding_verification'] = {'result': forward_result, 'detail': forward_detail}
        results['detailed_evidence']['forwarding_verification'] = forward_evidence
        if forward_result:
            results['forwarding_detected'] = True
            results['evidence'].append(f"Forwarding: {forward_detail}")

        return results

    def scan_multiple_targets(self, target_list, max_threads=3):
        """Scan multiple targets with universal detection"""
        # Discover network topology once for all targets
        if not self.network_info:
            self.discover_network_topology()

        all_results = []

        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = {executor.submit(self.comprehensive_universal_test, target): target 
                      for target in target_list}

            for future in futures:
                try:
                    result = future.result()
                    all_results.append(result)
                except Exception as e:
                    target = futures[future]
                    print(f"[!] Error testing {target}: {e}")

        return all_results

    def print_results(self, results_list):
        """Print detailed results"""
        print("\n" + "="*80)
        print("UNIVERSAL IP FORWARDING DETECTION RESULTS")
        print("="*80)

        forwarding_hosts = []

        for result in results_list:
            target = result['target']
            is_forwarding = result['forwarding_detected']
            target_mac = result['target_mac'] or "Unknown"

            print(f"\nTarget: {target}")
            print(f"MAC Address: {target_mac}")
            print(f"IP Forwarding: {'DETECTED' if is_forwarding else 'NOT DETECTED'}")

            if is_forwarding:
                forwarding_hosts.append(target)
                print("Evidence Found:")
                for evidence in result['evidence']:
                    print(f"  - {evidence}")

                # Show detailed evidence
                if self.verbose and result['detailed_evidence']:
                    print("Detailed Analysis:")
                    for test_name, evidence in result['detailed_evidence'].items():
                        if evidence and isinstance(evidence, dict):
                            print(f"  {test_name.replace('_', ' ').title()}:")
                            for key, value in evidence.items():
                                if isinstance(value, list) and value:
                                    print(f"    {key}: {value[:3]}{'...' if len(value) > 3 else ''}")
                                elif value:
                                    print(f"    {key}: {value}")

            print("Test Results:")
            for test_name, test_data in result['tests'].items():
                status = "POSITIVE" if test_data['result'] else "NEGATIVE"
                print(f"  {test_name.replace('_', ' ').title()}: {status}")
                print(f"    Detail: {test_data['detail']}")

        print(f"\n{'='*80}")
        print(f"SUMMARY: {len(forwarding_hosts)} of {len(results_list)} hosts detected with IP forwarding")
        if forwarding_hosts:
            print("Hosts with IP forwarding enabled:")
            for host in forwarding_hosts:
                print(f"  - {host}")
        print("="*80)

# File parsing functions remain the same
def validate_ip(ip_str):
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ipaddress.AddressValueError:
        return False

def parse_targets(target_input):
    targets = []
    for target in target_input:
        target = target.strip()
        if not target or target.startswith('#'):
            continue
        try:
            if '/' in target:
                network = ipaddress.ip_network(target, strict=False)
                targets.extend([str(ip) for ip in network.hosts()])
            elif '-' in target and '.' in target:
                base_ip, range_end = target.rsplit('.', 1)
                if '-' in range_end:
                    start, end = range_end.split('-')
                    for i in range(int(start), int(end) + 1):
                        ip = f"{base_ip}.{i}"
                        if validate_ip(ip):
                            targets.append(ip)
            else:
                if validate_ip(target):
                    targets.append(target)
        except Exception as e:
            print(f"[!] Error parsing target {target}: {e}")
    return targets

def read_targets_from_file(filename):
    targets = []
    if not os.path.exists(filename):
        print(f"[!] File not found: {filename}")
        return targets

    try:
        with open(filename, 'r') as f:
            lines = f.readlines()

        raw_targets = []
        for line in lines:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if ',' in line:
                raw_targets.extend([t.strip() for t in line.split(',')])
            else:
                raw_targets.append(line)

        targets = parse_targets(raw_targets)
        print(f"[*] Loaded {len(targets)} targets from file")
    except Exception as e:
        print(f"[!] Error reading file {filename}: {e}")

    return targets

def main():
    parser = argparse.ArgumentParser(
        description="Universal IP Forwarding Detection Tool - Works on Any Network",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
This tool automatically discovers network topology and tests for IP forwarding:
- Auto-detects network interface, gateway IP/MAC, and network ranges
- Universal ARP Proxy Detection  
- Cross-network forwarding tests
- Works on any network without prior configuration

Examples:
  %(prog)s -t 192.168.1.100                    # Single target
  %(prog)s -t 192.168.1.0/24 -v               # Full subnet with verbose
  %(prog)s -f targets.txt -i eth1             # File input, specific interface
  %(prog)s -t 10.0.0.0/24 --discover-only     # Just show network topology
        """
    )

    parser.add_argument('-t', '--targets', nargs='+', help='Target IPs, ranges, or CIDR')
    parser.add_argument('-f', '--file', help='File with target IPs')
    parser.add_argument('-o', '--output', help='Output file for results')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('-i', '--interface', help='Network interface to use (auto-detected if not specified)')
    parser.add_argument('--timeout', type=int, default=5, help='Network timeout in seconds (default: 5)')
    parser.add_argument('--threads', type=int, default=3, help='Number of concurrent threads (default: 3)')
    parser.add_argument('--discover-only', action='store_true', help='Only discover and show network topology')

    args = parser.parse_args()

    if not args.targets and not args.file and not args.discover_only:
        parser.print_help()
        sys.exit(1)

    print(f"[*] Universal IP Forwarding Detection Tool")
    print(f"[*] Initializing network discovery...")

    # Initialize detector
    detector = UniversalIPForwardingDetector(
        timeout=args.timeout, 
        verbose=args.verbose, 
        interface=args.interface
    )

    # Discover network topology
    topology = detector.discover_network_topology()
    if not topology:
        print("[!] Failed to discover network topology")
        sys.exit(1)

    if args.discover_only:
        print("\n[*] Network discovery complete. Use discovered information for targeting.")
        sys.exit(0)

    # Collect targets
    targets = []
    if args.targets:
        targets.extend(parse_targets(args.targets))
    if args.file:
        targets.extend(read_targets_from_file(args.file))

    if not targets:
        print("[!] No valid targets specified")
        sys.exit(1)

    targets = list(dict.fromkeys(targets))  # Remove duplicates

    print(f"\n[*] Testing {len(targets)} targets for IP forwarding")
    print(f"[*] Using {args.threads} threads with {args.timeout}s timeout")

    # Run detection
    start_time = time.time()
    results = detector.scan_multiple_targets(targets, max_threads=args.threads)
    end_time = time.time()

    # Print results
    detector.print_results(results)
    print(f"\n[*] Scan completed in {end_time - start_time:.2f} seconds")

    # Save results if requested
    if args.output:
        try:
            with open(args.output, 'w') as f:
                f.write("Universal IP Forwarding Detection Results\n")
                f.write(f"Scan Date: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Interface: {detector.interface}\n")
                f.write(f"Local IP: {detector.local_ip}\n\n")

                f.write("Network Topology:\n")
                for gw in topology['gateways']:
                    f.write(f"  Gateway: {gw['ip']} (MAC: {gw.get('mac', 'Unknown')})\n")
                for net in topology['network_ranges']:
                    f.write(f"  Network: {net}\n")
                f.write("\n")

                for result in results:
                    f.write(f"Target: {result['target']}\n")
                    f.write(f"MAC: {result['target_mac']}\n")
                    f.write(f"Forwarding: {'YES' if result['forwarding_detected'] else 'NO'}\n")
                    if result['evidence']:
                        f.write("Evidence:\n")
                        for evidence in result['evidence']:
                            f.write(f"  - {evidence}\n")
                    f.write("\n")

            print(f"[*] Results saved to {args.output}")
        except Exception as e:
            print(f"[!] Error saving results: {e}")

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("[!] This tool requires root privileges for raw socket operations")
        sys.exit(1)

    main()
