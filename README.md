# Universal IP Forwarding Detection Tool

A comprehensive Python tool for detecting IP forwarding capabilities on network hosts. This tool automatically discovers network topology and performs advanced tests to identify devices that are forwarding IP packets, such as routers, gateways, or misconfigured hosts acting as bridges.

## Description

The Universal IP Forwarding Detection Tool is designed to work on any network without prior configuration. It automatically detects the network interface, discovers network topology (gateways, network ranges, DNS servers), and performs sophisticated tests to identify IP forwarding behavior. The tool uses multiple detection methods including ARP proxy detection and cross-network forwarding tests.

## Features

- **Automatic Network Discovery**: Auto-detects network interface, gateway IP/MAC addresses, and network ranges
- **Universal ARP Proxy Detection**: Identifies hosts responding to ARP requests for multiple IP addresses
- **Cross-Network Forwarding Tests**: Tests packet forwarding to external destinations and different network segments
- **Multi-Threading Support**: Concurrent scanning of multiple targets for improved performance
- **Flexible Target Input**: Supports single IPs, CIDR notation, IP ranges, and file-based target lists
- **Comprehensive Reporting**: Detailed results with evidence and test breakdowns
- **Verbose Logging**: Optional debug output for troubleshooting and analysis
- **Network Topology Mapping**: Discovers and displays complete network topology information

## Requirements

- Python 3.6 or higher
- Root/Administrator privileges (required for raw socket operations)
- Linux/Unix-based operating system (tested on Linux)
- Network interface with active connection

### Python Dependencies

- `scapy` - Network packet manipulation
- `argparse` - Command-line argument parsing
- `ipaddress` - IP address validation and manipulation
- `concurrent.futures` - Multi-threading support
- Standard library modules: `sys`, `time`, `os`, `socket`, `struct`, `random`, `subprocess`, `re`

## Installation

1. Clone or download the script:
    wget https://example.com/IP_Forwarding.py
    curl -O https://example.com/IP_Forwarding.py

2. Install required Python packages:
    pip3 install scapy

3. Make the script executable:
    chmod +x IP_Forwarding.py

## Usage

The tool must be run with root privileges due to raw socket requirements.

### Basic Usage

    # Test a single target
    sudo python3 IP_Forwarding.py -t 192.168.1.100

    # Test an entire subnet
    sudo python3 IP_Forwarding.py -t 192.168.1.0/24

    # Test multiple targets with verbose output
    sudo python3 IP_Forwarding.py -t 192.168.1.1 192.168.1.100 10.0.0.1 -v

    # Test targets from a file
    sudo python3 IP_Forwarding.py -f targets.txt

### Advanced Usage

    # Specify network interface and save results
    sudo python3 IP_Forwarding.py -t 192.168.1.0/24 -i eth1 -o results.txt

    # Use custom timeout and thread count
    sudo python3 IP_Forwarding.py -t 192.168.1.0/24 --timeout 10 --threads 5

    # Only discover and display network topology
    sudo python3 IP_Forwarding.py --discover-only

    # Test IP ranges
    sudo python3 IP_Forwarding.py -t 192.168.1.1-50

### Command-Line Options

    -t, --targets       Target IPs, ranges, or CIDR notation
    -f, --file         File containing target IPs (one per line)
    -o, --output       Output file for results
    -v, --verbose      Enable verbose output and debugging
    -i, --interface    Specify network interface (auto-detected if not provided)
    --timeout          Network timeout in seconds (default: 5)
    --threads          Number of concurrent threads (default: 3)
    --discover-only    Only discover and show network topology

### Target File Format

Create a text file with targets (one per line)

    # Comments start with #
    192.168.1.100
    192.168.1.0/24
    10.0.0.1-10
    172.16.1.1,172.16.1.2,172.16.1.3

## Configuration

The tool automatically configures itself based on the network environment:

- Interface Detection: Automatically selects the best network interface
- Network Discovery: Maps local network topology including gateways and ranges
- Timeout Settings: Adjustable network timeouts for different environments
- Thread Management: Configurable concurrent scanning threads
