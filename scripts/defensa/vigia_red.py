#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
ATLANTIS VIGÍA v5.8 - RELATIVE PATHS
• Automatically detects the network where it is connected
• Gets real MAC addresses of devices (ping + arp -n)
• Resolves device names (Nothing Phone, Samsung TV, etc.)
• Works on any WiFi (home, work, café, hotel)
• RELATIVE PATHS to the Atlantis executable
• Automatically detects if running in WSL or Windows
• Uses sudo internally with full nmap path
• In JSON mode, prints NO debug text
• Input sanitization to avoid command injection
"""

import json
import subprocess
import platform
import os
import time
import socket
import sys
import argparse
import shlex
from pathlib import Path
from datetime import datetime

# ============================================================
# BASE PATH DETECTION
# ============================================================
def get_base_path():
    """Gets the base path of the Atlantis executable"""
    try:
        import subprocess as sp
        result = sp.run(["which", "atlantis"], capture_output=True, text=True)
        if result.returncode == 0:
            exe_path = Path(result.stdout.strip())
            return exe_path.parent
    except:
        pass

    # Fallback: use script location
    script_dir = Path(__file__).parent.absolute()
    # Go up 3 levels: scripts/defensa/ -> atlantis/
    return script_dir.parent.parent

# ============================================================
# CONFIGURATION - RELATIVE PATHS
# ============================================================
BASE_PATH = get_base_path()
DATA_DIR = BASE_PATH / "data"
DEFENSA_DIR = DATA_DIR / "defensa"

# Create directories
DATA_DIR.mkdir(parents=True, exist_ok=True)
DEFENSA_DIR.mkdir(parents=True, exist_ok=True)

# Data files
BASELINE_FILE = DEFENSA_DIR / "baseline.json"
LOG_FILE = DEFENSA_DIR / "vigia_log.txt"
VENDOR_FILE = DEFENSA_DIR / "vendors.json"

print(f"Data directory: {DATA_DIR}", file=sys.stderr)

# ============================================================
# INPUT SANITIZATION
# ============================================================
def sanitize_input(input_str):
    """Sanitize input to avoid command injection"""
    if not input_str:
        return ""
    return shlex.quote(str(input_str))

# ============================================================
# WINDOWS ENCODING FIX
# ============================================================
if platform.system() == "Windows":
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

# ============================================================
# WSL DETECTION
# ============================================================
def is_wsl():
    """Detects if the script is running inside WSL."""
    try:
        release = platform.uname().release.lower()
        return 'microsoft' in release or 'wsl' in release
    except:
        return False

# ============================================================
# ENVIRONMENT DETECTION
# ============================================================
def get_environment():
    """Returns the current environment: 'wsl', 'windows', or 'linux'."""
    if is_wsl():
        return "wsl"
    elif platform.system() == "Windows":
        return "windows"
    else:
        return "linux"

# ============================================================
# HOSTNAME RESOLUTION
# ============================================================
def resolve_hostname(ip):
    """Attempts to resolve the device name via reverse DNS"""
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        if '.' in hostname:
            hostname = hostname.split('.')[0]
        return hostname
    except:
        return None

# ============================================================
# GET REAL MAC FROM IP
# ============================================================
def get_mac_from_ip(ip):
    """Gets the real MAC address of an IP using ping + arp -n"""
    mac = "00:00:00:00:00:00"
    try:
        subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True, timeout=2)
        arp_result = subprocess.run(["arp", "-n", ip], capture_output=True, text=True, timeout=5)
        for line in arp_result.stdout.split('\n'):
            if ip in line:
                parts = line.split()
                for part in parts:
                    if ':' in part and len(part) == 17:
                        mac = part.lower()
                        break
    except:
        pass
    return mac

# ============================================================
# AUTOMATIC NETWORK DETECTION
# ============================================================
def detect_current_network():
    """Detects the current network automatically (home, work, café, hotel)"""
    try:
        import ipaddress
        import netifaces

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()

        gateways = netifaces.gateways()
        iface = gateways['default'][netifaces.AF_INET][1]
        addrs = netifaces.ifaddresses(iface)
        netmask = addrs[netifaces.AF_INET][0]['netmask']

        network = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
        return str(network)
    except Exception as e:
        return "192.168.1.0/24"

# ============================================================
# VENDOR DATABASE (MAC -> Company)
# ============================================================
def load_vendors():
    if VENDOR_FILE.exists():
        with open(VENDOR_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    else:
        vendors = {
            "00:00:0C": "Cisco", "00:14:22": "Dell", "00:17:F2": "Apple",
            "00:1E:52": "Apple", "00:1F:F3": "Apple", "00:21:E9": "Samsung",
            "00:23:76": "HP", "00:25:00": "Apple", "00:26:BB": "Apple",
            "00:30:65": "Motorola", "04:0E:3C": "Intel", "08:00:27": "Oracle (VirtualBox)",
            "0C:9D:92": "Huawei", "10:9F:C9": "Intel", "1C:6F:65": "TP-Link",
            "20:4E:7F": "Asus", "24:4B:FE": "Microsoft", "28:6D:CD": "Xiaomi",
            "2C:33:7A": "Google", "30:9C:23": "Amazon", "34:96:72": "Intel",
            "38:0B:40": "Apple", "3C:5C:24": "Intel", "40:B0:76": "Apple",
            "44:65:0D": "Samsung", "48:5D:36": "Intel", "4C:1B:86": "Nothing Technology",
            "4C:7F:62": "Huawei", "50:2F:5E": "Intel", "54:60:09": "Intel",
            "5C:CF:7F": "Apple", "60:33:4B": "Intel", "64:66:B3": "Intel",
            "68:DB:F5": "Intel", "6C:88:14": "Apple", "70:8B:CD": "Apple",
            "74:85:2A": "Apple", "78:4F:43": "Intel", "7C:11:CB": "Intel",
            "7C:70:DB": "ASIX Electronics", "80:56:F2": "Intel", "80:9D:65": "FN-Link Technology",
            "84:7B:EB": "Apple", "88:66:5A": "Apple", "8C:85:90": "Intel",
            "8E:7A:67": "Shark Robotics", "90:0C:27": "Samsung", "94:65:2D": "Apple",
            "98:03:A0": "Apple", "9C:29:EF": "Intel", "A0:51:0B": "Intel",
            "A4:83:E7": "Intel", "A8:7E:EA": "Intel", "AC:1F:74": "Intel",
            "B0:7D:64": "Intel", "B4:0E:DE": "Intel", "B8:8A:EC": "Intel",
            "BC:76:70": "Intel", "C0:25:A5": "Intel", "C4:41:1E": "Apple",
            "C8:69:CD": "Intel", "CC:3D:82": "Intel", "D0:17:6A": "Intel",
            "D4:3D:7E": "Intel", "D8:5B:2A": "Apple", "DC:2B:2A": "Intel",
            "E0:1C:FC": "Intel", "E4:70:B8": "Intel", "E8:48:1F": "Intel",
            "EC:8E:AE": "Intel", "F0:6E:0B": "Intel", "F4:69:42": "Askey Computer",
            "F4:6B:EF": "Intel", "F8:32:E4": "Intel", "FC:15:B4": "Intel",
        }
        with open(VENDOR_FILE, 'w', encoding='utf-8') as f:
            json.dump(vendors, f, indent=2, ensure_ascii=False)
        return vendors

VENDORS = load_vendors()

def get_vendor(mac):
    if not mac or mac == "Unknown" or mac == "00:00:00:00:00:00":
        return "Unknown"
    prefix = mac.upper()[:8]
    if prefix in VENDORS:
        return VENDORS[prefix]
    short_prefix = mac.upper()[:5]
    if short_prefix in VENDORS:
        return VENDORS[short_prefix]
    return "Unknown"

def get_my_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "0.0.0.0"

# ============================================================
# AUTOMATICALLY DETECTED LOCAL NETWORK
# ============================================================
LOCAL_NETWORK = detect_current_network()

# ============================================================
# SCAN WITH NMAP (VERSION WITH REAL MACs AND HOSTNAMES)
# ============================================================
def scan_with_nmap(network=LOCAL_NETWORK, quiet=False):
    env = get_environment()

    if not quiet:
        print(f"🔍 Scanning network {network} with Nmap...")
        print(f"   📡 Detected environment: {env.upper()}")

    try:
        sanitized_network = sanitize_input(network)
        hosts = []
        ip_list = []

        if env == "wsl":
            cmd = ["sudo", "/usr/bin/nmap", "-sn", "-PE", "-PS443,4070", "-PA80", "-PP", sanitized_network]
            if not quiet:
                print("   🌐 Using advanced mode for WSL")
        else:
            cmd = ["nmap", "-sn", sanitized_network]

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)

        for line in result.stdout.split('\n'):
            if "Nmap scan report for" in line:
                parts = line.split()
                candidate_ip = parts[-1].strip('()')
                if candidate_ip and '.' in candidate_ip:
                    current_ip = candidate_ip
                    my_ip = get_my_ip()
                    if current_ip != my_ip:
                        ip_list.append(current_ip)

        if not quiet:
            print(f"   📍 Found {len(ip_list)} active IPs")

        for ip in ip_list:
            mac = get_mac_from_ip(ip)
            hostname = resolve_hostname(ip)
            vendor = get_vendor(mac) if mac != "00:00:00:00:00:00" else "Unknown"

            if mac == "00:00:00:00:00:00" and hostname:
                hostname_lower = hostname.lower()
                if "nothing" in hostname_lower:
                    vendor = "Nothing Technology"
                elif "samsung" in hostname_lower:
                    vendor = "Samsung"
                elif "apple" in hostname_lower or "iphone" in hostname_lower:
                    vendor = "Apple"
                elif "xiaomi" in hostname_lower:
                    vendor = "Xiaomi"

            hosts.append({
                "ip": ip,
                "mac": mac,
                "vendor": vendor if vendor != "Unknown" else "Device",
                "hostname": hostname if hostname else "Unknown",
                "status": "up",
                "last_seen": datetime.now().isoformat()
            })

            if not quiet:
                host_str = f" ({hostname})" if hostname else ""
                print(f"   ✅ {ip:15} | {mac:17} | {vendor}{host_str}")

        if not hosts and env == "wsl":
            if not quiet:
                print("   🔄 Fallback: Trying ARP...")
            try:
                arp_result = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10)
                for line in arp_result.stdout.split('\n'):
                    parts = line.split()
                    if len(parts) >= 2 and '.' in parts[0]:
                        ip = parts[0]
                        mac = parts[1].replace('-', ':').lower() if len(parts) > 1 else "00:00:00:00:00:00"
                        my_ip = get_my_ip()
                        if ip != my_ip and not ip.startswith("224.") and not ip.startswith("239."):
                            hostname = resolve_hostname(ip)
                            vendor = get_vendor(mac) if mac != "00:00:00:00:00:00" else "Unknown"
                            hosts.append({
                                "ip": ip,
                                "mac": mac,
                                "vendor": vendor,
                                "hostname": hostname if hostname else "Unknown",
                                "status": "up",
                                "last_seen": datetime.now().isoformat()
                            })
                            if not quiet:
                                print(f"   ✅ {ip:15} | {mac:17} | {hostname or 'Unknown'} ({vendor})")
            except Exception as e:
                if not quiet:
                    print(f"   ⚠️ Error in ARP fallback: {e}")

        return hosts

    except subprocess.TimeoutExpired:
        if not quiet:
            print("❌ Timeout during Nmap scan")
        return []
    except Exception as e:
        if not quiet:
            print(f"❌ Error in Nmap: {e}")
        return []

def scan_network(network=LOCAL_NETWORK, quiet=False):
    return scan_with_nmap(network, quiet)

def load_baseline():
    if BASELINE_FILE.exists():
        with open(BASELINE_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    return []

def detect_gateway_ip():
    try:
        import ipaddress
        import netifaces
        gateway = netifaces.gateways().get("default", {}).get(netifaces.AF_INET)
        if gateway:
            return str(ipaddress.IPv4Address(str(gateway[0]).strip()))
    except Exception:
        pass
    return None

def save_baseline(devices):
    """Save only validated Vigia scan results, marking the default gateway."""
    import ipaddress
    import re

    gateway_ip = detect_gateway_ip()
    normalized = []
    seen = {}
    conflicts = set()

    for device in devices:
        if not isinstance(device, dict):
            continue
        try:
            ip = str(ipaddress.IPv4Address(str(device.get("ip")).strip()))
        except (ipaddress.AddressValueError, ValueError):
            continue
        mac = str(device.get("mac") or "").strip().lower().replace("-", ":")
        if mac == "00:00:00:00:00:00":
            continue
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            continue
        if ip in seen and seen[ip] != mac:
            conflicts.add(ip)
            normalized = [item for item in normalized if item["ip"] != ip]
            continue
        if ip in conflicts or ip in seen:
            continue

        seen[ip] = mac
        saved = dict(device)
        saved["ip"] = ip
        saved["mac"] = mac
        if ip == gateway_ip:
            saved["role"] = "gateway"
            saved["is_gateway"] = True
        else:
            saved.pop("role", None)
            saved.pop("is_gateway", None)
        normalized.append(saved)

    with open(BASELINE_FILE, "w", encoding="utf-8") as f:
        json.dump(normalized, f, indent=2, ensure_ascii=False)
    return normalized

def log_alert(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(f"[{timestamp}] {message}\n")

def detect_changes(current_hosts, baseline):
    known_ips = {d['ip'] for d in baseline}
    current_ips = {h['ip'] for h in current_hosts}

    new_ips = current_ips - known_ips
    missing_ips = known_ips - current_ips

    new_devices = [h for h in current_hosts if h['ip'] in new_ips]
    missing_devices = [d for d in baseline if d['ip'] in missing_ips]

    return {"new": new_devices, "missing": missing_devices}

def main():
    parser = argparse.ArgumentParser(description="ATLANTIS Vigía - Network Scanner")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")
    parser.add_argument("--network", default=LOCAL_NETWORK, help="Network to scan (CIDR)")
    args = parser.parse_args()

    if args.json:
        current_hosts = scan_network(args.network, quiet=True)
        output = {"timestamp": datetime.now().isoformat(), "network": args.network, "devices": current_hosts, "total": len(current_hosts)}
        print(json.dumps(output, ensure_ascii=False))
        return

    print("╔" + "═"*68 + "╗")
    print("║     ATLANTIS - VIGÍA v5.8 (RELATIVE PATHS)            ║")
    print("╚" + "═"*68 + "╝")

    env = get_environment()
    my_ip = get_my_ip()
    print(f"🖥️  Your IP: {my_ip}")
    print(f"🌐 Detected network: {LOCAL_NETWORK}")
    print(f"📡 Environment: {env.upper()}")
    print()

    current_hosts = scan_network(LOCAL_NETWORK, quiet=False)

    if not current_hosts:
        print("❌ No devices detected.")
        return

    print(f"\n📡 Devices found: {len(current_hosts)}")
    print("\n📋 DETECTED DEVICES LIST:")
    print("-" * 85)
    for h in current_hosts:
        host_str = f" ({h['hostname']})" if h['hostname'] != "Unknown" else ""
        print(f"   IP: {h['ip']:<15} | MAC: {h['mac']:<17} | {h['vendor']:<20}{host_str}")

    baseline = load_baseline()

    if not baseline:
        print("\n🆕 First run. Creating baseline...")
        save_baseline(current_hosts)
        log_alert("Initial baseline created")
        print("✅ Baseline created.")
        return

    changes = detect_changes(current_hosts, baseline)

    if changes["new"] or changes["missing"]:
        print("\n" + "="*70)
        print("🚨 ALERT! CHANGES DETECTED:")
        print("="*70)

        if changes["new"]:
            print("\n🆕 NEW DEVICES:")
            for d in changes["new"]:
                print(f"   + {d['ip']} | {d['mac']} | {d['vendor']} | {d['hostname']}")
                log_alert(f"New device: {d['ip']} - {d['mac']} - {d['vendor']}")

        if changes["missing"]:
            print("\n⚠️ MISSING DEVICES:")
            for d in changes["missing"]:
                print(f"   - {d['ip']} | {d['mac']} | {d['vendor']}")
                log_alert(f"Device missing: {d['ip']} - {d['mac']} - {d['vendor']}")

        response = input("\nUpdate baseline? (y/n): ").lower()
        if response == 'y':
            save_baseline(current_hosts)
            print("✅ Baseline updated.")
    else:
        print("\n✅ All good.")

if __name__ == "__main__":
    main()
