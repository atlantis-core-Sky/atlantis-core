#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
ATLANTIS - ARP SPOOFING DETECTOR v3.4 (RELATIVE PATHS)
• Real-time ARP monitoring with configurable timeout
• JSON output for NEMESIS integration
• Proper signal handling (Ctrl+C works on Windows)
• Threshold-based alerting
• Persistent alert storage
• Input sanitization
• Automatic network detection (works on any network)
• Human-gated block proposals for detected spoofing
• RELATIVE PATHS to the Atlantis executable
"""

import os
import sys
import json
import time
import signal
import argparse
import re
import ipaddress
import threading
import subprocess
import shlex
import socket
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any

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

    script_dir = Path(__file__).parent.absolute()
    return script_dir.parent.parent

# ============================================================
# CONFIGURATION - RELATIVE PATHS
# ============================================================
BASE_PATH = get_base_path()
DATA_DIR = BASE_PATH / "data"
DEFENSA_DIR = DATA_DIR / "defensa"

DATA_DIR.mkdir(parents=True, exist_ok=True)
DEFENSA_DIR.mkdir(parents=True, exist_ok=True)

BASELINE_FILE = DEFENSA_DIR / "baseline.json"
LOG_FILE = DEFENSA_DIR / "detective.log"
ALERTS_FILE = DEFENSA_DIR / "detective_alerts.json"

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
# WINDOWS ENCODING FIX (CRITICAL FOR NEMESIS)
# ============================================================
if sys.platform == "win32":
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

# ============================================================
# SCAPY IMPORT WITH GRACEFUL FALLBACK
# ============================================================
try:
    from scapy.all import sniff, ARP, Ether
    from scapy.all import conf as scapy_conf
    SCAPY_AVAILABLE = True
except ImportError as e:
    SCAPY_AVAILABLE = False
    SCAPY_ERROR = str(e)

# ============================================================
# PROFESSIONAL LOGGING
# ============================================================
class Logger:
    """Professional logging with file and console output"""

    def __init__(self, log_file: Path, verbose: bool = False):
        self.log_file = log_file
        self.verbose = verbose

    def info(self, message: str):
        self._write("INFO", message)
        if self.verbose:
            print(f"INFO: {message}")

    def warning(self, message: str):
        self._write("WARNING", message)
        if self.verbose:
            print(f"WARN: {message}")

    def error(self, message: str):
        self._write("ERROR", message)
        if self.verbose:
            print(f"ERROR: {message}")

    def success(self, message: str):
        self._write("SUCCESS", message)
        if self.verbose:
            print(f"OK: {message}")

    def alert(self, message: str):
        self._write("ALERT", message)
        if self.verbose:
            print(f"ALERT: {message}")

    def _write(self, level: str, message: str):
        try:
            timestamp = datetime.now().isoformat()
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(f"[{timestamp}] {level}: {message}\n")
        except Exception:
            pass

# ============================================================
# ARP DETECTION ENGINE
# ============================================================

class ARPDetector:
    """Professional ARP Spoofing Detection Engine with Auto-Block"""

    def __init__(
        self,
        threshold: int = 3,
        json_output: bool = False,
        verbose: bool = False,
        timeout: Optional[int] = None,
        log_file: Path = LOG_FILE,
        auto_block: bool = True,
    ):
        self.trust_table: Dict[str, str] = {}
        self.gateway_ip: Optional[str] = None
        self.baseline_loaded = False
        self.observed_unknown = set()
        self.alerts: List[Dict[str, Any]] = []
        self.threshold = threshold
        self.json_output = json_output
        self.verbose = verbose
        self.timeout = timeout
        self.running = False
        self.alert_count = 0
        self.logger = Logger(log_file, verbose)
        self.current_network = detect_current_network()
        self.auto_block = auto_block

        self._load_baseline()

    @staticmethod
    def _normalize_ip(value) -> Optional[str]:
        try:
            return str(ipaddress.IPv4Address(str(value).strip()))
        except (ipaddress.AddressValueError, ValueError):
            return None

    @staticmethod
    def _normalize_mac(value) -> Optional[str]:
        mac = str(value).strip().lower().replace("-", ":")
        if mac == "00:00:00:00:00:00":
            return None
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            return None
        return mac

    @classmethod
    def _detect_gateway_ip(cls) -> Optional[str]:
        try:
            import netifaces
            gateway = netifaces.gateways().get("default", {}).get(netifaces.AF_INET)
            if gateway:
                return cls._normalize_ip(gateway[0])
        except Exception:
            pass
        return None

    def _load_baseline(self) -> bool:
        self.trust_table = {}
        self.gateway_ip = None
        self.baseline_loaded = False
        if not BASELINE_FILE.exists():
            self.logger.warning("No baseline file found. Run Vigia first.")
            return False
        try:
            with open(BASELINE_FILE, "r", encoding="utf-8") as f:
                payload = json.load(f)
            devices = payload.get("devices", []) if isinstance(payload, dict) else payload
            if not isinstance(devices, list):
                raise ValueError("baseline must be a list of devices")

            conflicts = set()
            for device in devices:
                if not isinstance(device, dict):
                    continue
                ip = self._normalize_ip(device.get("ip"))
                mac = self._normalize_mac(device.get("mac"))
                if not ip or not mac:
                    continue
                if ip in self.trust_table and self.trust_table[ip] != mac:
                    conflicts.add(ip)
                    del self.trust_table[ip]
                    continue
                if ip not in conflicts:
                    self.trust_table[ip] = mac
                if device.get("role") == "gateway" or device.get("is_gateway") is True:
                    self.gateway_ip = ip

            if self.gateway_ip not in self.trust_table:
                self.gateway_ip = self._detect_gateway_ip()
            self.baseline_loaded = bool(self.trust_table)
            self.logger.success(
                f"Loaded {len(self.trust_table)} trusted devices from Vigia baseline"
                + (f"; gateway {self.gateway_ip}" if self.gateway_ip else "")
            )
            if conflicts:
                self.logger.warning(
                    "Ignored conflicting baseline mappings for: " + ", ".join(sorted(conflicts))
                )
            return self.baseline_loaded
        except Exception as e:
            self.logger.error(f"Failed to load baseline: {e}")
            return False

    def add_to_trust(self, ip: str, mac: str) -> bool:
        """Trust is loaded only from the Vigia baseline, never learned from ARP."""
        self.logger.warning(
            "Refused to learn trust from ARP traffic; update the Vigia baseline instead"
        )
        return False

    def _propose_block_attacker(self, ip: str, reason: str = "ARP spoofing detected"):
        """Phase 2 (human gate): detections propose a block; a human approves."""
        try:
            import proposals
            result = proposals.propose_block(
                ip,
                reason=reason,
                source="detective_arp",
            )
            self.logger.info(f"Block proposed for IP {ip} (ref: {result.get('id', result.get('status'))})")
        except Exception as e:
            self.logger.error(f"Error proposing block for IP {ip}: {e}")

    def process_packet(self, packet) -> Optional[Dict[str, Any]]:
        if ARP not in packet:
            return None

        arp = packet[ARP]
        packet_info = {
            "timestamp": datetime.now().isoformat(),
            "src_ip": arp.psrc,
            "src_mac": str(arp.hwsrc).lower(),
            "dst_ip": arp.pdst,
            "dst_mac": str(arp.hwdst).lower() if arp.hwdst else "00:00:00:00:00:00",
            "operation": "request" if arp.op == 1 else "reply",
            "interface": getattr(packet, "sniffed_on", None),
            "trust_status": "not_evaluated",
            "is_gateway": False,
        }

        if arp.op != 2:
            return packet_info

        src_ip = self._normalize_ip(arp.psrc)
        src_mac = self._normalize_mac(arp.hwsrc)
        if not src_ip or not src_mac:
            packet_info["trust_status"] = "invalid"
            return packet_info

        packet_info["src_ip"] = src_ip
        packet_info["src_mac"] = src_mac
        packet_info["is_gateway"] = src_ip == self.gateway_ip
        expected_mac = self.trust_table.get(src_ip)

        if expected_mac and src_mac != expected_mac:
            is_gateway = packet_info["is_gateway"]
            alert = {
                "type": "ARP_SPOOFING",
                "severity": "CRITICAL" if is_gateway else "HIGH",
                "timestamp": packet_info["timestamp"],
                "ip": src_ip,
                "expected_mac": expected_mac,
                "detected_mac": src_mac,
                "dst_ip": packet_info["dst_ip"],
                "interface": packet_info["interface"],
                "alert_id": self.alert_count + 1,
                "is_gateway": is_gateway,
                "gateway_ip": self.gateway_ip,
                "trust_status": "mismatch",
            }
            self.alerts.append(alert)
            self.alert_count += 1
            self.logger.alert(
                f"ARP spoofing detected! IP={src_ip}, "
                f"Expected MAC={expected_mac}, Detected MAC={src_mac}"
                + (" (gateway)" if is_gateway else "")
            )
            self._save_alert(alert)
            if self.auto_block:
                reason = (
                    "Gateway ARP spoofing detected"
                    if is_gateway else "ARP spoofing detected"
                )
                self.logger.info(f"Proposing block for IP {src_ip} (human gate)")
                self._propose_block_attacker(src_ip, reason=reason)
            return alert

        if expected_mac:
            packet_info["trust_status"] = "trusted"
            return packet_info

        packet_info["trust_status"] = "unknown"
        observed = (src_ip, src_mac)
        if observed not in self.observed_unknown:
            self.observed_unknown.add(observed)
            self.logger.warning(
                f"Unknown ARP reply not trusted: {src_ip} -> {src_mac}; "
                "run Vigia to update the baseline"
            )
        return packet_info

    def _save_alert(self, alert: Dict[str, Any]):
        try:
            alerts = []
            if ALERTS_FILE.exists():
                with open(ALERTS_FILE, 'r', encoding='utf-8') as f:
                    alerts = json.load(f)

            alerts.append(alert)
            if len(alerts) > 1000:
                alerts = alerts[-1000:]

            with open(ALERTS_FILE, 'w', encoding='utf-8') as f:
                json.dump(alerts, f, indent=2, ensure_ascii=False)
        except Exception as e:
            self.logger.error(f"Failed to save alert: {e}")

    def start_monitoring(self, interface: Optional[str] = None):
        self.running = True

        if interface:
            scapy_conf.iface = interface
            self.logger.info(f"Using interface: {interface}")

        if not self.json_output and self.verbose:
            print("\n🔍 ARP Detective started. Monitoring...")
            print(f"   🌐 Detected network: {self.current_network}")
            print(f"   🔒 Automatic block: {'ENABLED' if self.auto_block else 'DISABLED'}")
            print("   Press Ctrl+C to stop.\n")

        try:
            sniff_kwargs = {
                "filter": "arp",
                "prn": self._packet_handler,
                "store": 0,
                "stop_filter": lambda _: not self.running
            }

            if self.timeout is not None:
                sniff_kwargs["timeout"] = self.timeout
                self.logger.info(f"Timeout set to {self.timeout} seconds")

            sniff(**sniff_kwargs)

        except PermissionError:
            self.logger.error("Permission denied. Run as administrator.")
            if not self.json_output:
                print("\n❌ Error: Administrator privileges required.")
            sys.exit(1)
        except Exception as e:
            self.logger.error(f"Sniffing error: {e}")
            if not self.json_output:
                print(f"\n❌ Error: {e}")

    def _packet_handler(self, packet):
        result = self.process_packet(packet)

        if result and not self.json_output and self.verbose:
            if isinstance(result, dict) and result.get("type") == "ARP_SPOOFING":
                self._display_alert(result)

    def _display_alert(self, alert: Dict[str, Any]):
        print(f"\n🚨 ARP SPOOFING DETECTED!")
        print(f"   IP: {alert['ip']}")
        print(f"   Expected MAC: {alert['expected_mac']}")
        print(f"   Detected MAC: {alert['detected_mac']}")
        print(f"   Time: {alert['timestamp']}")
        print(f"   Alert #{alert['alert_id']}\n")

    def get_alerts(self, limit: int = 10) -> List[Dict[str, Any]]:
        return self.alerts[-limit:]

    def get_stats(self) -> Dict[str, Any]:
        return {
            "trust_table_size": len(self.trust_table),
            "gateway_ip": self.gateway_ip,
            "baseline_loaded": self.baseline_loaded,
            "observed_unknown_count": len(self.observed_unknown),
            "total_alerts": self.alert_count,
            "running": self.running,
            "threshold": self.threshold,
            "timeout": self.timeout,
            "current_network": self.current_network,
            "auto_block": self.auto_block,
        }

    def stop(self):
        self.running = False
        self.logger.info("Stopping ARP Detective")

detector_instance = None

def signal_handler(sig, frame):
    print("\n\n🛑 Received interrupt signal. Stopping...")
    if detector_instance:
        detector_instance.stop()
    sys.exit(0)

signal.signal(signal.SIGINT, signal_handler)

def get_active_interface() -> Optional[str]:
    try:
        import netifaces
        gateways = netifaces.gateways()
        if 'default' in gateways and netifaces.AF_INET in gateways['default']:
            return gateways['default'][netifaces.AF_INET][1]
    except ImportError:
        pass

    if sys.platform == "win32":
        try:
            result = subprocess.run(
                ["wmic", "nic", "where", "NetEnabled=true", "get", "NetConnectionID"],
                capture_output=True, text=True, encoding='utf-8',
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            lines = [line.strip() for line in result.stdout.split('\n') if line.strip()]
            if len(lines) > 1:
                return lines[1]
        except:
            pass
    return None

def check_admin() -> bool:
    if sys.platform == "win32":
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except:
            return False
    else:
        try:
            return os.geteuid() == 0
        except:
            return False

def main():
    if not SCAPY_AVAILABLE:
        print("❌ Scapy is not installed or failed to import.")
        print(f"   Error: {SCAPY_ERROR}")
        print("\n   Install with: python -m pip install scapy")
        sys.exit(1)

    parser = argparse.ArgumentParser(
        description="ATLANTIS ARP Spoofing Detector v3.4 - Adaptive Edition",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
EXAMPLES:
  python detective_arp.py --verbose
  python detective_arp.py --json --timeout 30
  python detective_arp.py --interface "Ethernet" --threshold 5
  python detective_arp.py --oneshot --timeout 10
        """
    )

    parser.add_argument("--interface", "-i", help="Network interface to monitor")
    parser.add_argument("--json", action="store_true", help="JSON output mode for NEMESIS")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose console output")
    parser.add_argument("--threshold", "-t", type=int, default=3, help="Alert threshold")
    parser.add_argument("--timeout", type=int, help="Monitoring timeout in seconds")
    parser.add_argument("--oneshot", "-1", action="store_true", help="One-shot mode")
    parser.add_argument("--no-auto-block", action="store_true", help="Disable automatic IP blocking")
    parser.add_argument("--log-file", type=Path, default=LOG_FILE, help="Log file path")

    args = parser.parse_args()

    if args.oneshot and args.timeout is None:
        args.timeout = 10

    if not check_admin():
        print("❌ Administrator privileges required for packet sniffing.")
        print("   Please run as administrator.")
        sys.exit(1)

    if not args.interface:
        args.interface = get_active_interface()
        if args.verbose and args.interface:
            print(f"🌐 Auto-detected interface: {args.interface}")

    global detector_instance
    detector_instance = ARPDetector(
        threshold=args.threshold,
        json_output=args.json,
        verbose=args.verbose,
        timeout=args.timeout,
        log_file=args.log_file,
        auto_block=not args.no_auto_block,
    )

    if args.json:
        detector_instance.start_monitoring(interface=args.interface)

        output = {
            "success": True,
            "timestamp": datetime.now().isoformat(),
            "interface": args.interface,
            "trust_table_size": len(detector_instance.trust_table),
            "alerts": detector_instance.get_alerts(),
            "stats": detector_instance.get_stats(),
            "version": "3.4"
        }
        print(json.dumps(output, ensure_ascii=False))
        return

    print("╔" + "═"*68 + "╗")
    print("║     ATLANTIS - ARP DETECTIVE v3.4 (ADAPTIVE)         ║")
    print("╚" + "═"*68 + "╝")
    print()

    print(f"📊 Configuration:")
    print(f"   • Interface: {args.interface or 'auto'}")
    print(f"   • Threshold: {args.threshold}")
    print(f"   • Timeout: {args.timeout if args.timeout else 'continuous'}")
    print(f"   • Mode: {'one-shot' if args.oneshot else 'continuous'}")
    print(f"   • Detected network: {detector_instance.current_network}")
    print(f"   • Auto-block: {'ENABLED' if detector_instance.auto_block else 'DISABLED'}")
    print()

    try:
        detector_instance.start_monitoring(interface=args.interface)
    except KeyboardInterrupt:
        print("\n🛑 Stopped by user.")
    except Exception as e:
        print(f"\n❌ Error: {e}")
    finally:
        if args.verbose:
            print(f"\n📊 Final Statistics:")
            print(f"   • Total alerts: {detector_instance.alert_count}")
            print(f"   • Trust table size: {len(detector_instance.trust_table)}")

if __name__ == "__main__":
    main()
