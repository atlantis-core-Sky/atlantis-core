#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ATLANTIS - ML ANOMALY DETECTION
Isolation Forest over Atlantis event logs.
Features v2: event context, connection counts, byte ratios,
port history and entropy, and per-device history.
"""

import os
import sys
import json
import argparse
import pickle
import ipaddress
import math
import warnings
from collections import Counter
import numpy as np
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple

warnings.filterwarnings("ignore")

try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

# Importar crypto_helper si está disponible
try:
    from crypto_helper import parse_event_line, is_encrypted
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

# ============================================================
# DETECCIÓN DE RUTA BASE (ADAPTABLE)
# ============================================================
def get_base_path() -> Path:
    """Detecta la ruta base de Atlantis automáticamente"""
    # Buscar ejecutable
    try:
        import subprocess as sp
        result = sp.run(["which", "atlantis"], capture_output=True, text=True)
        if result.returncode == 0 and result.stdout.strip():
            exe_path = Path(result.stdout.strip())
            if exe_path.exists():
                return exe_path.parent
    except:
        pass
    
    # Buscar por estructura de carpetas
    script_dir = Path(__file__).parent.absolute()
    possible_paths = [
        script_dir.parent.parent,   # raíz del proyecto
        script_dir.parent,          # scripts/
        Path.cwd(),
        Path.home() / "atlantis-core",
    ]
    
    for path in possible_paths:
        if (path / "data").exists():
            return path
    
    return script_dir.parent.parent

# ============================================================
# CONFIGURACIÓN
# ============================================================
BASE_PATH = get_base_path()
DATA_DIR = BASE_PATH / "data"
ANOMALY_DIR = DATA_DIR / "anomaly_data"
MODEL_DIR = ANOMALY_DIR / "model"
DETECTIONS_FILE = ANOMALY_DIR / "detections.jsonl"
MODEL_FILE = MODEL_DIR / "isolation_forest.pkl"
SCALER_FILE = MODEL_DIR / "scaler.pkl"
FEATURE_STATE_FILE = MODEL_DIR / "feature_state.json"

ANOMALY_DIR.mkdir(parents=True, exist_ok=True)
MODEL_DIR.mkdir(parents=True, exist_ok=True)

# ============================================================
# AUTO-DETECCIÓN DE ARCHIVOS DE EVENTOS
# ============================================================
EVENT_JSON_FILES = {
    "detective_alerts.json",
    "arp_alerts.json",
    "radar_alerts.json",
}

def find_event_files() -> List[Path]:
    """Find Atlantis event logs without treating config or state as events."""
    if not DATA_DIR.exists():
        return []
    event_files = []
    for file in DATA_DIR.rglob("*"):
        if not file.is_file() or "anomaly_data" in file.parts:
            continue
        if file.suffix == ".jsonl" or file.name in EVENT_JSON_FILES:
            event_files.append(file)
    return sorted(event_files)

# ============================================================
# LOGGER
# ============================================================
class Logger:
    def __init__(self, verbose: bool = False):
        self.verbose = verbose
    
    def log(self, level: str, msg: str):
        if self.verbose:
            print(f"{level}: {msg}")
    
    def info(self, msg): self.log("INFO", msg)
    def success(self, msg): self.log("OK", msg)
    def warning(self, msg): self.log("WARN", msg)
    def error(self, msg): self.log("ERROR", msg)

# ============================================================
# FEATURE EXTRACTOR
# ============================================================
class FeatureExtractor:
    FEATURE_VERSION = 2
    FEATURE_NAMES = [
        "has_timestamp", "hour_sin", "hour_cos", "is_weekend",
        "has_severity", "severity", "has_score", "score",
        "event_type_known", "event_type_frequency",
        "ip_is_private", "ip_is_loopback",
        "has_port", "port_log", "port_well_known", "port_common_service",
        "has_connection_count", "connection_count_log",
        "has_bytes", "bytes_total_log", "bytes_sent_ratio",
        "reasons_count_log", "threat_intel_malicious", "quarantined",
        "mac_changed", "packet_size_log",
        "identity_known", "identity_event_count_log",
        "identity_type_count_log", "identity_unique_ports_log",
        "identity_port_entropy", "identity_seen_port",
        "identity_connection_avg_log", "identity_has_bytes",
        "identity_bytes_sent_ratio", "has_identity_recency",
        "identity_recency_hours_log",
    ]
    EVENT_TYPES = {
        "new_device", "device_disappeared", "arp_spoofing",
        "malware_detection", "honeypot_attack", "blocked_ip",
        "bruteforce_attempt", "traffic_anomaly", "active_connection",
        "packet_capture",
    }
    COMMON_PORTS = {21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 3389, 8080, 8443}

    def __init__(self):
        self.severity_map = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}
        self.total_events = 0
        self.type_counts = Counter()
        self.profiles = {}

    @staticmethod
    def normalize_event_type(event: Dict) -> str:
        raw = event.get("event_type") or event.get("type") or "unknown"
        normalized = str(raw).strip().lower().replace("-", "_").replace(" ", "_")
        return normalized or "unknown"

    @staticmethod
    def _first(event: Dict, keys):
        for key in keys:
            value = event.get(key)
            if value is not None and value != "":
                return value
        return None

    @classmethod
    def _ip(cls, event: Dict) -> str:
        value = cls._first(event, ("ip", "device_ip", "src_ip", "remote_ip", "client_ip"))
        return str(value).strip() if value is not None else ""

    @classmethod
    def _mac(cls, event: Dict) -> str:
        value = cls._first(event, ("mac", "detected_mac", "new_mac", "device_mac"))
        mac = str(value).strip().lower().replace("-", ":") if value is not None else ""
        if mac in ("", "unknown", "00:00:00:00:00:00"):
            return ""
        return mac

    @classmethod
    def _identity(cls, event: Dict) -> str:
        mac = cls._mac(event)
        if mac:
            return f"mac:{mac}"
        ip = cls._ip(event)
        return f"ip:{ip}" if ip else "unknown"

    @staticmethod
    def _number(value):
        try:
            number = float(value)
        except (TypeError, ValueError):
            return None
        return number if math.isfinite(number) else None

    @classmethod
    def _port(cls, event: Dict):
        number = cls._number(cls._first(event, ("port", "dst_port", "destination_port", "remote_port")))
        if number is None:
            return None
        port = int(number)
        return port if 0 < port <= 65535 else None

    @classmethod
    def _timestamp(cls, event: Dict):
        raw = cls._first(event, ("timestamp", "last_seen", "date_added", "first_seen", "time"))
        if raw is None:
            return None
        if isinstance(raw, (int, float)):
            try:
                return datetime.fromtimestamp(raw)
            except (OverflowError, OSError, ValueError):
                return None
        try:
            return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        except ValueError:
            return None

    @classmethod
    def _connection_count(cls, event: Dict):
        number = cls._number(cls._first(event, ("connection_count", "connections")))
        return max(0.0, number) if number is not None else None

    @classmethod
    def _bytes(cls, event: Dict):
        sent = cls._number(cls._first(event, ("bytes_sent", "sent_bytes")))
        received = cls._number(cls._first(event, ("bytes_recv", "bytes_received", "received_bytes")))
        if sent is None and received is None:
            return None, None
        return max(0.0, sent or 0.0), max(0.0, received or 0.0)

    @staticmethod
    def _empty_profile() -> Dict:
        return {
            "count": 0,
            "types": Counter(),
            "ports": Counter(),
            "connection_total": 0.0,
            "connection_observations": 0,
            "bytes_sent": 0.0,
            "bytes_recv": 0.0,
            "timestamps": [],
        }

    def fit(self, events: List[Dict]):
        self.total_events = 0
        self.type_counts = Counter()
        self.profiles = {}
        for event in events:
            if not isinstance(event, dict):
                continue
            self.total_events += 1
            event_type = self.normalize_event_type(event)
            self.type_counts[event_type] += 1
            identity = self._identity(event)
            profile = self.profiles.setdefault(identity, self._empty_profile())
            profile["count"] += 1
            profile["types"][event_type] += 1
            port = self._port(event)
            if port is not None:
                profile["ports"][str(port)] += 1
            connections = self._connection_count(event)
            if connections is not None:
                profile["connection_total"] += connections
                profile["connection_observations"] += 1
            sent, received = self._bytes(event)
            if sent is not None:
                profile["bytes_sent"] += sent
                profile["bytes_recv"] += received
            timestamp = self._timestamp(event)
            if timestamp is not None:
                profile["timestamps"].append(timestamp.timestamp())
                profile["timestamps"] = sorted(profile["timestamps"])[-20:]
        return self

    def state_dict(self) -> Dict:
        return {
            "feature_version": self.FEATURE_VERSION,
            "feature_names": list(self.FEATURE_NAMES),
            "total_events": self.total_events,
            "type_counts": dict(self.type_counts),
            "profiles": {
                identity: {
                    "count": profile["count"],
                    "types": dict(profile["types"]),
                    "ports": dict(profile["ports"]),
                    "connection_total": profile["connection_total"],
                    "connection_observations": profile["connection_observations"],
                    "bytes_sent": profile["bytes_sent"],
                    "bytes_recv": profile["bytes_recv"],
                    "timestamps": list(profile["timestamps"]),
                }
                for identity, profile in self.profiles.items()
            },
        }

    def load_state_dict(self, state: Dict) -> bool:
        if not isinstance(state, dict):
            return False
        if state.get("feature_version") != self.FEATURE_VERSION:
            return False
        if state.get("feature_names") != list(self.FEATURE_NAMES):
            return False
        self.total_events = int(state.get("total_events", 0) or 0)
        self.type_counts = Counter({
            str(key): int(value)
            for key, value in (state.get("type_counts") or {}).items()
        })
        self.profiles = {}
        for identity, raw in (state.get("profiles") or {}).items():
            if not isinstance(raw, dict):
                continue
            profile = self._empty_profile()
            profile["count"] = int(raw.get("count", 0) or 0)
            profile["types"] = Counter({
                str(key): int(value) for key, value in (raw.get("types") or {}).items()
            })
            profile["ports"] = Counter({
                str(key): int(value) for key, value in (raw.get("ports") or {}).items()
            })
            profile["connection_total"] = float(raw.get("connection_total", 0.0) or 0.0)
            profile["connection_observations"] = int(raw.get("connection_observations", 0) or 0)
            profile["bytes_sent"] = float(raw.get("bytes_sent", 0.0) or 0.0)
            profile["bytes_recv"] = float(raw.get("bytes_recv", 0.0) or 0.0)
            profile["timestamps"] = sorted(
                float(value) for value in (raw.get("timestamps") or [])
            )[-20:]
            self.profiles[str(identity)] = profile
        return True

    @staticmethod
    def _bounded_log(value: float, ceiling: float) -> float:
        return min(1.0, math.log1p(max(0.0, value)) / math.log1p(ceiling))

    def extract(self, event: Dict, leave_one_out: bool = False) -> np.ndarray:
        if not isinstance(event, dict):
            event = {}
        event_type = self.normalize_event_type(event)
        timestamp = self._timestamp(event)
        ip = self._ip(event)
        port = self._port(event)
        connections = self._connection_count(event)
        bytes_sent, bytes_recv = self._bytes(event)

        severity_raw = event.get("severity")
        severity = self.severity_map.get(str(severity_raw).strip().lower(), 0.5) if severity_raw is not None else 0.5

        threat_info = event.get("threat_info") if isinstance(event.get("threat_info"), dict) else {}
        score_raw = self._first(event, ("score", "confidence"))
        if score_raw is None:
            score_raw = threat_info.get("confidence")
        score_number = self._number(score_raw)
        if score_number is None:
            score = 0.5
        else:
            if score_number > 1.0:
                score_number /= 100.0
            score = min(1.0, max(0.0, score_number))

        try:
            parsed_ip = ipaddress.ip_address(ip) if ip else None
        except ValueError:
            parsed_ip = None

        reasons = event.get("reasons")
        reasons_count = len(reasons) if isinstance(reasons, list) else (1 if reasons else 0)
        packet_size = self._number(self._first(event, ("packet_size", "size"))) or 0.0

        expected_mac = str(event.get("expected_mac") or event.get("old_mac") or "").strip().lower().replace("-", ":")
        detected_mac = str(event.get("detected_mac") or event.get("new_mac") or "").strip().lower().replace("-", ":")
        mac_changed = bool(expected_mac and detected_mac and expected_mac != detected_mac)

        total_events = max(0, self.total_events - (1 if leave_one_out else 0))
        type_count = max(0, self.type_counts.get(event_type, 0) - (1 if leave_one_out else 0))

        identity = self._identity(event)
        profile = self.profiles.get(identity, {}) if identity != "unknown" else {}
        profile_count = max(0, int(profile.get("count", 0) or 0) - (1 if leave_one_out else 0))
        profile_type_count = max(
            0,
            int((profile.get("types") or {}).get(event_type, 0)) - (1 if leave_one_out else 0),
        )

        profile_ports = Counter(profile.get("ports") or {})
        if leave_one_out and port is not None and profile_ports.get(str(port), 0) > 0:
            profile_ports[str(port)] -= 1
            if profile_ports[str(port)] == 0:
                del profile_ports[str(port)]
        unique_ports = len(profile_ports)
        port_total = sum(profile_ports.values())
        if port_total > 0 and unique_ports > 1:
            entropy = -sum(
                (count / port_total) * math.log2(count / port_total)
                for count in profile_ports.values()
            )
            port_entropy = entropy / math.log2(unique_ports)
        else:
            port_entropy = 0.0

        connection_total = float(profile.get("connection_total", 0.0) or 0.0)
        connection_observations = int(profile.get("connection_observations", 0) or 0)
        if leave_one_out and connections is not None:
            connection_total = max(0.0, connection_total - connections)
            connection_observations = max(0, connection_observations - 1)
        connection_average = (
            connection_total / connection_observations if connection_observations else 0.0
        )

        profile_bytes_sent = float(profile.get("bytes_sent", 0.0) or 0.0)
        profile_bytes_recv = float(profile.get("bytes_recv", 0.0) or 0.0)
        if leave_one_out and bytes_sent is not None:
            profile_bytes_sent = max(0.0, profile_bytes_sent - bytes_sent)
            profile_bytes_recv = max(0.0, profile_bytes_recv - bytes_recv)
        profile_bytes_total = profile_bytes_sent + profile_bytes_recv

        recency_hours = None
        if timestamp is not None:
            event_epoch = timestamp.timestamp()
            profile_timestamps = list(profile.get("timestamps") or [])
            if leave_one_out and event_epoch in profile_timestamps:
                profile_timestamps.remove(event_epoch)
            earlier = [value for value in profile_timestamps if value <= event_epoch]
            if earlier:
                recency_hours = max(0.0, (event_epoch - max(earlier)) / 3600.0)

        bytes_total = (bytes_sent + bytes_recv) if bytes_sent is not None else 0.0
        features = [
            1.0 if timestamp is not None else 0.0,
            math.sin(2.0 * math.pi * timestamp.hour / 24.0) if timestamp is not None else 0.0,
            math.cos(2.0 * math.pi * timestamp.hour / 24.0) if timestamp is not None else 0.0,
            1.0 if timestamp is not None and timestamp.weekday() >= 5 else 0.0,
            1.0 if severity_raw is not None else 0.0,
            severity,
            1.0 if score_number is not None else 0.0,
            score,
            1.0 if event_type in self.EVENT_TYPES else 0.0,
            (type_count / total_events) if total_events else 0.0,
            1.0 if parsed_ip is not None and parsed_ip.is_private else 0.0,
            1.0 if parsed_ip is not None and parsed_ip.is_loopback else 0.0,
            1.0 if port is not None else 0.0,
            self._bounded_log(port or 0, 65535),
            1.0 if port is not None and port <= 1023 else 0.0,
            1.0 if port in self.COMMON_PORTS else 0.0,
            1.0 if connections is not None else 0.0,
            self._bounded_log(connections or 0.0, 10000),
            1.0 if bytes_sent is not None else 0.0,
            self._bounded_log(bytes_total, 1000000000),
            (bytes_sent / bytes_total) if bytes_total > 0 else 0.5,
            self._bounded_log(reasons_count, 10),
            1.0 if threat_info.get("malicious") or event.get("malicious") else 0.0,
            1.0 if event.get("quarantined") else 0.0,
            1.0 if mac_changed else 0.0,
            self._bounded_log(packet_size, 65535),
            1.0 if profile_count > 0 else 0.0,
            self._bounded_log(profile_count, 1000),
            self._bounded_log(profile_type_count, 1000),
            self._bounded_log(unique_ports, 1024),
            port_entropy,
            1.0 if port is not None and profile_ports.get(str(port), 0) > 0 else 0.0,
            self._bounded_log(connection_average, 10000),
            1.0 if profile_bytes_total > 0 else 0.0,
            (profile_bytes_sent / profile_bytes_total) if profile_bytes_total > 0 else 0.5,
            1.0 if recency_hours is not None else 0.0,
            self._bounded_log(recency_hours or 0.0, 24 * 365),
        ]
        return np.array(features, dtype=np.float32).reshape(1, -1)

# ============================================================
# MODEL
# ============================================================

class AnomalyDetector:
    def __init__(self, contamination: float = 0.1, logger: Logger = None):
        self.model = None
        self.scaler = None
        self.contamination = contamination
        self.extractor = FeatureExtractor()
        self.logger = logger or Logger(False)
        self.feature_state_loaded = False
        self._load()

    def _load(self) -> bool:
        if not (MODEL_FILE.exists() and SCALER_FILE.exists() and FEATURE_STATE_FILE.exists()):
            return False
        try:
            state = json.loads(FEATURE_STATE_FILE.read_text(encoding="utf-8"))
            if not self.extractor.load_state_dict(state):
                self.logger.warning("Saved feature state is incompatible; retraining is required")
                return False
            with open(MODEL_FILE, "rb") as f:
                model = pickle.load(f)
            with open(SCALER_FILE, "rb") as f:
                scaler = pickle.load(f)
            expected = len(FeatureExtractor.FEATURE_NAMES)
            if getattr(model, "n_features_in_", expected) != expected:
                self.logger.warning("Saved model feature count is incompatible; retraining is required")
                return False
            if getattr(scaler, "n_features_in_", expected) != expected:
                self.logger.warning("Saved scaler feature count is incompatible; retraining is required")
                return False
            self.model = model
            self.scaler = scaler
            self.feature_state_loaded = True
            self.logger.success("Model loaded")
            return True
        except Exception as e:
            self.model = None
            self.scaler = None
            self.feature_state_loaded = False
            self.logger.warning(f"Error loading model: {e}")
            return False

    def _save(self) -> bool:
        if not (self.model and self.scaler):
            return False
        try:
            MODEL_DIR.mkdir(parents=True, exist_ok=True)
            with open(MODEL_FILE, "wb") as f:
                pickle.dump(self.model, f)
            with open(SCALER_FILE, "wb") as f:
                pickle.dump(self.scaler, f)
            temp_state = FEATURE_STATE_FILE.with_suffix(".json.tmp")
            temp_state.write_text(
                json.dumps(self.extractor.state_dict(), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            temp_state.replace(FEATURE_STATE_FILE)
            self.feature_state_loaded = True
            self.logger.success("Model saved")
            return True
        except Exception as e:
            self.logger.error(f"Error saving model: {e}")
            return False

    def is_trained(self) -> bool:
        return self.model is not None and self.scaler is not None and self.feature_state_loaded

    def train(self, events: List[Dict]) -> Tuple[bool, str]:
        if not SKLEARN_AVAILABLE:
            return False, "scikit-learn is not installed"
        events = [event for event in events if isinstance(event, dict)]
        if len(events) < 10:
            return False, f"At least 10 events are required (found {len(events)})"
        try:
            self.extractor.fit(events)
            features = [
                self.extractor.extract(event, leave_one_out=True).flatten()
                for event in events
            ]
            X = np.array(features, dtype=np.float32)
            expected_shape = (len(events), len(FeatureExtractor.FEATURE_NAMES))
            if X.shape != expected_shape:
                return False, f"Feature extraction produced shape {X.shape}, expected {expected_shape}"
            self.scaler = StandardScaler()
            X_scaled = self.scaler.fit_transform(X)
            self.model = IsolationForest(
                contamination=self.contamination,
                random_state=42,
                n_estimators=100,
                n_jobs=-1,
            )
            self.model.fit(X_scaled)
            if not self._save():
                return False, "Model trained but could not be saved"
            return True, (
                f"Model trained with {len(events)} events and "
                f"{len(FeatureExtractor.FEATURE_NAMES)} features"
            )
        except Exception as e:
            return False, f"Error: {e}"

    def predict(self, event: Dict) -> Tuple[bool, float, str]:
        if not self.is_trained():
            return False, 0.0, "Model is not trained"
        try:
            features = self.extractor.extract(event)
            X_scaled = self.scaler.transform(features)
            decision = float(self.model.decision_function(X_scaled)[0])
            is_anomaly = decision < 0
            anomaly_score = 1.0 / (1.0 + math.exp(5.0 * decision))
            if is_anomaly:
                if anomaly_score > 0.7:
                    reason = "High anomaly"
                elif anomaly_score > 0.55:
                    reason = "Moderate anomaly"
                else:
                    reason = "Possible anomaly"
            else:
                reason = "Normal behavior"
            return bool(is_anomaly), float(anomaly_score), reason
        except Exception as e:
            return False, 0.0, f"Error: {e}"

# ============================================================
# CONTROLLER
# ============================================================

class AnomalyController:
    def __init__(self, verbose: bool = False):
        self.logger = Logger(verbose)
        self.detector = AnomalyDetector(logger=self.logger)
    
    def collect_events(self) -> List[Dict]:
        """Collect events from JSONL logs and known JSON alert files."""
        all_events = []
        for file_path in find_event_files():
            file_events = []
            try:
                if file_path.suffix == ".jsonl":
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            line = line.strip()
                            if not line:
                                continue
                            if CRYPTO_AVAILABLE:
                                event = parse_event_line(line)
                            else:
                                try:
                                    event = json.loads(line)
                                except json.JSONDecodeError:
                                    continue
                            if isinstance(event, dict):
                                file_events.append(event)
                else:
                    payload = json.loads(file_path.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(payload, list):
                        candidates = payload
                    elif isinstance(payload, dict) and isinstance(payload.get("alerts"), list):
                        candidates = payload["alerts"]
                    elif isinstance(payload, dict) and isinstance(payload.get("events"), list):
                        candidates = payload["events"]
                    elif isinstance(payload, dict):
                        candidates = [payload]
                    else:
                        candidates = []
                    file_events = [event for event in candidates if isinstance(event, dict)]

                for event in file_events:
                    normalized = dict(event)
                    normalized["event_type"] = FeatureExtractor.normalize_event_type(normalized)
                    all_events.append(normalized)

                if self.logger.verbose:
                    self.logger.info(f"{file_path.name}: {len(file_events)} events")
            except Exception as e:
                if self.logger.verbose:
                    self.logger.warning(f"Error reading {file_path.name}: {e}")
        return all_events

    def train(self) -> Tuple[bool, str]:
        events = self.collect_events()
        if not events:
            return False, "No events were found for training"
        return self.detector.train(events)
    
    def analyze(self, event_json: str) -> Dict:
        try:
            event = json.loads(event_json)
            is_anomaly, score, reason = self.detector.predict(event)
            
            return {
                "success": True,
                "is_anomaly": is_anomaly,
                "anomaly_score": score,
                "reason": reason,
                "timestamp": datetime.now().isoformat(),
                "event": event
            }
        except json.JSONDecodeError as e:
            return {"success": False, "error": f"JSON inválido: {e}"}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def stats(self) -> Dict:
        detections = []
        if DETECTIONS_FILE.exists():
            try:
                with open(DETECTIONS_FILE, 'r') as f:
                    for line in f:
                        try:
                            detections.append(json.loads(line))
                        except:
                            pass
            except:
                pass
        
        return {
            "total_detections": len(detections),
            "feature_version": FeatureExtractor.FEATURE_VERSION,
            "feature_count": len(FeatureExtractor.FEATURE_NAMES),
            "training_events": self.detector.extractor.total_events,
            "model_trained": self.detector.is_trained(),
            "recent_detections": detections[-10:],
            "anomaly_dir": str(ANOMALY_DIR)
        }
    
    def status(self) -> Dict:
        return {
            "running": False,
            "model_trained": self.detector.is_trained(),
            "total_detections": self.stats()["total_detections"]
        }

# ============================================================
# MAIN
# ============================================================
def main():
    parser = argparse.ArgumentParser(
        description="ATLANTIS ML Anomaly Detection v3.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
EJEMPLOS:
  # Entrenar modelo con todos los eventos encontrados
  python anomaly.py --train --verbose

  # Analizar un evento
  python anomaly.py --analyze '{"event_type":"new_device","ip":"192.168.1.100"}'

  # Ver estadísticas
  python anomaly.py --stats

  # Salida JSON
  python anomaly.py --stats --json

  # Ver estado
  python anomaly.py --status --json
        """
    )
    
    parser.add_argument("--train", action="store_true", help="Entrenar modelo")
    parser.add_argument("--analyze", metavar="JSON", help="Analizar evento")
    parser.add_argument("--stats", action="store_true", help="Estadísticas")
    parser.add_argument("--status", action="store_true", help="Estado")
    parser.add_argument("--json", action="store_true", help="Salida JSON")
    parser.add_argument("--verbose", "-v", action="store_true", help="Salida detallada")
    
    args = parser.parse_args()
    
    controller = AnomalyController(verbose=args.verbose)
    
    if args.train:
        success, msg = controller.train()
        if args.json:
            print(json.dumps({"success": success, "message": msg}))
        else:
            print(f"{'✅' if success else '❌'} {msg}")
        return
    
    if args.analyze:
        result = controller.analyze(args.analyze)
        if args.json:
            print(json.dumps(result, indent=2, default=str))
        else:
            if result.get("success"):
                print(f"Anomalía: {'✅ SÍ' if result['is_anomaly'] else '❌ NO'}")
                print(f"Score: {result['anomaly_score']:.2f}")
                print(f"Razón: {result['reason']}")
            else:
                print(f"❌ {result.get('error', 'Error desconocido')}")
        return
    
    if args.stats:
        stats = controller.stats()
        if args.json:
            print(json.dumps(stats, indent=2, default=str))
        else:
            print(f"\n📊 ANOMALY STATISTICS")
            print(f"Modelo entrenado: {'✅ Sí' if stats['model_trained'] else '❌ No'}")
            print(f"Total detecciones: {stats['total_detections']}")
        return
    
    if args.status:
        status = controller.status()
        if args.json:
            print(json.dumps(status, default=str))
        else:
            print(f"Running: {'✅' if status['running'] else '⏸️'}")
            print(f"Modelo: {'✅ Entrenado' if status['model_trained'] else '❌ No'}")
            print(f"Detecciones: {status['total_detections']}")
        return
    
    parser.print_help()

if __name__ == "__main__":
    main()
