"""
ML Anomaly Detector — Layer 1 (Isolation Forest) + Layer 2 (Random Forest)
Disesuaikan dengan hasil eksperimen Kaggle bro (system_config.json)
Penulis: Ahdi Tri Julianto

REVISI:
- _preprocess() sekarang KONSISTEN dengan preprocessing saat training:
  baris (window) yang mengandung nilai inf/-inf/NaN pada fitur manapun
  DIKECUALIKAN dari evaluasi (di-drop), bukan diisi 0 dan bukan di-cap.
  Ini karena saat training, baris semacam itu juga dihapus dari dataset,
  sehingga model tidak pernah "belajar" menangani kondisi tersebut --
  memaksakan nilai pengganti saat inferensi hanya akan mengarang perilaku
  yang tidak pernah diajarkan ke model.
- Baris yang dikecualikan tetap dilaporkan ke pemanggil dengan status
  "Tidak Dapat Dievaluasi" (bukan diam-diam hilang), supaya jumlah baris
  yang benar-benar dianalisis vs dikecualikan tetap bisa dilacak dan
  dilaporkan secara transparan di Bab IV.
- scaler.transform() dipanggil dengan DataFrame (bukan ndarray via
  .values) supaya sklearn bisa memvalidasi nama & urutan kolom secara
  eksplisit -- akan menghasilkan error yang jelas kalau ada mismatch,
  bukan diam-diam menghasilkan prediksi yang salah.
"""

import os
import json
import ipaddress
import joblib
import logging
import numpy as np
import pandas as pd
from datetime import datetime
from collections import deque

logger = logging.getLogger(__name__)

# ─── PATH ─────────────────────────────────────────────────────────────────
BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR   = os.path.join(BASE_DIR, "..", "ml", "models")
CONFIG_PATH = os.path.join(MODEL_DIR, "system_config.json")

# ─── ATTACK STYLING ─────────────────────────────────────────────────────────
ATTACK_COLORS = {
    "Benign":        "#22c55e",
    "Reconnaissance":"#f59e0b",
    "Brute Force":   "#ef4444",
    "Spoofing":      "#8b5cf6",
    "Web-Based":     "#ec4899",
    "Unknown":       "#6b7280",
}

ATTACK_ICONS = {
    "Benign":        "shield-check",
    "Reconnaissance":"search",
    "Brute Force":   "lock",
    "Spoofing":      "shuffle",
    "Web-Based":     "globe",
    "Unknown":       "help-circle",
}

MITRE_MAP = {
    "Reconnaissance":"T1046 - Network Service Scanning",
    "Brute Force":   "T1021.004 - Remote Services (SSH)",
    "Spoofing":      "T1557.002 - ARP Cache Poisoning",
    "Web-Based":     "T1068 - Exploitation for Privilege Escalation",
}


class AnomalyDetector:
    def __init__(self):
        self.rf_model       = None
        self.iso_forest     = None
        self.scaler         = None
        self.label_encoder  = None
        self.if_threshold   = -0.15767
        self.rf_conf_block  = 0.8
        self.rf_conf_pending= 0.6
        self.feature_cols   = []
        self.rf_class_order = []
        self.config         = {}
        self.loaded         = False
        self._load_models()

        self.alert_history: deque = deque(maxlen=200)
        self.normal_log: deque    = deque(maxlen=200)  # log trafik normal (Bab III poin 6)
        self.blocked_ips: dict    = {}
        self.pending_ips: dict    = {}
        self.stats = {
            "total_analyzed":  0,
            "total_anomalies": 0,
            "total_normal":    0,
            "total_blocked":   0,
            "total_pending":   0,
            "by_attack_type":  {},
        }

    # ─── LOAD MODEL ──────────────────────────────────────────────────────

    def _load_models(self):
        required = [
            "rf_model_final.pkl",
            "isolation_forest_final.pkl",
            "scaler.pkl",
            "label_encoder.pkl",
            "if_threshold.pkl",
            "system_config.json",
        ]
        missing = [f for f in required
                   if not os.path.exists(os.path.join(MODEL_DIR, f))]
        if missing:
            logger.warning(f"File belum tersedia: {missing}")
            return

        try:
            # Load config
            with open(CONFIG_PATH, "r") as f:
                self.config = json.load(f)

            self.feature_cols    = self.config.get("feature_columns", [])
            self.rf_class_order  = self.config.get("rf_class_order", [])
            self.if_threshold    = self.config.get("if_threshold", -0.15767)
            self.rf_conf_block   = self.config.get("rf_confidence_auto_block", 0.8)
            self.rf_conf_pending = self.config.get("rf_confidence_pending_review", 0.6)

            # Load model
            self.rf_model      = joblib.load(os.path.join(MODEL_DIR, "rf_model_final.pkl"))
            self.iso_forest    = joblib.load(os.path.join(MODEL_DIR, "isolation_forest_final.pkl"))
            self.scaler        = joblib.load(os.path.join(MODEL_DIR, "scaler.pkl"))
            self.label_encoder = joblib.load(os.path.join(MODEL_DIR, "label_encoder.pkl"))

            # Load IF threshold
            try:
                self.if_threshold = joblib.load(
                    os.path.join(MODEL_DIR, "if_threshold.pkl")
                )
            except Exception:
                pass  # pakai nilai dari config

            self.loaded = True
            logger.info("Semua model ML berhasil dimuat.")
            logger.info(f"   Fitur       : {len(self.feature_cols)} kolom")
            logger.info(f"   IF threshold: {self.if_threshold}")
            logger.info(f"   RF classes  : {self.rf_class_order}")

        except Exception as e:
            logger.error(f"Gagal memuat model: {e}")

    def reload_models(self):
        model_attributes = (
            "rf_model",
            "iso_forest",
            "scaler",
            "label_encoder",
            "if_threshold",
            "rf_conf_block",
            "rf_conf_pending",
            "feature_cols",
            "rf_class_order",
            "config",
            "loaded",
        )
        previous_state = {
            attribute: getattr(self, attribute)
            for attribute in model_attributes
        }
        self.loaded = False
        self._load_models()
        if not self.loaded:
            for attribute, value in previous_state.items():
                setattr(self, attribute, value)
        return self.loaded

    # ─── PREPROCESSING ───────────────────────────────────────────────────

    def _preprocess(self, df: pd.DataFrame):
        """
        Menyiapkan data mentah menjadi array siap-prediksi.

        PRINSIP: konsisten dengan preprocessing saat training. Saat training,
        baris dengan nilai infinite/missing pada fitur manapun DIHAPUS dari
        dataset (bukan diisi 0, bukan di-cap). Model karena itu tidak pernah
        "belajar" dari kondisi tersebut. Supaya cara inferensi konsisten
        dengan cara training, baris seperti itu di sini juga DIKECUALIKAN
        dari evaluasi (di-drop), bukan dipaksa diberi nilai pengganti.

        Return: tuple (X_scaled, valid_index)
          - X_scaled  : hasil scaler.transform() hanya utk baris yang valid
                        (tidak ada inf/-inf/NaN di fitur manapun)
          - valid_index: index asli (relatif ke df input) dari baris yang
                        lolos, dipakai pemanggil untuk mencocokkan kembali
                        src_ip / metadata lain ke hasil prediksi.
        Baris yang di-drop TIDAK ikut dihitung sebagai prediksi apapun
        (bukan Normal, bukan Anomali) -- ditandai terpisah oleh pemanggil
        sebagai "tidak dapat dievaluasi", sama seperti perlakuannya saat
        pembersihan dataset training.
        """
        if not self.loaded:
            return None, []
        try:
            df = df.copy()
            for col in self.feature_cols:
                if col not in df.columns:
                    logger.warning(f"Kolom '{col}' tidak ditemukan di data, diisi 0")
                    df[col] = 0

            X = df[self.feature_cols].copy()

            # Pastikan tipe numerik dulu sebelum cek isfinite
            X = X.apply(pd.to_numeric, errors="coerce")

            # Baris valid = seluruh nilai fiturnya finite (bukan inf/-inf/NaN)
            finite_mask = np.isfinite(X.values).all(axis=1)
            n_dropped = int((~finite_mask).sum())
            if n_dropped > 0:
                logger.warning(
                    f"{n_dropped} baris dikecualikan dari evaluasi karena "
                    f"mengandung nilai inf/NaN pada fitur (konsisten dengan "
                    f"pembersihan data saat training)."
                )

            X_valid = X[finite_mask]
            valid_index = X.index[finite_mask].tolist()

            if len(X_valid) == 0:
                return None, []

            # Pakai DataFrame langsung (bukan .values) supaya sklearn
            # memvalidasi nama & urutan kolom secara eksplisit.
            X_scaled = self.scaler.transform(X_valid)
            return X_scaled, valid_index
        except Exception as e:
            logger.exception("Preprocessing gagal")
            raise ValueError("Data gagal diproses oleh pipeline detector") from e

    # ─── CORE DETECTION ──────────────────────────────────────────────────

    def _run_pipeline(self, X, src_ip: str) -> dict:
        result = {
            "timestamp":  datetime.now().isoformat(),
            "src_ip":     src_ip,
            "is_anomaly": False,
            "attack_type":"Benign",
            "confidence": 0.0,
            "action":     "allow",
            "mitre":      "",
            "color":      ATTACK_COLORS["Benign"],
            "icon":       ATTACK_ICONS["Benign"],
            "layer":      "-",
            "if_score":   0.0,
        }

        # Layer 1 -- Isolation Forest dengan custom threshold
        if_score = float(self.iso_forest.decision_function(X)[0])
        result["if_score"] = round(if_score, 4)
        result["layer"]    = "IF"

        if if_score >= self.if_threshold:
            # Trafik NORMAL -- sesuai Bab III poin 6 proposal: dicatat ke
            # dalam log untuk pemantauan berkala, bukan diabaikan begitu
            # saja. Log mencakup src_ip, timestamp, dan isolation score.
            self.stats["total_normal"] += 1
            self.normal_log.appendleft(result.copy())
            logger.info(
                f"[NORMAL] src_ip={src_ip} if_score={result['if_score']} "
                f"-> dicatat untuk pemantauan berkala"
            )
            return result  # Normal

        # Layer 2 -- Random Forest
        result["is_anomaly"] = True
        result["layer"]      = "IF -> RF"

        rf_proba     = self.rf_model.predict_proba(X)[0]
        rf_pred      = self.rf_model.predict(X)[0]
        attack_label = self.label_encoder.inverse_transform([rf_pred])[0]
        confidence   = float(np.max(rf_proba))

        result["attack_type"] = attack_label
        result["confidence"]  = round(confidence * 100, 2)
        result["mitre"]       = MITRE_MAP.get(attack_label, "")
        result["color"]       = ATTACK_COLORS.get(attack_label, ATTACK_COLORS["Unknown"])
        result["icon"]        = ATTACK_ICONS.get(attack_label, ATTACK_ICONS["Unknown"])

        # Confidence-based action
        if confidence >= self.rf_conf_block:
            result["action"] = "block"
        elif confidence >= self.rf_conf_pending:
            result["action"] = "pending"
        else:
            result["action"] = "alert_only"

        # Update stats
        self.stats["total_anomalies"] += 1
        self.stats["by_attack_type"][attack_label] = (
            self.stats["by_attack_type"].get(attack_label, 0) + 1
        )
        self.alert_history.appendleft(result.copy())

        return result

    # ─── ANALYZE ─────────────────────────────────────────────────────────

    def analyze(self, raw_features: dict, src_ip: str = "unknown") -> dict:
        self.stats["total_analyzed"] += 1
        default = {
            "timestamp": datetime.now().isoformat(),
            "src_ip": src_ip, "is_anomaly": False,
            "attack_type": "Benign", "confidence": 0.0,
            "action": "allow", "mitre": "",
            "color": ATTACK_COLORS["Benign"],
            "icon": ATTACK_ICONS["Benign"],
            "layer": "-", "if_score": 0.0,
        }
        if not self.loaded:
            default["attack_type"] = "Model Belum Dimuat"
            return default

        df = pd.DataFrame([raw_features])
        X, valid_index = self._preprocess(df)
        if X is None or len(valid_index) == 0:
            # Baris ini mengandung inf/NaN -> tidak dapat dievaluasi,
            # konsisten dengan perlakuan data training.
            default["attack_type"] = "Tidak Dapat Dievaluasi"
            default["layer"] = "excluded (inf/NaN)"
            return default
        return self._run_pipeline(X, src_ip)

    def analyze_dataframe(self, df: pd.DataFrame, src_ip_col: str = None) -> list:
        self.stats["total_analyzed"] += len(df)

        if not self.loaded:
            return [
                {
                    "timestamp": datetime.now().isoformat(),
                    "src_ip": "unknown",
                    "is_anomaly": False,
                    "attack_type": "Model Belum Dimuat",
                    "confidence": 0.0,
                    "action": "unavailable",
                    "mitre": "",
                    "color": ATTACK_COLORS["Unknown"],
                    "icon": ATTACK_ICONS["Unknown"],
                    "layer": "-",
                    "if_score": None,
                }
                for _ in range(len(df))
            ]

        # Reset labels so duplicate or custom DataFrame indexes cannot misalign rows.
        df = df.reset_index(drop=True)
        src_ip_series = None
        ip_candidates = [src_ip_col, "src_ip", "Src IP", "source_ip", "Source IP", "src_addr"]
        for candidate in ip_candidates:
            if not candidate:
                continue
            if candidate in df.columns:
                src_ip_series = df[candidate].map(self._normalize_source_ip)
                break
        if src_ip_series is None:
            src_ip_series = pd.Series(["unknown"] * len(df), index=df.index)

        # Drop kolom non-fitur
        drop_cols = [src_ip_col, "src_ip", "Src IP", "source_ip", "Source IP", "src_addr",
                     "Label", "label", "ts", "Timestamp", "timestamp"]
        df_clean = df.drop(
            columns=[c for c in drop_cols if c and c in df.columns],
            errors="ignore"
        )

        X, valid_index = self._preprocess(df_clean)

        results = [None] * len(df_clean)

        # Baris yang di-drop (inf/NaN) dicatat terpisah sebagai
        # "tidak dapat dievaluasi", bukan diam-diam dihilangkan begitu saja.
        # CATATAN: total_analyzed TIDAK dikurangi lagi di sini -- sebelumnya
        # counter ini naik lalu turun kembali ke net 0 setiap kali fungsi ini
        # dipanggil (bug), sehingga "Total Dianalisis" di dashboard selalu
        # menunjukkan 0 walau proses analisis benar-benar berjalan. Sekarang
        # total_analyzed murni akumulatif: hanya bertambah, mencerminkan
        # jumlah baris yang sungguh-sungguh pernah dianalisis oleh sistem.
        valid_positions = set(valid_index)
        for position in range(len(df_clean)):
            if position in valid_positions:
                continue
            results[position] = {
                "timestamp":   datetime.now().isoformat(),
                "src_ip":      src_ip_series.iloc[position],
                "is_anomaly":  False,
                "attack_type":"Tidak Dapat Dievaluasi",
                "confidence":  0.0,
                "action":      "excluded",
                "mitre":       "",
                "color":       ATTACK_COLORS["Unknown"],
                "icon":        ATTACK_ICONS["Unknown"],
                "layer":       "excluded (inf/NaN)",
                "if_score":    None,
            }

        if X is None or len(valid_index) == 0:
            return results

        for pos, position in enumerate(valid_index):
            src_ip = src_ip_series.iloc[position]
            result = self._run_pipeline(X[pos:pos+1], src_ip)
            results[position] = result

            # Auto action berdasarkan confidence
            if result["action"] == "block":
                self.block_ip(src_ip, reason=result["attack_type"])
            elif result["action"] == "pending" and src_ip != "unknown":
                self.pending_ip(src_ip,
                    reason=result["attack_type"],
                    confidence=result["confidence"])

        return results

    @staticmethod
    def _normalize_source_ip(value) -> str:
        try:
            address = ipaddress.ip_address(str(value).strip())
        except (TypeError, ValueError):
            return "unknown"
        return "unknown" if address.is_unspecified else str(address)

    # ─── IP MANAGEMENT ───────────────────────────────────────────────────

    def block_ip(self, ip: str, reason: str = "ML Detection"):
        if ip and ip not in ("unknown", "") and ip not in self.blocked_ips:
            self.blocked_ips[ip] = {
                "reason": reason,
                "time":   datetime.now().isoformat(),
            }
            self.stats["total_blocked"] += 1
            logger.warning(f"AUTO-BLOCK: {ip} | {reason}")

    def pending_ip(self, ip: str, reason: str = "", confidence: float = 0.0):
        if ip and ip not in ("unknown", "") and ip not in self.pending_ips:
            self.pending_ips[ip] = {
                "reason":     reason,
                "confidence": confidence,
                "time":       datetime.now().isoformat(),
            }
            self.stats["total_pending"] = len(self.pending_ips)
            logger.warning(f"PENDING: {ip} | {reason} ({confidence}%)")

    def unblock_ip(self, ip: str):
        if ip in self.blocked_ips:
            self.blocked_ips.pop(ip, None)
            self.stats["total_blocked"] = max(0, self.stats["total_blocked"] - 1)
        self.ignore_pending_ip(ip)
        logger.info(f"✅ Unblock: {ip}")

    def ignore_pending_ip(self, ip: str):
        if self.pending_ips.pop(ip, None) is not None:
            self.stats["total_pending"] = max(0, self.stats["total_pending"] - 1)
            logger.info("Pending IP diabaikan: %s", ip)

    def remove_blocked_ip(self, ip: str):
        if self.blocked_ips.pop(ip, None) is not None:
            self.stats["total_blocked"] = max(0, self.stats["total_blocked"] - 1)

    def is_blocked(self, ip: str) -> bool:
        return ip in self.blocked_ips

    # ─── SUMMARY ─────────────────────────────────────────────────────────

    def get_summary(self) -> dict:
        return {
            "model_loaded":    self.loaded,
            "total_analyzed":  self.stats["total_analyzed"],
            "total_anomalies": self.stats["total_anomalies"],
            "total_normal":    self.stats["total_normal"],
            "total_blocked":   self.stats["total_blocked"],
            "total_pending":   self.stats["total_pending"],
            "by_attack_type":  self.stats["by_attack_type"],
            "recent_alerts":   list(self.alert_history)[:20],
            "recent_normal":   list(self.normal_log)[:20],
            "blocked_ips":     self.blocked_ips,
            "pending_ips":     self.pending_ips,
            "if_threshold":    self.if_threshold,
            "feature_count":   len(self.feature_cols),
        }

    def get_chart_data(self) -> dict:
        labels = list(self.stats["by_attack_type"].keys()) or ["Belum Ada Data"]
        values = list(self.stats["by_attack_type"].values()) or [0]
        colors = [ATTACK_COLORS.get(l, "#6b7280") for l in labels]
        return {"labels": labels, "values": values, "colors": colors}


# ─── SINGLETON ───────────────────────────────────────────────────────────
detector = AnomalyDetector()
