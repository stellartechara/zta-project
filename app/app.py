"""
Flask Web Application — ZTA Dashboard
Policy Administration Point (PAP) + Real-time Monitoring
Penulis: Ahdi Tri Julianto
"""

import os
import json
import logging
import csv
import io
import hmac
import ipaddress
import secrets
from datetime import datetime, timedelta
from flask import (
    Flask, render_template, jsonify, request,
    redirect, url_for, Response, session
)

from detector import detector
from openstack_client import OpenStackClient, create_client_from_config

# ─── KONFIGURASI ───────────────────────────────────────────────────────────────

logging.basicConfig(
    level   = logging.INFO,
    format  = "%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    datefmt = "%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv("FLASK_SECRET_KEY"),
    MAX_CONTENT_LENGTH=10 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.getenv("SESSION_COOKIE_SECURE", "true").lower()
        not in {"0", "false", "no"}
    ),
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

AUTH_USERNAME = os.getenv("DASHBOARD_USERNAME", "")
AUTH_PASSWORD = os.getenv("DASHBOARD_PASSWORD", "")
MAX_CSV_ROWS = 100_000
MAX_CSV_BYTES = app.config["MAX_CONTENT_LENGTH"]
_openstack_config_warning_logged = False

OPENSTACK_CONFIG = {
    "auth_url":            os.getenv("OS_AUTH_URL", ""),
    "username":            os.getenv("OS_USERNAME", ""),
    "password":            os.getenv("OS_PASSWORD", ""),
    "project_name":        os.getenv("OS_PROJECT_NAME", ""),
    "user_domain_name":    os.getenv("OS_USER_DOMAIN",    "Default"),
    "project_domain_name": os.getenv("OS_PROJECT_DOMAIN", "Default"),
}

os_client: OpenStackClient | None = None


def security_configuration_ready() -> bool:
    return bool(
        app.config["SECRET_KEY"]
        and len(app.config["SECRET_KEY"]) >= 32
        and AUTH_USERNAME
        and len(AUTH_PASSWORD) >= 16
    )


def get_os_client() -> OpenStackClient | None:
    global os_client, _openstack_config_warning_logged
    if os_client is None:
        required = ("auth_url", "username", "password", "project_name")
        if not all(OPENSTACK_CONFIG[key] for key in required):
            if not _openstack_config_warning_logged:
                logger.warning("Konfigurasi OpenStack belum lengkap; integrasi dinonaktifkan.")
                _openstack_config_warning_logged = True
            return None
        try:
            os_client = create_client_from_config(OPENSTACK_CONFIG)
        except Exception:
            logger.exception("Gagal menginisialisasi koneksi OpenStack")
    return os_client


@app.before_request
def protect_application():
    if not security_configuration_ready():
        return jsonify({
            "error": (
                "Konfigurasi keamanan belum lengkap. Atur FLASK_SECRET_KEY, "
                "DASHBOARD_USERNAME, dan DASHBOARD_PASSWORD. Secret key minimal "
                "32 karakter, password minimal 16 karakter."
            )
        }), 503

    session.setdefault("csrf_token", secrets.token_urlsafe(32))
    if request.method == "POST" and request.endpoint != "api_upload_capture":
        expected = session.get("csrf_token", "")
        supplied = (
            request.headers.get("X-CSRF-Token")
            or request.form.get("csrf_token", "")
        )
        if not supplied or not hmac.compare_digest(supplied, expected):
            return jsonify({"error": "Token CSRF tidak valid"}), 403

    if request.endpoint in {"login", "static", "api_upload_capture"}:
        return None

    if not session.get("authenticated"):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Autentikasi diperlukan"}), 401
        return redirect(url_for("login"))
    return None


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if (
            hmac.compare_digest(
                username.encode("utf-8"),
                AUTH_USERNAME.encode("utf-8"),
            )
            and hmac.compare_digest(
                password.encode("utf-8"),
                AUTH_PASSWORD.encode("utf-8"),
            )
        ):
            session.clear()
            session["authenticated"] = True
            session["csrf_token"] = secrets.token_urlsafe(32)
            session.permanent = True
            return redirect(url_for("dashboard"))
        error = "Username atau password tidak valid."
        logger.warning("Percobaan login dashboard gagal dari %s", request.remote_addr)

    return render_template(
        "login.html",
        error=error,
        csrf_token=session["csrf_token"],
    ), (401 if error else 200)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ─── ROUTE UTAMA ───────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    summary    = detector.get_summary()
    chart_data = detector.get_chart_data()
    osc        = get_os_client()
    instances  = osc.list_instances()    if osc and osc.is_connected() else []
    sec_groups = osc.list_security_groups() if osc and osc.is_connected() else []

    return render_template(
        "dashboard.html",
        summary      = summary,
        chart_data   = json.dumps(chart_data),
        instances    = instances,
        sec_groups   = sec_groups,
        openstack_ok = (osc is not None and osc.is_connected()),
        model_loaded = detector.loaded,
        csrf_token   = session["csrf_token"],
        now          = datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )

# ─── API ENDPOINTS ─────────────────────────────────────────────────────────────

@app.route("/api/summary")
def api_summary():
    return jsonify(detector.get_summary())


@app.route("/api/alerts")
def api_alerts():
    return jsonify(list(detector.alert_history)[:20])


@app.route("/api/chart")
def api_chart():
    return jsonify(detector.get_chart_data())


@app.route("/api/blocked-ips")
def api_blocked_ips():
    return jsonify(detector.blocked_ips)


@app.route("/api/instances")
def api_instances():
    osc = get_os_client()
    if not osc or not osc.is_connected():
        return jsonify({"error": "OpenStack tidak terhubung"}), 503
    return jsonify(osc.list_instances())


@app.route("/api/security-groups")
def api_security_groups():
    osc = get_os_client()
    if not osc or not osc.is_connected():
        return jsonify({"error": "OpenStack tidak terhubung"}), 503
    return jsonify(osc.list_security_groups())


@app.route("/api/detect", methods=["POST"])
def api_detect():
    """Deteksi manual. Body: {"features": {...}, "src_ip": "x.x.x.x"}"""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Body request harus berupa objek JSON"}), 400
    features = data.get("features", {})
    src_ip   = data.get("src_ip", "")
    if not isinstance(features, dict) or not isinstance(src_ip, str):
        return jsonify({"error": "features harus berupa objek dan src_ip harus berupa IP"}), 400
    try:
        parsed_src_ip = ipaddress.ip_address(src_ip)
    except ValueError:
        return jsonify({"error": "src_ip tidak valid"}), 400
    if parsed_src_ip.is_unspecified:
        return jsonify({"error": "Masukkan IP sumber yang sebenarnya, bukan alamat unspecified."}), 400
    src_ip = str(parsed_src_ip)

    result = detector.analyze(features, src_ip=src_ip)

    # Action berdasarkan confidence — BUKAN langsung block semua anomali
    if result.get("is_anomaly"):
        action = result.get("action", "alert_only")
        if action == "block":
            osc = get_os_client()
            synced = bool(
                osc
                and osc.is_connected()
                and osc.block_ip(
                    src_ip,
                    reason=result.get("attack_type", "ML Detection"),
                )
            )
            result["openstack_synced"] = synced
            if synced:
                detector.block_ip(src_ip, reason=result.get("attack_type", "Unknown"))
            else:
                detector.remove_blocked_ip(src_ip)
                logger.error("Auto-block tidak diterapkan di OpenStack untuk %s", src_ip)
        elif action == "pending":
            detector.pending_ip(
                src_ip,
                reason=result.get("attack_type", "Unknown"),
                confidence=result.get("confidence", 0.0)
            )
        # alert_only → hanya dicatat di alert_history, tidak diblokir

    return jsonify(result)


@app.route("/api/block-ip", methods=["POST"])
def api_block_ip():
    """Block IP secara manual."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "Body request harus berupa objek JSON"}), 400
    ip     = data.get("ip", "")
    reason = data.get("reason", "Manual Block")

    if not isinstance(ip, str) or not isinstance(reason, str):
        return jsonify({"success": False, "message": "IP dan alasan harus berupa teks"}), 400
    ip = ip.strip()
    reason = reason.strip()[:200] or "Manual Block"
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return jsonify({"success": False, "message": "Alamat IP tidak valid"}), 400

    osc   = get_os_client()
    if not osc or not osc.is_connected():
        return jsonify({
            "success": False,
            "message": "OpenStack tidak terhubung; IP tidak ditandai sebagai diblokir.",
        }), 503
    os_ok = osc.block_ip(ip, reason=reason)
    if not os_ok:
        return jsonify({
            "success": False,
            "openstack_synced": False,
            "message": (
                "OpenStack gagal menerapkan blokir. Pastikan IP memiliki mapping "
                "Security Group yang valid dan periksa log aplikasi."
            ),
        }), 502

    detector.block_ip(ip, reason=reason)
    return jsonify({
        "success":          True,
        "ip":               ip,
        "openstack_synced": os_ok,
        "message":          f"IP {ip} berhasil diblokir.",
    })


@app.route("/api/unblock-ip", methods=["POST"])
def api_unblock_ip():
    """Unblock IP."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "Body request harus berupa objek JSON"}), 400
    ip    = data.get("ip", "")

    if not isinstance(ip, str):
        return jsonify({"success": False, "message": "IP harus berupa teks"}), 400
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return jsonify({"success": False, "message": "Alamat IP tidak valid"}), 400

    osc = get_os_client()
    if not osc or not osc.is_connected():
        return jsonify({
            "success": False,
            "message": "OpenStack tidak terhubung; status blokir tidak diubah.",
        }), 503
    os_ok = osc.unblock_ip(ip)
    if not os_ok:
        return jsonify({
            "success": False,
            "openstack_synced": False,
            "message": "OpenStack gagal memulihkan aturan; status lokal tidak diubah.",
        }), 502

    detector.unblock_ip(ip)
    return jsonify({
        "success":          True,
        "ip":               ip,
        "openstack_synced": os_ok,
        "message":          f"Blokir IP {ip} dibatalkan.",
    })


@app.route("/api/ignore-pending", methods=["POST"])
def api_ignore_pending():
    """Hapus IP dari pending list (abaikan)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "Body request harus berupa objek JSON"}), 400
    ip   = data.get("ip", "")
    if not isinstance(ip, str) or not ip.strip():
        return jsonify({"success": False, "message": "IP kosong atau tidak valid"}), 400
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return jsonify({"success": False, "message": "Alamat IP tidak valid"}), 400
    detector.ignore_pending_ip(ip)
    return jsonify({
        "success": True,
        "ip":      ip,
        "message": f"IP {ip} dihapus dari pending."
    })


@app.route("/api/apply-zta-policy", methods=["POST"])
def api_apply_zta_policy():
    """Terapkan kebijakan ZTA least-privilege ke Security Group."""
    osc = get_os_client()
    if not osc or not osc.is_connected():
        return jsonify({"success": False, "message": "OpenStack tidak terhubung"}), 503
    result = osc.apply_least_privilege_policy()
    return jsonify(result), (200 if result.get("success") else 502)


@app.route("/api/reload-models", methods=["POST"])
def api_reload_models():
    """Muat ulang model deteksi tanpa restart proses."""
    loaded = detector.reload_models()
    if not loaded:
        logger.error("Reload model detector gagal")
        return jsonify({
            "success": False,
            "message": "Model gagal dimuat. Periksa file model dan log aplikasi.",
        }), 503
    return jsonify({"success": True, "message": "Model berhasil dimuat ulang."})


@app.route("/api/upload-csv", methods=["POST"])
def api_upload_csv():
    return _process_csv_upload()


@app.route("/api/upload-capture", methods=["POST"])
def api_upload_capture():
    capture_token = os.getenv("ZTA_CAPTURE_TOKEN", "")
    supplied_token = request.headers.get("Authorization", "")
    expected_token = f"Bearer {capture_token}"
    try:
        remote_address = ipaddress.ip_address(request.remote_addr or "")
    except ValueError:
        return jsonify({"success": False, "message": "Request capture hanya diizinkan dari mesin lokal."}), 403

    if (
        not remote_address.is_loopback
        or len(capture_token) < 32
        or not hmac.compare_digest(supplied_token, expected_token)
    ):
        return jsonify({"success": False, "message": "Autentikasi capture lokal gagal."}), 401

    return _process_csv_upload()


def _process_csv_upload():
    if "file" not in request.files:
        return jsonify({"success": False, "message": "Tidak ada file yang diupload"}), 400

    f = request.files["file"]
    if not f.filename:
        return jsonify({"success": False, "message": "Tidak ada file yang dipilih"}), 400

    # Terima .csv dan .txt (beberapa browser kirim CSV sebagai text/plain)
    filename = f.filename.lower()
    if not (filename.endswith(".csv") or filename.endswith(".txt")):
        return jsonify({"success": False, "message": "Upload file CSV yang valid"}), 400

    try:
        import pandas as pd
        content = f.read(MAX_CSV_BYTES + 1)
        if len(content) > MAX_CSV_BYTES:
            return jsonify({"success": False, "message": "Ukuran CSV melebihi batas 10 MB"}), 413
        try:
            df = pd.read_csv(
                io.StringIO(content.decode("utf-8-sig")),
                low_memory=False,
                nrows=MAX_CSV_ROWS + 1,
            )
        except (pd.errors.ParserError, pd.errors.EmptyDataError) as error:
            logger.info("Format CSV tidak valid: %s", error)
            return jsonify({
                "success": False,
                "message": "Format CSV tidak valid atau file tidak memiliki data.",
            }), 400
        if len(df) > MAX_CSV_ROWS:
            return jsonify({
                "success": False,
                "message": f"CSV melebihi batas {MAX_CSV_ROWS:,} baris",
            }), 413

        ip_col = None
        for candidate in ["src_ip", "Src IP", "Source IP", "src_addr"]:
            if candidate in df.columns:
                ip_col = candidate
                break

        results = detector.analyze_dataframe(df, src_ip_col=ip_col)
        anomalies = [r for r in results if r.get("is_anomaly")]

        osc = get_os_client()
        sync_failures = []
        for result in anomalies:
            if result.get("action") != "block":
                continue
            src = result.get("src_ip", "unknown")
            synced = bool(
                osc
                and osc.is_connected()
                and src != "unknown"
                and osc.block_ip(src, reason=result.get("attack_type", "ML Detection"))
            )
            result["openstack_synced"] = synced
            if not synced:
                sync_failures.append(src)
                detector.remove_blocked_ip(src)

        return jsonify({
            "success":         True,
            "total_analyzed":  len(results),
            "total_anomalies": len(anomalies),
            "openstack_sync_failures": sync_failures[:50],
            "anomalies":       anomalies[:50],
        })
    except UnicodeDecodeError:
        return jsonify({
            "success": False,
            "message": "CSV harus menggunakan encoding UTF-8.",
        }), 400
    except Exception:
        logger.exception("Gagal memproses upload CSV")
        return jsonify({
            "success": False,
            "message": "CSV gagal diproses. Periksa format file dan log aplikasi.",
        }), 500

@app.route("/api/export-alerts")
def api_export_alerts():
    """Export seluruh alert history sebagai file CSV."""
    alerts = list(detector.alert_history)
    if not alerts:
        return jsonify({"message": "Tidak ada alert"}), 404

    output    = io.StringIO()
    fieldnames = ["timestamp", "src_ip", "is_anomaly", "attack_type",
                  "confidence", "action", "mitre", "layer", "if_score"]
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(alerts)

    return Response(
        output.getvalue(),
        mimetype = "text/csv",
        headers  = {"Content-Disposition": "attachment; filename=zta_alerts.csv"},
    )


@app.route("/api/openstack-status")
def api_openstack_status():
    """Status koneksi OpenStack."""
    osc       = get_os_client()
    connected = osc is not None and osc.is_connected()
    return jsonify({
        "connected": connected,
        "configured": bool(
            OPENSTACK_CONFIG["auth_url"]
            and OPENSTACK_CONFIG["username"]
            and OPENSTACK_CONFIG["password"]
            and OPENSTACK_CONFIG["project_name"]
        ),
    })


# ─── ERROR HANDLERS ────────────────────────────────────────────────────────────

@app.errorhandler(404)
def not_found(error):
    logger.info("Endpoint tidak ditemukan (%s): %s", error, request.path)
    return jsonify({"error": "Endpoint tidak ditemukan"}), 404


@app.errorhandler(500)
def server_error(error):
    logger.error("Internal server error: %s", error)
    return jsonify({"error": "Internal server error"}), 500


@app.errorhandler(413)
def request_too_large(error):
    logger.warning("Request terlalu besar: %s", error)
    return jsonify({"error": "Request melebihi batas ukuran yang diizinkan"}), 413


# ─── ENTRY POINT ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    port = int(os.getenv("FLASK_PORT", 5000))
    host = os.getenv("FLASK_HOST", "127.0.0.1")
    if not security_configuration_ready():
        raise RuntimeError(
            "Atur FLASK_SECRET_KEY, DASHBOARD_USERNAME, dan "
            "DASHBOARD_PASSWORD (secret key minimal 32 karakter, "
            "password minimal 16 karakter) sebelum menjalankan aplikasi."
        )
    logger.info("🚀 ZTA Flask App berjalan di http://%s:%s", host, port)
    logger.info(f"   Model ML: {'✅ Dimuat' if detector.loaded else '⚠️  Belum dimuat'}")
    app.run(host=host, port=port, debug=False)
