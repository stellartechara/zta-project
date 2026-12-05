#!/bin/bash
# ─────────────────────────────────────────────────────────────────────
# capture.sh — Capture trafik jaringan antar instance OpenStack
# Interface: tap per-VM (OVN-based OpenStack)
# Penulis: Ahdi Tri Julianto
#
# CATATAN:
# - Kembali menggunakan capture di tap interface per-VM (bukan br-int),
#   karena br-int (OVS internal port) TIDAK memantulkan trafik yang
#   di-switch antar port lain (VM ke VM) -- OVS adalah switch, bukan
#   hub, sehingga trafik antar-tap tidak "numpang lewat" di internal
#   port bridge itu sendiri. Referensi: OVS-discuss mailing list --
#   "OVS is a switch, not a hub, so it's not going to forward every
#   packet to every port."
# - Fix: tcpdump sebelumnya pakai '-G DURATION -W 1' yang TIDAK membuat
#   proses berhenti otomatis (hanya me-rotasi/menimpa file setiap
#   DURATION detik, berjalan terus tanpa batas). Sekarang dibungkus
#   dengan `timeout DURATION` supaya proses dijamin berhenti tepat
#   setelah durasi yang ditentukan.
# ─────────────────────────────────────────────────────────────────────

# ─── KONFIGURASI INTERFACE ────────────────────────────────────────────
# Ganti nilai default ini dengan tap interface milik testbed Anda.
IFACE_WEBSERVER="${IFACE_WEBSERVER:-tap6ded3990-1c}"
IFACE_DBSERVER="${IFACE_DBSERVER:-tap9df061dd-d4}"
IFACE_ATTACKER="${IFACE_ATTACKER:-tapc4267e46-83}"

# ─── KONFIGURASI PATH ─────────────────────────────────────────────────
PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CAPTURE_DIR="${CAPTURE_DIR:-$PROJECT_DIR/captures}"
CSV_DIR="${CSV_DIR:-$CAPTURE_DIR/csv}"
LOG_FILE="${LOG_FILE:-$PROJECT_DIR/capture.log}"
EXTRACT="$PROJECT_DIR/tools/pcap2csv/extract.py"
PYTHON_BIN="${PYTHON_BIN:-$PROJECT_DIR/venv/bin/python3}"
FLASK_URL="http://127.0.0.1:${FLASK_PORT:-5000}/api/upload-capture"

# ─── WARNA ────────────────────────────────────────────────────────────
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

# ─── CEK ROOT ─────────────────────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}[ERROR] Jalankan dengan sudo: sudo bash capture.sh${NC}"
    exit 1
fi

for command_name in timeout tcpdump ip curl; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
        echo -e "${RED}[ERROR] Perintah '$command_name' tidak ditemukan.${NC}"
        exit 1
    fi
done

if [ ! -x "$PYTHON_BIN" ]; then
    echo -e "${RED}[ERROR] Python environment tidak ditemukan: $PYTHON_BIN${NC}"
    echo "Atur PYTHON_BIN atau siapkan virtual environment proyek terlebih dahulu."
    exit 1
fi

if [ ! -f "$EXTRACT" ]; then
    echo -e "${RED}[ERROR] Script ekstraksi tidak ditemukan: $EXTRACT${NC}"
    exit 1
fi

if [ -z "${ZTA_CAPTURE_TOKEN:-}" ]; then
    if [ ! -t 0 ]; then
        echo -e "${RED}[ERROR] ZTA_CAPTURE_TOKEN belum diatur dan terminal tidak interaktif.${NC}"
        exit 1
    fi
    read -rsp "Token capture (sama dengan ZTA_CAPTURE_TOKEN Flask): " ZTA_CAPTURE_TOKEN
    printf '\n'
fi

if [ "${#ZTA_CAPTURE_TOKEN}" -lt 32 ]; then
    echo -e "${RED}[ERROR] ZTA_CAPTURE_TOKEN harus minimal 32 karakter.${NC}"
    exit 1
fi

mkdir -p "$CAPTURE_DIR" "$CSV_DIR"
if [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ]; then
    touch "$LOG_FILE"
    chown "$SUDO_UID:$SUDO_GID" "$LOG_FILE"
fi

log() {
    echo -e "$(date '+%Y-%m-%d %H:%M:%S') $1" | tee -a "$LOG_FILE"
}

set_output_owner() {
    if [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ] && [ -e "$1" ]; then
        chown "$SUDO_UID:$SUDO_GID" "$1"
    fi
}

validate_interface() {
    local interface=$1
    if ! ip link show dev "$interface" >/dev/null 2>&1; then
        echo -e "${RED}[ERROR] Interface '$interface' tidak ditemukan pada host ini.${NC}"
        echo "Sesuaikan konfigurasi interface di bagian atas capture.sh."
        exit 1
    fi
}

# ─── FUNGSI CAPTURE + EKSTRAKSI ───────────────────────────────────────
capture_and_extract() {
    local IFACE=$1
    local LABEL=$2
    local DURATION=$3

    local timestamp
    local pcap_file
    local csv_file
    local capture_status
    local capture_started
    local extraction_started
    timestamp=$(date '+%Y%m%d_%H%M%S')
    pcap_file="$CAPTURE_DIR/${LABEL}_${timestamp}.pcap"
    csv_file="$CSV_DIR/${LABEL}_${timestamp}.csv"

    capture_started=$SECONDS
    log "${CYAN}[CAPTURE] Interface: $IFACE | Label: $LABEL | Durasi: ${DURATION}s${NC}"

    # FIX: pakai `timeout` supaya proses dijamin berhenti setelah
    # DURATION detik, bukan mengandalkan -G/-W yang hanya merotasi file
    # tanpa pernah benar-benar menghentikan proses tcpdump.
    timeout "$DURATION" tcpdump -i "$IFACE" -w "$pcap_file" -s 0 2>>"$LOG_FILE"
    capture_status=$?
    if [ "$capture_status" -ne 0 ] && [ "$capture_status" -ne 124 ]; then
        log "${RED}[ERROR] tcpdump gagal pada interface $IFACE (status $capture_status).${NC}"
        return 1
    fi
    log "${CYAN}[INFO] Perekaman selesai dalam $((SECONDS - capture_started))s; ekstraksi dan upload dimulai.${NC}"
    set_output_owner "$pcap_file"

    if [ -f "$pcap_file" ] && [ -s "$pcap_file" ]; then
        local size
        size=$(du -sh "$pcap_file" | cut -f1)
        log "${GREEN}[OK] PCAP tersimpan: $pcap_file ($size)${NC}"

        # Ekstraksi fitur dengan toolkit resmi CICIoT2023 (pcap2csv)
        log "${CYAN}[EXTRACT] Mengekstraksi fitur dengan CICIoT2023 Feature Extraction Toolkit...${NC}"
        extraction_started=$SECONDS
        if ! "$PYTHON_BIN" "$EXTRACT" "$pcap_file" "$csv_file" 2>>"$LOG_FILE"; then
            log "${RED}[ERROR] Ekstraksi fitur gagal untuk $pcap_file.${NC}"
            return 1
        fi
        log "${CYAN}[INFO] Ekstraksi selesai dalam $((SECONDS - extraction_started))s.${NC}"

        if [ -f "$csv_file" ] && [ -s "$csv_file" ]; then
            set_output_owner "$csv_file"
            log "${GREEN}[OK] CSV tersimpan: $csv_file${NC}"
            log "${CYAN}[UPLOAD] Mengirim CSV ke detector lokal...${NC}"
            local upload_response
            if upload_response=$(
                printf 'header = "Authorization: Bearer %s"\n' "$ZTA_CAPTURE_TOKEN" |
                    curl --config - --fail --silent --show-error --max-time 300 \
                        -F "file=@$csv_file" "$FLASK_URL" 2>>"$LOG_FILE"
            ); then
                log "${GREEN}[OK] CSV dianalisis oleh dashboard: $upload_response${NC}"
            else
                log "${RED}[ERROR] Upload otomatis gagal. Pastikan Flask aktif, token cocok, dan CSV memenuhi batas dashboard (10 MB/100.000 baris).${NC}"
                return 1
            fi
        else
            log "${RED}[ERROR] CSV kosong atau tidak terbuat untuk $pcap_file.${NC}"
            return 1
        fi
    else
        log "${YELLOW}[WARN] PCAP kosong, tidak ada trafik yang ter-capture.${NC}"
        return 1
    fi
}

# ─── TRAP CTRL+C ──────────────────────────────────────────────────────
stop_capture() {
    trap - INT TERM
    local -a capture_jobs
    mapfile -t capture_jobs < <(jobs -pr)
    if [ "${#capture_jobs[@]}" -gt 0 ]; then
        kill "${capture_jobs[@]}" 2>/dev/null || true
        wait "${capture_jobs[@]}" 2>/dev/null || true
    fi
    echo -e "\n${YELLOW}[STOP] Capture dihentikan.${NC}"
    log "[STOP] Capture dihentikan."
    exit 0
}
trap stop_capture INT TERM

# ─── HEADER ───────────────────────────────────────────────────────────
echo -e "${CYAN}"
echo "  ╔══════════════════════════════════════════════════╗"
echo "  ║   ZTA Capture Pipeline — OpenStack OVN          ║"
echo "  ║   web-server : $IFACE_WEBSERVER         ║"
echo "  ║   db-server  : $IFACE_DBSERVER          ║"
echo "  ║   attacker   : $IFACE_ATTACKER          ║"
echo "  ╚══════════════════════════════════════════════════╝"
echo -e "${NC}"

# ─── PILIH MODE ───────────────────────────────────────────────────────
echo -e "${CYAN}Pilih mode capture:${NC}"
echo "  1) Monitor semua interface (loop terus-menerus)"
echo "  2) Capture sekali untuk skenario pengujian"
echo ""
read -rp "Pilihan [1-2]: " MODE

case $MODE in
    1)
        validate_interface "$IFACE_WEBSERVER"
        validate_interface "$IFACE_DBSERVER"
        DURATION=60
        log "[START] Mode monitoring aktif (${DURATION}s per siklus)"
        echo -e "${GREEN}[INFO] Monitoring aktif. Ctrl+C untuk berhenti.${NC}"

        while true; do
            capture_and_extract "$IFACE_WEBSERVER" "webserver" "$DURATION" &
            webserver_pid=$!
            capture_and_extract "$IFACE_DBSERVER" "dbserver" "$DURATION" &
            dbserver_pid=$!
            wait "$webserver_pid"
            webserver_status=$?
            wait "$dbserver_pid"
            dbserver_status=$?
            if [ "$webserver_status" -ne 0 ] || [ "$dbserver_status" -ne 0 ]; then
                log "${YELLOW}[WARN] Siklus monitoring selesai dengan kegagalan capture atau ekstraksi.${NC}"
            fi
            echo -e "${CYAN}[INFO] Siklus selesai, melanjutkan...${NC}"
        done
        ;;

    2)
        echo ""
        echo -e "${CYAN}Pilih skenario serangan:${NC}"
        echo "  1) Nmap Scanning       (Reconnaissance)"
        echo "  2) Brute Force SSH     (Lateral Movement)"
        echo "  3) Man-in-The-Middle   (ARP Spoofing)"
        echo "  4) Privilege Escalation"
        echo "  5) Normal Traffic      (Baseline)"
        echo ""
        read -rp "Pilihan [1-5]: " SCENARIO_CHOICE

        case $SCENARIO_CHOICE in
            1) SCENARIO="nmap_scanning" ;;
            2) SCENARIO="brute_force" ;;
            3) SCENARIO="mitm_arp_spoofing" ;;
            4) SCENARIO="privilege_escalation" ;;
            5) SCENARIO="normal_traffic" ;;
            *) echo -e "${RED}Pilihan tidak valid!${NC}"; exit 1 ;;
        esac

        echo ""
        echo -e "${CYAN}Kondisi pengujian:${NC}"
        echo "  1) Sebelum ZTA"
        echo "  2) Sesudah ZTA"
        read -rp "Pilihan [1-2]: " COND_CHOICE

        case $COND_CHOICE in
            1) COND="before_zta" ;;
            2) COND="after_zta"  ;;
            *) echo -e "${RED}Pilihan tidak valid!${NC}"; exit 1 ;;
        esac

        validate_interface "$IFACE_WEBSERVER"
        validate_interface "$IFACE_DBSERVER"

        # Durasi capture ditentukan dari KOMBINASI skenario + kondisi, bukan
        # skenario saja. Ini penting khususnya untuk Nmap Scanning: pada
        # kondisi Sesudah ZTA, Security Group men-DROP paket secara diam-diam
        # (bukan membalas RST), sehingga Nmap harus menunggu timeout di
        # setiap dari 65535 port sebelum lanjut -- total waktu scan bisa
        # membengkak dari ~2 menit (Sebelum ZTA, port closed/RST cepat)
        # menjadi >20 menit (Sesudah ZTA, port filtered/DROP). Durasi capture
        # harus cukup panjang untuk menampung keseluruhan proses scan itu.
        case "${SCENARIO}_${COND}" in
            nmap_scanning_before_zta)        DURATION=120  ;;
            nmap_scanning_after_zta)         DURATION=300 ;;
            brute_force_before_zta)          DURATION=180  ;;
            brute_force_after_zta)           DURATION=180  ;;
            mitm_arp_spoofing_before_zta)    DURATION=120  ;;
            mitm_arp_spoofing_after_zta)     DURATION=120  ;;
            privilege_escalation_before_zta) DURATION=180  ;;
            privilege_escalation_after_zta)  DURATION=180  ;;
            normal_traffic_before_zta)       DURATION=300  ;;
            normal_traffic_after_zta)        DURATION=300  ;;
            *) DURATION=120 ;;
        esac

        echo ""
        echo -e "${GREEN}╔══════════════════════════════════════════════════════╗${NC}"
        echo -e "${GREEN}║  Skenario : $SCENARIO${NC}"
        echo -e "${GREEN}║  Kondisi  : $COND${NC}"
        echo -e "${GREEN}║  Durasi   : ${DURATION} detik${NC}"
        echo -e "${GREEN}╚══════════════════════════════════════════════════════╝${NC}"
        echo ""

        for i in 3 2 1; do
            echo -e "${YELLOW}Mulai dalam $i...${NC}"
            sleep 1
        done

        echo -e "${GREEN}[CAPTURE DIMULAI] Jalankan serangan dari attacker-vm sekarang!${NC}"
        log "[START] Skenario: $SCENARIO | Kondisi: $COND"

        capture_and_extract "$IFACE_WEBSERVER" "${SCENARIO}_${COND}_webserver" "$DURATION" &
        webserver_pid=$!
        capture_and_extract "$IFACE_DBSERVER" "${SCENARIO}_${COND}_dbserver" "$DURATION" &
        dbserver_pid=$!
        wait "$webserver_pid"
        webserver_status=$?
        wait "$dbserver_pid"
        dbserver_status=$?

        if [ "$webserver_status" -ne 0 ] || [ "$dbserver_status" -ne 0 ]; then
            echo -e "${RED}[ERROR] Capture atau ekstraksi gagal. Periksa $LOG_FILE${NC}"
            exit 1
        fi

        echo ""
        echo -e "${GREEN}[SELESAI] Capture dan analisis selesai. Periksa hasil di dashboard.${NC}"
        echo -e "${GREEN}[INFO] PCAP: $CAPTURE_DIR${NC}"
        echo -e "${GREEN}[INFO] CSV: $CSV_DIR${NC}"
        log "[SELESAI] Skenario $SCENARIO selesai."
        ;;

    *)
        echo -e "${RED}Pilihan tidak valid!${NC}"
        exit 1
        ;;
esac
