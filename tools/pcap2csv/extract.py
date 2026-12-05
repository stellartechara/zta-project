#!/usr/bin/env python3
"""
extract.py — Wrapper untuk menjalankan ekstraksi fitur CICIoT2023 dari pcap.

REVISI PENTING:
Sebelumnya, script ini melakukan proses "tebak-tebakan" src_ip pasca-proses
(parsing ulang tcpdump, membagi paket ke n_rows chunk secara proporsional,
lalu mengambil IP paling dominan per chunk). Pendekatan itu rawan salah
ketika trafik bersifat dua arah dan sisi target/korban mengirim lebih
banyak paket balasan daripada penyerang (misal balasan RST saat Nmap scan
menghantam banyak port tertutup) -- akibatnya IP yang tercatat sebagai
"src_ip" malah IP korban, bukan IP penyerang.

Sekarang, Feature_extraction.py (di dalam pcap_evaluation) sudah mencatat
src_ip/dst_ip secara akurat per window, dengan heuristik yang memprioritaskan
IP yang berperan sebagai INITIATOR koneksi (paket SYN=1, ACK=0) sebagai
kandidat src_ip -- bukan sekadar IP yang paling sering muncul secara umum.
Kolom src_ip/dst_ip dari CSV hasil pcap_evaluation() karena itu sudah bisa
langsung dipercaya, dan TIDAK PERLU ditimpa lagi oleh proses tebak-tebakan
tambahan di sini.

Cara pakai:
    python3 extract.py <input.pcap> <output_csv>
"""
import sys
import os
import pandas as pd

sys.path.insert(0, os.path.dirname(__file__))
from Feature_extraction import Feature_extraction

if len(sys.argv) != 3:
    print("Usage: python3 extract.py <input.pcap> <output_csv>")
    sys.exit(1)

pcap_file = sys.argv[1]
csv_out   = sys.argv[2]

if csv_out.endswith(".csv"):
    csv_out = csv_out[:-4]

# Ekstrak fitur CICIoT2023 (src_ip/dst_ip sudah disertakan langsung
# oleh pcap_evaluation(), tidak perlu direkonstruksi lagi di sini)
fe = Feature_extraction()
fe.pcap_evaluation(pcap_file, csv_out)

csv_path = csv_out + ".csv"
if os.path.exists(csv_path):
    df = pd.read_csv(csv_path)
    n_rows = len(df)

    # Pindahkan kolom src_ip ke posisi paling depan supaya mudah dibaca,
    # tanpa mengubah nilainya sama sekali.
    if "src_ip" in df.columns:
        cols = ["src_ip"] + [c for c in df.columns if c != "src_ip"]
        df = df[cols]
        df.to_csv(csv_path, index=False)

        unique_ips = sorted(set(df["src_ip"].astype(str).tolist()))
        print(f"[OK] CSV tersimpan: {csv_path}")
        print(f"[OK] {n_rows} flows | IP terdeteksi (akurat per-window): {unique_ips}")
    else:
        print(f"[WARN] Kolom 'src_ip' tidak ditemukan di hasil ekstraksi -- "
              f"cek apakah Feature_extraction.py sudah versi terbaru.")
        print(f"[OK] CSV tersimpan: {csv_path}")
        print(f"[OK] {n_rows} flows")
else:
    print(f"[ERROR] File CSV tidak terbentuk: {csv_path}")
