"""
compare_thresholds.py — Membandingkan distribusi if_score antara trafik
normal dan trafik serangan, lalu mencari kandidat threshold terbaik yang
memisahkan keduanya berdasarkan data nyata dari testbed (bukan cuma
pasrah pakai threshold bawaan dari training CICIoT2023).

Asumsi ground truth: SELURUH baris di file normal = label "Benign",
SELURUH baris di file serangan = label "Attack" (karena desain capture
per-skenario: 1 file = 1 kondisi eksekusi).

Cara pakai:
    python3 compare_thresholds.py <csv_normal> <csv_serangan>
"""

import sys
import numpy as np
import pandas as pd
from detector import detector

if len(sys.argv) != 3:
    print("Usage: python3 compare_thresholds.py <csv_normal> <csv_serangan>")
    sys.exit(1)

csv_normal  = sys.argv[1]
csv_attack  = sys.argv[2]

drop_cols = ["src_ip", "Src IP", "source_ip", "Label", "label", "ts", "Timestamp", "timestamp"]

def get_scores(csv_path):
    df = pd.read_csv(csv_path)
    df_clean = df.drop(columns=[c for c in drop_cols if c in df.columns], errors="ignore")
    X, valid_index = detector._preprocess(df_clean)
    if X is None or not valid_index:
        print(f"Gagal preprocessing {csv_path}")
        sys.exit(1)
    return detector.iso_forest.decision_function(X)

scores_normal = get_scores(csv_normal)
scores_attack = get_scores(csv_attack)

print("=" * 70)
print(f"NORMAL   ({csv_normal})")
print(f"  n = {len(scores_normal)}")
print(f"  min={scores_normal.min():.5f}  max={scores_normal.max():.5f}  "
      f"mean={scores_normal.mean():.5f}  median={np.median(scores_normal):.5f}")
print(f"  percentile  5%={np.percentile(scores_normal,5):.5f}  "
      f"25%={np.percentile(scores_normal,25):.5f}")
print()
print(f"SERANGAN ({csv_attack})")
print(f"  n = {len(scores_attack)}")
print(f"  min={scores_attack.min():.5f}  max={scores_attack.max():.5f}  "
      f"mean={scores_attack.mean():.5f}  median={np.median(scores_attack):.5f}")
print(f"  percentile  75%={np.percentile(scores_attack,75):.5f}  "
      f"95%={np.percentile(scores_attack,95):.5f}")
print("=" * 70)

current_threshold = detector.if_threshold
print(f"\nThreshold SAAT INI (dari training): {current_threshold:.5f}")

tp = int((scores_attack  < current_threshold).sum())
fn = int((scores_attack  >= current_threshold).sum())
fp = int((scores_normal  < current_threshold).sum())
tn = int((scores_normal  >= current_threshold).sum())
print(f"  Dengan threshold ini -> TP={tp} FN={fn} FP={fp} TN={tn}")
print(f"  Recall (attack terdeteksi) = {tp/(tp+fn)*100:.1f}%")
print(f"  FPR (normal salah deteksi) = {fp/(fp+tn)*100:.1f}%")

# ─── SWEEP KANDIDAT THRESHOLD ──────────────────────────────────────────
print("\n" + "=" * 70)
print("SWEEP KANDIDAT THRESHOLD (mencari titik potong terbaik)")
print("=" * 70)
print(f"{'Threshold':>12} | {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4} | "
      f"{'Recall':>7} {'FPR':>7} {'F1':>7}")

all_scores = np.concatenate([scores_normal, scores_attack])
candidates = np.percentile(all_scores, np.arange(5, 100, 5))
candidates = np.unique(np.round(candidates, 5))

best_f1 = -1
best_threshold = current_threshold

for t in candidates:
    tp = int((scores_attack  < t).sum())
    fn = int((scores_attack  >= t).sum())
    fp = int((scores_normal  < t).sum())
    tn = int((scores_normal  >= t).sum())

    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0

    marker = ""
    if f1 > best_f1:
        best_f1 = f1
        best_threshold = t
        marker = "  <- kandidat terbaik sejauh ini"

    print(f"{t:12.5f} | {tp:4d} {fn:4d} {fp:4d} {tn:4d} | "
          f"{recall*100:6.1f}% {fpr*100:6.1f}% {f1*100:6.1f}%{marker}")

print("\n" + "=" * 70)
print(f"REKOMENDASI: threshold = {best_threshold:.5f} (F1 tertinggi = {best_f1*100:.1f}%)")
print("Catatan: ini kandidat awal dari sweep 5-percentile. Untuk presisi")
print("lebih tinggi, bisa sweep lebih rapat di sekitar nilai rekomendasi ini.")
print("=" * 70)
