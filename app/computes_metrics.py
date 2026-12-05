"""
compute_metrics.py — Menghitung metrik evaluasi (Accuracy, Precision, Recall,
F1-Score, FPR) dari beberapa file CSV hasil capture, digabung lintas repetisi,
menggunakan pipeline detector.py yang SAMA PERSIS dengan yang dipakai sistem
saat berjalan (bukan re-implementasi terpisah).

Konsep:
- Setiap file CSV diberi 1 ground truth label ("Benign" untuk baseline
  normal, atau salah satu attack_classes untuk skenario serangan) --
  sesuai desain capture per-skenario (1 file = 1 kondisi eksekusi).
- Satuan analisis adalah BARIS (window), bukan file/percobaan. Semua baris
  dari semua file dengan skenario yang sama digabung sebelum dihitung
  metriknya, sehingga repetisi 3-5x menghasilkan N yang jauh lebih besar
  dan representatif dibanding sekadar "5 percobaan".
- Layer 1 (binary: Anomali vs Normal) dihitung dari is_anomaly vs ground
  truth (Benign -> Normal, selain itu -> Anomali).
- Layer 2 (multiclass: jenis serangan) dihitung dari attack_type yang
  dihasilkan pipeline vs ground truth label file, HANYA pada baris yang
  berasal dari file serangan (ground truth != Benign) -- karena untuk file
  Benign, target "benar"-nya justru attack_type == Benign (sudah tercakup
  di layer 1).

Cara pakai:
    cd ~/zta_project/app
    python3 compute_metrics.py /path/ke/metrics_config.json
"""

import sys
import json
import pandas as pd
from collections import defaultdict
from detector import detector


def load_config(path):
    with open(path) as f:
        cfg = json.load(f)
    return cfg["entries"]


def run_all(entries):
    """Jalankan seluruh file lewat detector.analyze_dataframe(), kumpulkan
    hasil per-baris beserta ground truth & skenario asal."""
    rows = []
    for entry in entries:
        path = entry["file"]
        scenario = entry.get("scenario", "?")
        gt = entry["ground_truth"]

        try:
            df = pd.read_csv(path)
        except Exception as e:
            print(f"[SKIP] Gagal baca {path}: {e}")
            continue

        results = detector.analyze_dataframe(df)

        n_excluded = sum(1 for r in results if r.get("action") == "excluded")
        n_valid = len(results) - n_excluded

        print(f"[OK] {path}")
        print(f"     scenario={scenario} | ground_truth={gt} | "
              f"baris={len(results)} (valid={n_valid}, dikecualikan={n_excluded})")

        for r in results:
            if r.get("action") == "excluded":
                continue  # baris inf/NaN, tidak ikut dihitung ke metrik
            rows.append({
                "scenario": scenario,
                "ground_truth": gt,
                "gt_binary": "Normal" if gt == "Benign" else "Anomaly",
                "pred_binary": "Anomaly" if r["is_anomaly"] else "Normal",
                "pred_attack_type": r["attack_type"],
            })

    return rows


def confusion_binary(rows):
    """Confusion matrix biner: Anomaly = positive class."""
    tp = sum(1 for r in rows if r["gt_binary"] == "Anomaly" and r["pred_binary"] == "Anomaly")
    fn = sum(1 for r in rows if r["gt_binary"] == "Anomaly" and r["pred_binary"] == "Normal")
    fp = sum(1 for r in rows if r["gt_binary"] == "Normal"  and r["pred_binary"] == "Anomaly")
    tn = sum(1 for r in rows if r["gt_binary"] == "Normal"  and r["pred_binary"] == "Normal")
    return tp, fn, fp, tn


def compute_metrics(tp, fn, fp, tn):
    total = tp + fn + fp + tn
    accuracy  = (tp + tn) / total * 100 if total > 0 else 0
    precision = tp / (tp + fp) * 100 if (tp + fp) > 0 else 0
    recall    = tp / (tp + fn) * 100 if (tp + fn) > 0 else 0
    f1        = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
    fpr       = fp / (fp + tn) * 100 if (fp + tn) > 0 else 0
    return {
        "Accuracy": accuracy, "Precision": precision, "Recall": recall,
        "F1-Score": f1, "FPR": fpr, "TP": tp, "FN": fn, "FP": fp, "TN": tn,
    }


def print_metrics_table(title, metrics):
    print(f"\n{'='*60}")
    print(title)
    print(f"{'='*60}")
    print(f"  TP={metrics['TP']}  FN={metrics['FN']}  FP={metrics['FP']}  TN={metrics['TN']}")
    print(f"  Accuracy  : {metrics['Accuracy']:.2f}%")
    print(f"  Precision : {metrics['Precision']:.2f}%")
    print(f"  Recall    : {metrics['Recall']:.2f}%")
    print(f"  F1-Score  : {metrics['F1-Score']:.2f}%")
    print(f"  FPR       : {metrics['FPR']:.2f}%")


def multiclass_confusion(rows):
    """Confusion matrix multiclass untuk baris dari file SERANGAN saja
    (ground_truth != Benign), membandingkan attack_type prediksi vs label."""
    attack_rows = [r for r in rows if r["ground_truth"] != "Benign"]
    classes = sorted(set(r["ground_truth"] for r in attack_rows))

    matrix = defaultdict(lambda: defaultdict(int))
    for r in attack_rows:
        matrix[r["ground_truth"]][r["pred_attack_type"]] += 1

    print(f"\n{'='*60}")
    print("CONFUSION MATRIX MULTICLASS (Layer 2 - Random Forest)")
    print("Baris dari file SERANGAN saja, bandingkan ground truth vs attack_type prediksi")
    print(f"{'='*60}")
    all_pred_labels = sorted(set(r["pred_attack_type"] for r in attack_rows))
    header = "Ground Truth \\ Predicted".ljust(20) + "".join(l[:12].ljust(14) for l in all_pred_labels)
    print(header)
    for gt_class in classes:
        row_str = gt_class.ljust(20)
        for pred_class in all_pred_labels:
            row_str += str(matrix[gt_class][pred_class]).ljust(14)
        print(row_str)

    # Per-class recall (dari attack_type)
    print(f"\n{'Kelas':<20}{'Recall (Layer 2)':<20}")
    for gt_class in classes:
        total_gt = sum(matrix[gt_class].values())
        correct  = matrix[gt_class][gt_class]
        recall_pct = correct / total_gt * 100 if total_gt > 0 else 0
        print(f"{gt_class:<20}{recall_pct:>6.2f}%  ({correct}/{total_gt})")


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 compute_metrics.py <path_config.json>")
        sys.exit(1)

    if not detector.loaded:
        print("[ERROR] Model belum ter-load!")
        sys.exit(1)

    entries = load_config(sys.argv[1])
    rows = run_all(entries)

    if not rows:
        print("[ERROR] Tidak ada baris valid untuk dihitung.")
        sys.exit(1)

    print(f"\n>>> Total baris tergabung dari semua file: {len(rows)}")

    # Metrik keseluruhan (semua skenario digabung)
    tp, fn, fp, tn = confusion_binary(rows)
    overall = compute_metrics(tp, fn, fp, tn)
    print_metrics_table("METRIK BINARY (SEMUA SKENARIO DIGABUNG) - Layer 1 Isolation Forest", overall)

    # Metrik per skenario
    scenarios = sorted(set(r["scenario"] for r in rows))
    for sc in scenarios:
        sub_rows = [r for r in rows if r["scenario"] == sc]
        tp, fn, fp, tn = confusion_binary(sub_rows)
        m = compute_metrics(tp, fn, fp, tn)
        print_metrics_table(f"METRIK BINARY - Skenario: {sc} (n={len(sub_rows)})", m)

    # Confusion matrix multiclass (Layer 2)
    multiclass_confusion(rows)

    # Export ke CSV biar gampang di-paste ke Tabel A
    export_rows = []
    for sc in scenarios:
        sub_rows = [r for r in rows if r["scenario"] == sc]
        tp, fn, fp, tn = confusion_binary(sub_rows)
        m = compute_metrics(tp, fn, fp, tn)
        export_rows.append({
            "Skenario": sc, "N": len(sub_rows),
            "Accuracy": round(m["Accuracy"], 2), "Precision": round(m["Precision"], 2),
            "Recall": round(m["Recall"], 2), "F1-Score": round(m["F1-Score"], 2),
            "FPR": round(m["FPR"], 2),
        })
    out_df = pd.DataFrame(export_rows)
    out_path = "metrics_summary.csv"
    out_df.to_csv(out_path, index=False)
    print(f"\n[OK] Ringkasan metrik per skenario disimpan ke: {out_path}")
    print(out_df.to_string(index=False))


if __name__ == "__main__":
    main()
