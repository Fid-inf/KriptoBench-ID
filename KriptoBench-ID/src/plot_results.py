import csv
import os
import matplotlib.pyplot as plt

CSV_PATH = "results/benchmark_results.csv"
OUT_PATH = "results/throughput_comparison.png"


def main():
    if not os.path.exists(CSV_PATH):
        raise FileNotFoundError(f"{CSV_PATH} not found. Run src/kriptobench.py first.")

    labels = []
    aes_enc = []
    chacha_enc = []

    with open(CSV_PATH, mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            lbl = row["Payload_Label"]
            if row["Algorithm"] == "AES-256-GCM":
                labels.append(lbl)
                aes_enc.append(float(row["Enc_Throughput_MBps"]))
            elif row["Algorithm"] == "ChaCha20-Poly1305":
                chacha_enc.append(float(row["Enc_Throughput_MBps"]))

    x = range(len(labels))
    width = 0.35

    fig, ax = plt.subplots(figsize=(7, 4.2))
    bars1 = ax.bar([i - width / 2 for i in x], aes_enc, width, label="AES-256-GCM", color="#1e3a8a")
    bars2 = ax.bar([i + width / 2 for i in x], chacha_enc, width, label="ChaCha20-Poly1305", color="#0f766e")

    ax.set_ylabel("Encryption Throughput (MB/s)")
    ax.set_xlabel("Payload Size")
    ax.set_title("AES-256-GCM vs ChaCha20-Poly1305 Encryption Throughput")
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels)
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)

    plt.tight_layout()
    plt.savefig(OUT_PATH, dpi=300)
    print(f"Saved chart to {OUT_PATH}")


if __name__ == "__main__":
    main()