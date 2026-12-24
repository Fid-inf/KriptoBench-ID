import os
import time
import csv
import platform
import tracemalloc
import hashlib
from dataclasses import dataclass
from typing import Dict, Tuple, List

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.exceptions import InvalidTag

# ==============================================================================
# Configuration
# ==============================================================================
PAYLOAD_SIZES_BYTES = [
    ("1 KB", 1024),
    ("100 KB", 100 * 1024),
    ("1 MB", 1024 * 1024),
    ("10 MB", 10 * 1024 * 1024),
    ("50 MB", 50 * 1024 * 1024),
]
ITERATIONS = 5  # Number of repetitions per payload size
ASSOCIATED_DATA = b"KriptoBench-ID-Header-v1.0-Unram"
RESULTS_DIR = "results"


@dataclass
class BenchResult:
    algorithm: str
    payload_label: str
    payload_bytes: int
    enc_time_ms: float
    dec_time_ms: float
    enc_throughput_mbps: float
    dec_throughput_mbps: float
    peak_mem_kb: float


def get_system_info() -> Dict[str, str]:
    """Capture local test environment metadata for reproducibility."""
    return {
        "os": f"{platform.system()} {platform.release()}",
        "processor": platform.processor() or "Unknown",
        "python_version": platform.python_version(),
        "machine": platform.machine(),
    }


def benchmark_aead(alg_name: str, cipher_cls, key_size: int, nonce_size: int, data: bytes, label: str) -> BenchResult:
    """Measure encryption/decryption latency, throughput, and peak memory."""
    enc_times: List[float] = []
    dec_times: List[float] = []
    peak_mems: List[float] = []

    for _ in range(ITERATIONS):
        key = os.urandom(key_size)
        nonce = os.urandom(nonce_size)
        cipher = cipher_cls(key)

        tracemalloc.start()
        t0 = time.perf_counter()
        ciphertext = cipher.encrypt(nonce, data, ASSOCIATED_DATA)
        t1 = time.perf_counter()
        plaintext = cipher.decrypt(nonce, ciphertext, ASSOCIATED_DATA)
        t2 = time.perf_counter()
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # Verify correctness of decrypted output using SHA-256 digest
        assert hashlib.sha256(plaintext).digest() == hashlib.sha256(data).digest(), "Integrity mismatch!"

        enc_times.append((t1 - t0) * 1000.0)
        dec_times.append((t2 - t1) * 1000.0)
        peak_mems.append(peak / 1024.0)

    avg_enc_ms = sum(enc_times) / len(enc_times)
    avg_dec_ms = sum(dec_times) / len(dec_times)
    size_mb = len(data) / (1024 * 1024)

    enc_mbps = size_mb / (avg_enc_ms / 1000.0) if avg_enc_ms > 0 else 0.0
    dec_mbps = size_mb / (avg_dec_ms / 1000.0) if avg_dec_ms > 0 else 0.0

    return BenchResult(
        algorithm=alg_name,
        payload_label=label,
        payload_bytes=len(data),
        enc_time_ms=round(avg_enc_ms, 4),
        dec_time_ms=round(avg_dec_ms, 4),
        enc_throughput_mbps=round(enc_mbps, 2),
        dec_throughput_mbps=round(dec_mbps, 2),
        peak_mem_kb=round(max(peak_mems), 2),
    )


def run_security_tests() -> List[Tuple[str, str, str, str]]:
    """
    Execute positive and negative security test cases as required by RTM:
    1. Normal functionality
    2. Wrong key rejection
    3. Ciphertext/tag tampering detection
    4. Associated data (AAD) modification detection (replay/context attack)
    """
    test_log = []
    sample_data = b"Confidential research dataset sample - University of Mataram."
    algorithms = [
        ("AES-256-GCM", AESGCM, 32, 12),
        ("ChaCha20-Poly1305", ChaCha20Poly1305, 32, 12),
    ]

    for name, cls, ksize, nsize in algorithms:
        key = os.urandom(ksize)
        wrong_key = os.urandom(ksize)
        nonce = os.urandom(nsize)
        cipher = cls(key)
        ct = cipher.encrypt(nonce, sample_data, ASSOCIATED_DATA)

        # Case 1: Normal Functionality
        try:
            pt = cipher.decrypt(nonce, ct, ASSOCIATED_DATA)
            status = "PASS" if pt == sample_data else "FAIL"
            actual = "Decrypted output matches original plaintext."
        except Exception as e:
            status, actual = "FAIL", str(e)
        test_log.append((name, "Normal Functionality", status, actual))

        # Case 2: Wrong Key
        try:
            cls(wrong_key).decrypt(nonce, ct, ASSOCIATED_DATA)
            status, actual = "FAIL", "Unexpectedly accepted wrong key!"
        except InvalidTag:
            status, actual = "PASS", "Rejected with InvalidTag exception."
        test_log.append((name, "Wrong Key Rejection", status, actual))

        # Case 3: Ciphertext / Tag Tampering (flip 1 bit)
        tampered_ct = bytearray(ct)
        tampered_ct[-1] ^= 0x01
        try:
            cipher.decrypt(nonce, bytes(tampered_ct), ASSOCIATED_DATA)
            status, actual = "FAIL", "Tampered ciphertext was accepted!"
        except InvalidTag:
            status, actual = "PASS", "Tampering detected (InvalidTag)."
        test_log.append((name, "Ciphertext/Tag Tampering", status, actual))

        # Case 4: Associated Data (AAD) Modification
        try:
            cipher.decrypt(nonce, ct, b"Tampered-Header")
            status, actual = "FAIL", "Modified AAD was accepted!"
        except InvalidTag:
            status, actual = "PASS", "AAD mismatch detected (InvalidTag)."
        test_log.append((name, "AAD / Context Tampering", status, actual))

    return test_log


def save_csv(results: List[BenchResult], path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Algorithm", "Payload_Label", "Payload_Bytes",
            "Enc_Time_ms", "Dec_Time_ms", "Enc_Throughput_MBps",
            "Dec_Throughput_MBps", "Peak_Memory_KB"
        ])
        for r in results:
            writer.writerow([
                r.algorithm, r.payload_label, r.payload_bytes,
                r.enc_time_ms, r.dec_time_ms, r.enc_throughput_mbps,
                r.dec_throughput_mbps, r.peak_mem_kb
            ])


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    env = get_system_info()
    print("=== KriptoBench-ID Environment ===")
    for k, v in env.items():
        print(f"  {k}: {v}")

    print("\n=== Running Negative & Positive Security Tests ===")
    sec_tests = run_security_tests()
    sec_csv = os.path.join(RESULTS_DIR, "security_tests.csv")
    with open(sec_csv, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Algorithm", "Scenario", "Status", "Actual_Result"])
        for row in sec_tests:
            writer.writerow(row)
            print(f"  [{row[2]}] {row[0]} - {row[1]}: {row[3]}")

    print(f"\n=== Running AEAD Benchmarks ({ITERATIONS} iterations each) ===")
    all_results: List[BenchResult] = []
    for label, size in PAYLOAD_SIZES_BYTES:
        print(f"Testing payload size: {label} ...")
        data = os.urandom(size)
        res_aes = benchmark_aead("AES-256-GCM", AESGCM, 32, 12, data, label)
        res_chacha = benchmark_aead("ChaCha20-Poly1305", ChaCha20Poly1305, 32, 12, data, label)
        all_results.extend([res_aes, res_chacha])
        print(f"  AES-256-GCM       -> Enc: {res_aes.enc_time_ms} ms ({res_aes.enc_throughput_mbps} MB/s)")
        print(f"  ChaCha20-Poly1305 -> Enc: {res_chacha.enc_time_ms} ms ({res_chacha.enc_throughput_mbps} MB/s)")

    bench_csv = os.path.join(RESULTS_DIR, "benchmark_results.csv")
    save_csv(all_results, bench_csv)
    print(f"\nDone! Results saved to '{bench_csv}' and '{sec_csv}'.")


if __name__ == "__main__":
    main()