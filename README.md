# KriptoBench-ID: Comparative Performance and Integrity Analysis of AEAD Algorithms

**Course:** Cryptography and Information Security (MKL1304132)  
**Department:** Informatics Engineering, Faculty of Engineering, University of Mataram  
**Student Name:** [Your Full Name]  
**Student ID:** [Your Student ID]  

## 1. Objectives
KriptoBench-ID evaluates the operational performance, memory footprint, and cryptographic integrity guarantees of two modern Authenticated Encryption with Associated Data (AEAD) schemes—**AES-256-GCM** and **ChaCha20-Poly1305**—combined with **SHA-256** digest verification on controlled local payloads ranging from 1 KB to 50 MB.

## 2. Cryptographic Mechanisms Used
- **AES-256-GCM:** 256-bit key, 96-bit random nonce per operation, 128-bit authentication tag.
- **ChaCha20-Poly1305:** 256-bit key, 96-bit random nonce per operation, 128-bit Poly1305 MAC tag.
- **SHA-256:** Cryptographic hash used to independently confirm plaintext bit-for-bit equality after decryption.

All primitives are sourced from the audited Python `cryptography` library (no custom/manual cipher implementations).

## 3. Repository Structure
```text
kriptobench-id/
├── src/
│   ├── kriptobench.py       # Benchmark runner & positive/negative security tests
│   └── plot_results.py      # Generates throughput comparison chart for the paper
├── results/                 # Output CSV files and generated charts
├── requirements.txt         # Python dependencies
└── README.md                # Documentation and user manual
```

## 4. Prerequisites & Installation
1. Python 3.9 or newer.
2. Install required libraries:
   ```bash
   pip install cryptography matplotlib
   ```

## 5. How to Run & Reproduce Results
1. Execute the benchmark and security verification suite:
   ```bash
   python src/kriptobench.py
   ```
   This creates `results/benchmark_results.csv` and `results/security_tests.csv`.
2. Generate the throughput figure:
   ```bash
   python src/plot_results.py
   ```
   This saves `results/throughput_comparison.png`.

## 6. Security Testing Coverage
The script automatically verifies:
- Normal encryption/decryption correctness (`PASS`).
- Rejection of an incorrect 256-bit key (`InvalidTag`).
- Detection of 1-bit ciphertext/tag modification (`InvalidTag`).
- Detection of modified Associated Data / header tampering (`InvalidTag`).

## 7. Limitations
- Tests execute in user-space Python using local OS randomness (`os.urandom`), which does not isolate side-channel power or cache timing leakage.
- Hardware acceleration (e.g., AES-NI) heavily favors AES-256-GCM on modern x86_64 CPUs; results may differ on low-power ARM or IoT microcontrollers without AES instructions.

## 8. Disclosure of AI Assistance
In accordance with the assignment guidelines, AI assistance was used to help structure the benchmark script boilerplate, refine English academic phrasing, and organize the LaTeX/IEEE paper outline. All code execution, actual benchmark measurements, and final verification were performed independently by the author.