# Diffie-Hellman Based Private Set Intersection (DH-PSI)
### with OPRF Enhancement — A Privacy-Preserving Data Matching Protocol

**Course:** MSCS 714 — Term Project  
**Authors:** Cheick Traore · Ahmed Abdalmalek · Noureldin Shaker  
**Year:** 2026

---

## Overview

This project implements **Diffie-Hellman Based Private Set Intersection (DH-PSI)** — a cryptographic protocol that allows two parties to discover which elements they share in common, without revealing anything about the elements they do *not* share.

**Motivating scenario:** Two hospitals (Party A and Party B) need to identify patients who appear in both registries for care coordination or epidemiological reporting — without either hospital exposing its full patient database to the other, and without relying on a trusted third party.

The implementation includes three layered security mechanisms:

| Layer | Mechanism | Attack Blocked |
|---|---|---|
| 1 — DH | Modular exponentiation mod p (2048-bit) | Reversal of transmitted values (DLP hardness) |
| 2 — OPRF | Per-element random blinding factor `r` | Dictionary / membership inference attack |
| 3 — Padding | Random dummy items to fixed `max_size` | Set-size leakage from message count |

---

## How It Works

The protocol runs in **four rounds** between Party A and Party B:

```
Round 1 (A → B):  A sends  H(x)^r  mod p     [OPRF blinded, 100 values]
Round 2 (local):  B computes H(y)^b mod p     [kept local]
Round 3 (B → A):  B sends  H(x)^(r·b) mod p  [double-locked, 100 values]
Round 4 (local):  A unblinds → H(x)^b mod p  [r stripped via r⁻¹ mod p−1]
```

Party A then compares her Round 4 values `{H(x)^b}` against Party B's Round 2 values `{H(y)^b}` via hash-table lookup. Elements that match are in the intersection. Dummy padding elements are filtered from the output.

**Total network cost:** 51.2 KB for sets of 100 elements (2 transmissions × 25.6 KB).  
**Complexity:** O(n) — linear in set size.

---

## Mathematical Foundations

The protocol's security rests on:

- **Modular Arithmetic** over a prime modulus p (2048-bit RFC 3526 Group 14)
- **The Multiplicative Group Z_p\*** — the algebraic group in which all operations occur
- **The Discrete Logarithm Problem (DLP)** — forward direction (compute `g^x mod p`) is O(log x); reverse direction is sub-exponential and infeasible for 2048-bit p
- **The Computational Diffie-Hellman (CDH) Assumption** — given `(g, p, g^a, g^b)`, no efficient algorithm can compute `g^(ab)`
- **SHA-256 Pre-image Resistance** — a second independent security layer protecting raw inputs

---

## Repository Structure

```
dh-psi/
│
├── DH_Base_PSI_Fina.ipynb        # Full annotated Jupyter notebook (9 parts)
├── dh_base_psi_fina.py           # Python source (same as notebook, plain script)
├── report/
│   └── DH_PSI_MSCS_714_term_project.pdf   # Full project report
├── requirements.txt
└── README.md
```

---

## Quickstart

### Requirements

- Python 3.8+
- No external libraries required — the implementation uses only the Python standard library (`hashlib`, `os`, `secrets`)

```bash
pip install -r requirements.txt
```

### Run the Protocol

```bash
python dh_base_psi_fina.py
```

Or open and run all cells in `DH_Base_PSI_Fina.ipynb` (works in Jupyter or Google Colab).

---

## Implementation Details

### Public Parameters (shared before protocol starts)

| Parameter | Value | Purpose |
|---|---|---|
| Prime `p` | 2048-bit RFC 3526 Group 14 | 112–128 bit security (NIST standard) |
| Generator `g` | 2 | Valid primitive root for Group 14 |
| Hash function | SHA-256 | Maps elements to Z_p* |
| `max_size` | 100 | Fixed padding target — hides true set sizes |

### Key Design Decisions

- **2048-bit Group 14** (upgraded from 1536-bit Group 5): Meets current NIST minimum of 112 security bits. For post-2030 deployments, 3072-bit Group 15 is recommended.
- **Per-element blinding factor `r`** from `os.urandom(32)`: A fixed exponent would let Party B compute one inverse and strip all elements simultaneously. Fresh `r` per element prevents this entirely.
- **`r` must be odd** (enforced by retry loop): Since p is a safe prime, `p−1` is always even. `gcd(r, p−1) = 1` requires `r` to be odd, guaranteeing `r⁻¹ mod (p−1)` exists.
- **`os.urandom` for all secrets**: Python's `random` module is a deterministic PRNG — predictable. `os.urandom` reads from the OS cryptographic entropy pool.

### Core Functions

| Function | Round | Description |
|---|---|---|
| `hash_to_group(x, p)` | Pre | SHA-256 → integer → mod p → Z_p* |
| `generate_secret_exponent(p)` | Pre | Cryptographic random exponent for Party B |
| `generate_blinding_factor(p)` | Pre | Odd random blinding factor `r` for OPRF |
| `pad_set(s, max_size)` | Pre | Pads with `dummy_` prefixed random strings |
| `psi_party_a_round1(set_a, r_factors, p)` | Round 1 | Computes `H(x)^r mod p` per element |
| `psi_party_b_round2(set_b, b, p)` | Round 2 | Computes `H(y)^b mod p` (local) |
| `psi_party_b_round3(received, b, p)` | Round 3 | Computes `H(x)^(r·b) mod p` |
| `psi_party_a_round4(received, r_factors, p)` | Round 4 | Unblinds: `H(x)^b mod p` |
| `find_intersection(a_round4, b_round2, set_b)` | Post | Hash-table lookup + dummy filter |
| `run_psi(set_a, set_b)` | Full | Orchestrates end-to-end protocol |

---

## Results

### Correctness Verification

| Test | Party A | Party B | Expected | Protocol Output |
|---|---|---|---|---|
| Result 1 | 70 records (rows 0–69), padded to 100 | 70 records (rows 30–99), padded to 100 | 40 matches | **40 ✓** |
| Result 2 | 350 records (rows 0–350), padded to 600 | 430 records (rows 70–430), padded to 600 | 280 matches | **280 ✓** |

Zero false positives. Zero false negatives. All dummy elements correctly filtered.

### Security Comparison: Plain DH-PSI vs. OPRF-Enhanced

| Attack Step | Plain DH-PSI | DH-PSI + OPRF |
|---|---|---|
| B saves Round 1 | `H(x)^a` — same fixed exponent | `H(x)^r` — unique r per element, never sent |
| B strips exponent | Computes `a⁻¹` → recovers `H(x)` for all | Strips b → stuck at `H(x)^r`, r unknown |
| B probes target | Hashes target, checks set — succeeds | Cannot proceed — probe fails |
| **Outcome** | `leaked = True` — full database exposed | `leaked = False` — attack completely blocked |

---

## Security Model and Limitations

The protocol operates under the **semi-honest (honest-but-curious) adversary model**. Both parties execute the protocol faithfully but may attempt to derive extra information from messages they receive.

### Known Limitations

| Limitation | Severity | Notes |
|---|---|---|
| Intersection size leakage | Medium | Both parties learn `\|X ∩ Y\|` — requires PSI-cardinality variant to hide |
| Repeated run inference | High | Running multiple times with different sets enables element-by-element inference; use one-time sessions |
| Quantum threat | Long-term | Shor's algorithm breaks DLP; future deployments should migrate to post-quantum PSI |
| Malicious adversaries | Out of scope | Full malicious-model security requires zero-knowledge proofs |

---

## Security Level Reference

| Group | Bit Size | Security Bits | Status |
|---|---|---|---|
| Oakley Group 5 (original baseline) | 1536-bit | ~90–110 bits | Below NIST minimum |
| **Oakley Group 14 (this implementation)** | **2048-bit** | **~112–128 bits** | **Current NIST standard** |
| Group 15 (future-proof) | 3072-bit | ~128+ bits | Post-2030 recommendation |

---

## References

1. Diffie & Hellman (1976). *New Directions in Cryptography.* IEEE Trans. Information Theory.
2. Yao (1982). *Protocols for Secure Computations.* FOCS.
3. Goldreich, Micali & Wigderson (1987). *How to Play Any Mental Game.* STOC.
4. Freedman, Nissim & Pinkas (2004). *Efficient Private Matching and Set Intersection.* EUROCRYPT.
5. Pinkas, Schneider & Zohner (2014). *Faster PSI Based on OT Extension.* USENIX Security.
6. Kolesnikov, Kumaresan, Rosulek & Trieu (2016). *Efficient Batched Oblivious PRF with Applications to PSI.* CCS.
7. Kivinen & Kojo (2003). *More Modular Exponential Diffie-Hellman groups for IKE.* RFC 3526, IETF.

---

## License

This project was developed for academic purposes as part of MSCS 714. All code is provided for educational use.

