# PCAP Crypto CTF Solver

A set of self-contained solvers for "we captured a session, recover the flag"
CTF challenges, behind one auto-detecting entry point. Standard library +
`cryptography` (and `sympy` only as a last-resort factoring fallback).

| challenge type        | capture looks like            | attack                                   |
|-----------------------|-------------------------------|------------------------------------------|
| **WPA2 handshake**    | 802.11 / Radiotap             | PBKDF2 dictionary crack, then CCMP decrypt |
| **SSH weak DH**       | TCP, `SSH-...` banners        | discrete-log the tiny DH exponent (BSGS) |
| **TLS weak RSA**      | TCP, TLS handshake            | factor the RSA key, decrypt the session  |

```bash
python3 solve.py handshake.pcap -w wordlist.txt   # WPA2
python3 solve.py ssh_capture.pcap                 # SSH
python3 solve.py challenge.pcap                    # TLS
```

`solve.py` sniffs the link type / first bytes, picks the right solver, and
prints the flag. Each solver also runs standalone (`pcap_solver.py`,
`ssh_solver.py`, `tls_solver.py` — each has `--help`).

---

## Install

```bash
pip install cryptography sympy
```

`sympy` is optional (only used if Fermat/rho factoring both fail).

---

## 1. WPA2 handshake — `pcap_solver.py`

Recovers the Wi-Fi passphrase from the 4-way handshake and decrypts the
protected traffic. Pulls ANonce/SNonce/MACs/MIC straight from the packets,
cracks with PBKDF2, derives the PTK, and AES-CCM-decrypts the data frames
(auto-detecting the CCMP PN-order and AAD-masking quirks).

```bash
python3 solve.py handshake.pcap -w wordlist.txt
python3 solve.py handshake.pcap -p knownpass          # skip cracking
```

Full detail (key hierarchy, the CCMP quirks, limitations) is in the comments at
the top of `pcap_solver.py`. Supports classic `.pcap` and basic `.pcapng`;
decryption is CCMP only.

## 2. SSH weak ephemeral exponent — `ssh_solver.py`

A legacy box with a broken RNG uses a Diffie-Hellman *ephemeral exponent* only
~32 bits wide. The DH public value `f = g^y mod p` then leaks it:

1. **Parse the KEX** (banners, `KEXINIT`, `KEXDH_INIT`/`REPLY`) → `e`, `f`,
   `K_S`, and the negotiated kex/cipher/MAC.
2. **Baby-step/giant-step** solves `g^y = f mod p` for the small `y` in
   ~2¹⁶ steps (vs. 2³² brute force). Tries the server's `f`, then the client's
   `e`, up to `--max-bits`.
3. **Shared secret** `K = e^y mod p`, then the exchange hash `H` and the SSH
   session keys, derived exactly as RFC 4253 says.
4. **Decrypt** the server→client channel (AES-CTR / AES-CBC), verify the
   HMACs, and read the `SSH_MSG_CHANNEL_DATA` — the output of the command that
   was run (e.g. `cat /flag.txt`).

```bash
python3 solve.py ssh_capture.pcap
python3 ssh_solver.py ssh_capture.pcap -v --max-bits 40
```

Supported: kex `diffie-hellman-group1-sha1` / `group14-sha1` / `group14-sha256`;
cipher `aes{128,192,256}-ctr`, `aes{128,256}-cbc`; MAC `hmac-sha1` /
`hmac-sha2-256` / `hmac-sha2-512`. (These are the classic negotiables; GCM /
chacha20-poly1305 / curve25519 are out of scope.)

## 3. TLS weak RSA key — `tls_solver.py`

An "old HTTPS server" offering an **RSA key-exchange** suite with a factorable
certificate key:

1. **Parse the handshake** → client/server randoms, the chosen suite, the
   server certificate's RSA `(n, e)`, and the RSA-encrypted premaster secret
   from the `ClientKeyExchange`.
2. **Factor `n`** — small-prime trial → **Fermat** (close primes, the usual CTF
   trick) → Pollard-rho → `sympy` fallback. Then `d = e⁻¹ mod φ(n)`.
3. **Decrypt the premaster** (PKCS#1 v1.5), run the TLS key schedule
   (`master secret` + `key expansion` PRF; MD5⊕SHA1 for TLS 1.0/1.1, SHA-256 for
   1.2), and get the record keys.
4. **Decrypt** the server's application-data records (AES-CBC, IV chained for
   TLS 1.0 / explicit for 1.1+) and pull the flag from the HTTP response.

```bash
python3 solve.py challenge.pcap
python3 tls_solver.py challenge.pcap -v           # also prints the HTTP body
```

Supported: `TLS_RSA_WITH_AES_{128,256}_CBC_{SHA,SHA256}`, TLS 1.0–1.2. Only RSA
key exchange is attackable this way (DHE/ECDHE have no recoverable client
secret); AES-GCM record protection is out of scope.

---

## Worked results (the three course captures)

| capture           | type | recovered flag                                   |
|-------------------|------|--------------------------------------------------|
| `handshake.pcap`  | WPA2 | `cns{0ffl1n3_h4ndsh4k3_cr4ck3d}`                 |
| `ssh_capture.pcap`| SSH  | `cns{weak_ssh_ephemeral_exponent_509ef1}` (y was 31-bit) |
| `challenge.pcap`  | TLS  | `cns{w34k_r54_k3y_1s_n0t_s3cur3_8e4caa}` (511-bit key, Fermat) |

---

## Files

| file             | what it is                                               |
|------------------|----------------------------------------------------------|
| `solve.py`       | auto-detecting dispatcher (the single entry point)       |
| `pcap_solver.py` | WPA2 handshake cracker + CCMP decryptor (also a library) |
| `ssh_solver.py`  | SSH weak-DH-exponent solver                              |
| `tls_solver.py`  | TLS weak-RSA-key solver                                  |
| `pcaptools.py`   | classic-pcap reader + TCP stream reassembly (SSH/TLS)    |
| `README.md`      | this file                                                |

> The folder is named `PCAP-Handshake/` for historical reasons (it started as
> the WPA2 solver); it now covers SSH and TLS too via `solve.py`.
