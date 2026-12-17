# PCAP WPA/WPA2 Handshake Solver

A single-file, general-purpose solver for the classic "crack the Wi-Fi handshake
and read the protected traffic" CTF challenge. You give it a capture and a
wordlist; it recovers the passphrase, decrypts the protected data frames, and
scrapes the flag out of the plaintext.

No Wi-Fi hardware and no `scapy` needed — just Python 3 and the `cryptography`
package. Everything (parsing the capture, finding the handshake, deriving keys,
decrypting) is done from scratch so you can read exactly how WPA2 works.

```bash
python3 pcap_solver.py capture.pcap -w wordlist.txt
```

---

## Install

```bash
pip install cryptography
```

That is the only dependency. `hashlib`, `hmac`, `struct`, `argparse`, `re` are
all standard library.

---

## Quick start

Crack with a wordlist (the usual case):

```bash
python3 pcap_solver.py handshake.pcap -w wordlist.txt
```

You should see something like:

```
[*] reading handshake.pcap
[*] 92 packets, 92 802.11 frames
[*] SSID: cns-lab
[*] EAPOL-Key messages present: [1, 2, 3, 4]
[*] AP  02:dd:8f:db:ec:c7   STA 02:73:82:da:96:30
[*] key-descriptor version 2 -> MIC HMAC-SHA1 (WPA2/CCMP)
[*] cracking with wordlist.txt ...
[+] passphrase FOUND: handshake2026
[+] PMK 7e5504c2...
[+] PTK 28d20e22...
[+] TK  cb7d0c1c...
[*] decrypted 36/36 protected data frames

[+] FLAG: cns{0ffl1n3_h4ndsh4k3_cr4ck3d}
```

---

## Usage

```
python3 pcap_solver.py CAPTURE [options]

positional:
  CAPTURE                 .pcap or .pcapng file

options:
  -w, --wordlist FILE     passphrase candidates, one per line
  -p, --passphrase STR    skip cracking; verify & use this passphrase
      --ssid STR          override the SSID (if the capture has no beacon)
      --flag-format RE    regex (bytes) for the flag; default matches  word{...}
      --dump              print every decrypted application payload
  -v, --verbose           show nonces, candidate counts, CCMP mode, etc.
```

### Common recipes

Already know the password and just want the traffic / flag:

```bash
python3 pcap_solver.py capture.pcap -p hunter2 --dump
```

Flag uses an unusual format (e.g. `FLAG-....` or a known prefix):

```bash
python3 pcap_solver.py capture.pcap -w rockyou.txt --flag-format 'FLAG\{[^}]+\}'
python3 pcap_solver.py capture.pcap -w rockyou.txt --flag-format 'cns\{[^}]+\}'
```

Capture has the handshake but no beacon (so the SSID can't be auto-found):

```bash
python3 pcap_solver.py capture.pcap -w list.txt --ssid "corp-wifi"
```

---

## What it does, step by step

This mirrors the real WPA2 key hierarchy. Each stage is a clearly separated
function in `pcap_solver.py`.

1. **Read the capture.** Supports classic `.pcap` (both byte orders, µs and ns)
   and basic `.pcapng`. Normalises everything to a list of link-layer frames.

2. **Strip the link layer.** Radiotap (link-type 127), raw 802.11 (105) and PPI
   (192) are handled; the radiotap/PPI header length is read from the header
   itself, so variable-length headers are fine.

3. **Find the SSID** from a Beacon or Probe-Response's tagged parameters
   (needed because the PSK is salted with the SSID).

4. **Locate the 4-way handshake.** EAPOL-Key frames are found by their
   LLC/SNAP + ethertype `0x888E`. Each is classified M1–M4 from the Key-Info
   bits (ACK / MIC / Install / Secure) and the presence of a non-zero nonce.
   From them it pulls, **with nothing hard-coded**:
   - ANonce (M1/M3) and SNonce (M2)
   - AP MAC (authenticator) and STA MAC (supplicant)
   - the M2 MIC and the exact EAPOL frame bytes used to compute it
   - the key-descriptor version (which MIC algorithm to use)

5. **Dictionary attack.** For each candidate:
   - `PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)`
   - `PTK = PRF(PMK, "Pairwise key expansion", min/max MAC || min/max nonce)`
   - recompute the MIC over the M2 EAPOL frame (MIC field zeroed) with the KCK
     (`PTK[0:16]`) and compare to the captured MIC.
   The MIC algorithm follows the key-descriptor version:
   | version | MIC            | typical cipher |
   |---------|----------------|----------------|
   | 1       | HMAC-MD5       | WPA / TKIP     |
   | 2       | HMAC-SHA1-128  | WPA2 / CCMP    |
   | 3       | AES-128-CMAC   | CCMP (SHA256)  |

6. **Decrypt the data frames.** The TK is `PTK[32:48]`. Protected data frames
   are decrypted with AES-CCM (CCMP). See the CCMP note below.

7. **Reassemble & scrape.** Each plaintext is parsed LLC/SNAP → IPv4 →
   TCP/UDP, and the application payloads (plus the raw plaintexts) are searched
   for the flag regex.

---

## The CCMP "two quirks" auto-detection

Two things differ between captures produced by real APs and captures built by
hand for a lab, and both will silently break decryption if you guess wrong:

- **PN byte order in the CCMP nonce.** The 802.11 standard puts the packet
  number in the nonce as `PN5..PN0` (most-significant first). Some lab captures
  use transmission order `PN0..PN5`.
- **AAD masking.** The standard masks the volatile Frame-Control and
  sequence-number bits before authenticating; some lab captures authenticate
  the raw header instead.

Rather than make you figure out which, the solver tries all four combinations
on the first protected frame, **locks onto whichever produces a valid
authentication tag**, and reuses it for the rest. Run with `-v` to see which
mode it picked, e.g. `CCMP locked: AAD=raw, PN=tx-order`.

---

## Scope / limitations

- **Decryption is CCMP (AES-CCM) only.** The *cracking* step works for WPA and
  WPA2 (key versions 1/2/3), so it will still recover a TKIP passphrase and
  print the keys — but it won't decrypt TKIP (RC4 + Michael) or GCMP traffic.
- Needs at least **M1 (or M3) for the ANonce and M2 for the SNonce + MIC**. A
  partial capture without M2 can't be cracked (there's no supplicant MIC to
  test against).
- Assumes a **16-byte MIC field** (true for WPA2-PSK; the SHA-384 enterprise
  AKMs use 24 and aren't handled).
- IPv4 only for payload parsing (IPv6 frames still get decrypted and scanned as
  raw plaintext, just not TCP/UDP-parsed).

---

## Files

| file             | what it is                                            |
|------------------|-------------------------------------------------------|
| `pcap_solver.py` | the solver (CLI + library; import it if you like)     |
| `README.md`      | this file                                             |

The functions are import-friendly, so you can also drive it from your own
script:

```python
import pcap_solver as P
pkts  = P.read_capture("handshake.pcap")
frames = [fr for p in pkts if (fr := P.to_dot11(p)) and len(fr) >= 10]
hs    = P.build_handshake(P.parse_eapol(frames), P.find_ssid(frames))
pw, ptk = P.crack(hs, "wordlist.txt")
print(pw, ptk.hex())
```
