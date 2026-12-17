# HTTP Port-Knocking Solver

Solver + write-up for the "knock the ports in the right order, then read the
flag" CTF challenges (the `Doorman` / `Payments API gateway` style on the course
CTFd). Standard library only — no third-party packages.

```bash
python3 knock_solver.py solve --url http://HOST:50023 --seq 9001,9002,9003
# -> [+] FLAG: cns{knock_knock_who_is_allowed}
```

---

## What port knocking is

Classic port knocking is a firewall trick: a port stays **closed** to everyone
until the client sends a secret, *ordered* sequence of connection attempts to a
set of other (closed) ports. The firewall watches those attempts; when it sees
the exact sequence, it briefly opens the real port **for that client's IP**.
Wrong order, a missing knock, or taking too long → nothing opens.

These challenges simulate that over plain HTTP so no raw sockets are needed:

| real port knocking                | the HTTP simulation            |
|-----------------------------------|--------------------------------|
| TCP SYN to closed port 9001       | `GET /knock/9001`              |
| the protected service port        | `GET /flag`                    |
| firewall drops until correct knock| `/flag` returns 403 / "DROP"   |
| port opens for a few seconds      | `/flag` returns the flag       |

Two timing rules are enforced by the server (named in the challenge text):

- **`seq_timeout`** — all knocks must land within this many seconds of each
  other, in order. A pause or a wrong knock resets your progress.
- **`cmd_timeout`** — after a correct sequence, `/flag` only stays open for this
  many seconds.

So the winning move is: fire the knocks **and** request `/flag` back-to-back,
with no sleeping in between. That is exactly what the solver does.

---

## How this challenge was actually solved

The challenge text we were given said:

```
curl .../knock/9001 ; curl .../knock/9002 ; curl .../knock/9003 ; curl .../flag
```

...but with **no port number**, and that was the whole puzzle in practice:

1. **The bare host is the wrong service.** `http://HOST/knock/9001` (port 80)
   just 301-redirects to `https://HOST`, which is the **CTFd platform** itself
   (the scoreboard site). `/knock` and `/flag` don't exist there → 404. Each
   challenge actually runs on its **own high port** (the SQLi "Catalogue"
   challenge, for comparison, was on `:50010`).

2. **Find the real service.** A short scan around that range found HTTP services
   that answer `/knock/<n>`:

   ```
   :50010  Product search ...          (the SQLi challenge, not a knocker)
   :50012  Payments API gateway.       <- knock service
   :50023  Doorman. /flag is behind the firewall; knock first.   <- knock service
   ```

3. **Knock in order, read immediately.** On `:50023`:

   ```
   GET /knock/9001 -> {"status":"knock received"}
   GET /knock/9002 -> {"status":"knock received"}
   GET /knock/9003 -> {"status":"knock received"}
   GET /flag       -> ACCEPT (firewall): cns{knock_knock_who_is_allowed}
   ```

   Before knocking (or with the wrong order) `/flag` returns
   `DROP (firewall policy): /flag is closed to you.`

The flag: **`cns{knock_knock_who_is_allowed}`**.

> `:50012` ("Payments API gateway") is a *different* knock challenge that does
> **not** open on `9001,9002,9003` — it wants another sequence. That is what
> `brute` mode (below) is for.

---

## Usage

Three sub-commands.

### `solve` — you know the sequence

```bash
python3 knock_solver.py solve --url http://HOST:50023 --seq 9001,9002,9003
```

Knocks in order, then grabs `/flag` immediately, and prints any `cns{...}`.

### `discover` — find the knock service(s) on a host

```bash
python3 knock_solver.py discover --host HOST --ports 50000-50100
```

For each open HTTP port it sends one probe knock and checks `/flag`; a port that
answers a knock but firewalls `/flag` is flagged `KNOCK?`. Output:

```
  :50012  KNOCK?   Payments API gateway.
  :50023  KNOCK?   Doorman. /flag is behind the firewall; knock first.

[+] candidate knock service(s):
    http://HOST:50012   Payments API gateway.
    http://HOST:50023   Doorman. ...
```

### `brute` — ports known, order unknown

```bash
python3 knock_solver.py brute --url http://HOST:50012 --pool 9001-9010 --max-len 4
```

Tries permutations of the candidate ports (lengths `--min-len`..`--max-len`),
re-reading `/flag` after each attempt, using a fresh session each time. Stops at
the first sequence that opens the flag. Use `--delay` to go easy on the server
and `--reset-path` if the challenge offers a reset endpoint.

### Options shared by all modes

| flag            | meaning                                          | default        |
|-----------------|--------------------------------------------------|----------------|
| `--knock-path`  | knock URL template, `{port}` is substituted      | `/knock/{port}`|
| `--flag-path`   | the protected path                               | `/flag`        |
| `--flag-format` | regex (text) for the flag                        | `word{...}`    |
| `--timeout`     | per-request timeout (s)                          | `4.0`          |

Different challenge? Just point the paths/format at it, e.g.
`--knock-path '/open/{port}' --flag-path '/secret' --flag-format 'FLAG\{[^}]+\}'`.

---

## Notes & limitations

- **State is usually per source IP**, not per session, because it mimics a
  firewall. The tool still keeps a cookie jar (some variants track the session),
  but if you brute-force from one IP, a previous attempt's knocks can linger in
  the server's sliding window — `brute` starts each attempt fresh and relies on
  a complete sequence overwriting the window. If a challenge exposes a reset
  endpoint, pass it with `--reset-path`.
- After a successful solve the firewall stays open for `cmd_timeout` seconds, so
  a `discover` or re-`solve` run immediately afterwards may see `/flag` already
  open from the previous run — that's expected, not a second vulnerability.
- `discover` does a small HTTP probe per port; it is **not** a stealth scanner
  and is meant only for the authorized course CTF host. Keep ranges tight.
- Only `GET` knocks are implemented (what these challenges use). For a `POST`- or
  header-based knock you'd extend `Client.get`.

---

## Files

| file             | what it is                                    |
|------------------|-----------------------------------------------|
| `knock_solver.py`| the solver (`solve` / `discover` / `brute`)   |
| `README.md`      | this write-up                                 |
