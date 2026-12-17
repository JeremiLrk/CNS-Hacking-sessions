# SQL Injection (UNION-based)

Materiaal rond UNION-based SQL injection voor de web-challenges (type **Catalogue**:
een zoek-API die de flag niet print, maar wel uit de database leest).

> **Alleen voor geautoriseerde oefeningen** — de CTF-servers van het vak of een
> eigen lokale kopie.

| Bestand | Inhoud |
| --- | --- |
| [`README-sqlite.md`](README-sqlite.md) | Volledige SQLite-gids + **gereconstrueerde Catalogue-sessie** (elke GET die tot de flag leidde). |
| [`README-postgres.md`](README-postgres.md) | Zelfde methodiek voor PostgreSQL (information_schema, type-casts, blind/error-based). |
| [`sqli_solver.py`](sqli_solver.py) | Algemene solver: detecteert injectie, kolomaantal, tekst-kolom en engine; somt tabellen/kolommen op en dumpt een tabel. Alleen stdlib. |

## Snelstart met de solver

```sh
# flag automatisch zoeken (kiest een secret-achtige tabel en dumpt die)
python3 "sqli_solver.py" --url "http://HOST:PORT/search?q=INJECT" --flag

# of handmatig:
python3 "sqli_solver.py" --url "http://HOST:PORT/search?q=INJECT" --tables
python3 "sqli_solver.py" --url "http://HOST:PORT/search?q=INJECT" --columns secrets
python3 "sqli_solver.py" --url "http://HOST:PORT/search?q=INJECT" --dump secrets
```

De marker `INJECT` in de URL geeft aan waar jouw invoer in de query belandt. De
solver breekt uit met `'`, bepaalt alles zelf en leest waarden uit via unieke
markers, zodat het werkt ongeacht of de respons JSON, HTML of platte tekst is.

De kern (`cns{union_select_reads_any_table}`): een geldige UNION leest **elke**
tabel die de DB-gebruiker mag zien — ook `secrets`, die de app nooit toont. De fix
staat onderaan beide gidsen: **parameterized queries**.
