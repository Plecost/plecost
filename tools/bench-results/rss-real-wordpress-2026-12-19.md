# Peak RSS against a real local WordPress (2026-12-19)

Git HEAD: `bf0783d`. Python 3.1x from `.venv`, macOS (Apple silicon), single run each (n=1).

| Run | Wall time | Peak RSS | Findings |
|-----|-----------|----------|----------|
| (d) baseline `python -c "import plecost.scanner"` | 0.20 s | 61.3 MB | - |
| (a) `plecost scan --force` (fast: top 150 plugins / 50 themes) | 3.7 s | 81.4 MB | 149 (12 plugins) |
| (b) `plecost scan --force --deep` (full wordlist) | 31.5 s | 83.8 MB | 158 (13 plugins) |
| (c) library `Scanner(ScanOptions(deep=True, force=True)).run()` | 30.5 s | 80.6 MB | 158 |

Scan overhead above the import baseline is about 20-23 MB. Deep mode adds almost nothing over fast in RSS.

## How it was run

- Target: `tests/dvwp` (WordPress 6.6, ~13 plugins incl. WooCommerce, webshell fixtures) via compose project `plecost-rssbench`, published on host port 18765 (8765 was taken by an unrelated local server).
- Each run in its own process: `/usr/bin/time -l .venv/bin/python ...`, value = "maximum resident set size" (bytes).
- CVE DB: copy of the existing `~/.plecost/db/plecost.db` (13 MB SQLite) passed with `--db-url sqlite+aiosqlite:///<copy>`; `~/.plecost` untouched.

## Caveats

- n=1 per run, no warm-up or repeats; RSS on macOS is stable but wall time depends on local network to the container.
- The site is tiny and local (no latency, no WAF, few real responses). A large real site with big HTML pages would raise RSS somewhat (bodies are capped by the engine).
- Fast and deep findings counts differ mainly by the extra plugin/theme matches in the larger wordlist.
- The compose `./setup.sh` bind mount does not resolve on the `lighter` VM from a scratch path, so the wp-cli setup script was piped via stdin to an equivalent `wordpress:cli` container; the setup URL was changed to port 18765.
- Docker's credential helper hung on image pulls; pulls were done with an empty `DOCKER_CONFIG` (public images only).
- Conclusion for the Rust question: the Python process peaks at ~80 MB, of which ~61 MB is interpreter plus imports; memory is not the bottleneck on this workload.
