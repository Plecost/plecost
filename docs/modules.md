# Scan modules

`plecost modules list` prints this table from the code. A module runs after the ones it depends on; independent modules run concurrently. `--modules a,b` runs only those, `--skip-modules a,b` removes some.

| Module | Depends on | What it does |
|--------|-----------|--------------|
| `fingerprint` | - | WordPress version, 9 methods |
| `waf` | - | WAF/CDN detection |
| `plugins` | fingerprint | Plugin enumeration: passive, wordlist, and REST namespaces (a plugin that hides its directory still advertises its `/wp-json/<namespace>`); flags plugins closed on wordpress.org (`wporg_status`) |
| `themes` | fingerprint | Theme enumeration |
| `users` | fingerprint | User enumeration: REST API, author archives, sitemaps, RSS, oEmbed, HTML |
| `xmlrpc` | fingerprint | XML-RPC exposure (pingback, multicall) |
| `rest_api` | fingerprint | REST API exposure and misconfigurations |
| `misconfigs` | fingerprint | Exposed sensitive files (`wp-config.php` copies, logs, installers) |
| `directory_listing` | fingerprint | Open directory listing |
| `http_headers` | fingerprint | Missing security headers |
| `ssl_tls` | fingerprint | TLS configuration |
| `debug_exposure` | fingerprint | Debug mode and PHP exposure |
| `content_analysis` | fingerprint | Card skimmers and hardcoded secrets in served pages |
| `auth` | fingerprint | Authenticated checks (needs `--user` and `--password`) |
| `cves` | plugins, themes | Match what was found against the CVE database |
| `supply_chain` | - | Known backdoored plugin releases (`PC-SUP-001`), from `plecost/data/compromised_versions.json` |
| `woocommerce` | fingerprint | WooCommerce detection, configuration, API exposure |
| `wp_ecommerce` | fingerprint | WP eCommerce detection and checks |
| `magecart` | fingerprint, woocommerce, wp_ecommerce | Card-skimming scripts on checkout pages |
| `webshells` | - | Webshells and backdoors in `wp-content`; malware-campaign artifacts (`PC-MAL-001`) |
| `brute_force` | users | Login brute force against `wp-login.php` (only with `--brute-force`) |
| `brute` | - | Login brute force over XML-RPC (only with `--brute-force`) |
| `timthumb` | - | TimThumb script (known RCE vector) |
| `emergency_scripts` | - | Emergency admin scripts (authentication bypass risk) |
| `wp_hardening` | - | WordPress version against the latest known release |
| `backups` | fingerprint | Exposed `wp-config` copies, database dumps and backup folders (`PC-BKP-*`) |
| `media` | fingerprint | Media library listed through the REST API (`PC-MED-001`) |

A module that failed, was skipped or timed out is recorded in the result's `coverage` and `errors`, so an empty report is distinguishable from an incomplete scan.

Module options: `--module-option MODULE:KEY=VALUE`, repeatable. Examples used by the code: `plugins:wporg_check=false`, `webshells:wordlist=extended`.

## Webshells and malware

Detectors (`webshells` module): known webshell paths, files dropped by documented malware campaigns, PHP in `wp-content/uploads`, PHP in `wp-content/mu-plugins`, response fingerprints, and fake-plugin REST routes. With `--user`/`--password` it also compares core files with the checksums from `api.wordpress.org`. All of them are GET existence probes confirmed by content. China Chopper answers `200` with an empty body, so a GET cannot prove it; only with `--deep` does Plecost send a POST nonce probe, and it reports only if the nonce comes back from PHP execution. Wordlist sizes: 147 paths in fast mode, 294 with `--deep`, 523 with `--module-option webshells:wordlist=extended`.

Only scan sites you are authorized to test. Brute force is covered in [usage.md](usage.md#brute-force).
