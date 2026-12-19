# Ground truth (written before looking at any tool output)

## DVWP (http://localhost:18766, WordPress 6.6.2, PHP 8 image `wordpress:6.6`)

Source: `tests/dvwp/setup.sh` + `wp plugin list` / `wp theme list` run after setup (inventory only, not scanner output).

### Components (slug version [state])
- contact-form-7 5.3.1 [active]; woocommerce 5.0.0 [active]; ninja-forms 3.4.34.2 [inactive]; duplicator 1.3.26 [active];
  loginizer 1.6.3 [active]; wp-super-cache 1.7.1 [active]; elementor 3.1.2 [active]; wordfence 7.5.0 [inactive];
  woocommerce-payments 3.9.0 [active]; easy-digital-downloads 2.11.5 [active]; give 2.10.3 [active];
  woocommerce-gateway-stripe 4.3.0 [inactive]; wpdiscuz 7.0.4 [inactive]; yith-woocommerce-wishlist 2.2.9 [inactive];
  akismet 5.3.3 [inactive, bundled]; hello 1.7.2 [inactive, bundled, no readme/version in standard places].
- Must-use: `cache.php`. Drop-in: `advanced-cache.php` (from wp-super-cache).
- Themes: twentytwenty 1.6 [active]; twentytwentyfour 1.2, twentytwentythree 1.5, twentytwentytwo 1.8 [inactive, bundled].
- Core: 6.6.2 (outdated vs current WordPress; has known core CVEs fixed in later 6.6.x/6.7+).
- Inactive plugins are still reachable by URL, so a file-based scanner can see them; a tool relying on HTML references will only see active ones.

### Known vulnerabilities (non-exhaustive, from the seed comments plus public advisories I know of)
Expected at least one vulnerability per component below (the vulnerable-by-design set), version-in-range:
- wpdiscuz 7.0.4: CVE-2020-24186 (unauth RCE, file upload)
- contact-form-7 5.3.1: CVE-2020-35489 (file upload via filename)
- woocommerce 5.0.0: several (e.g. CVE-2021-32790, CVE-2021-24323 era)
- ninja-forms 3.4.34.2: CVE-2021-34648 per the seed comment (plus other 2021-2022 entries)
- duplicator 1.3.26: CVE-2020-11738 (path traversal)
- loginizer 1.6.3: CVE-2020-27615 (SQLi)
- wp-super-cache 1.7.1: CVE-2021-33203 per the seed comment
- elementor 3.1.2: CVE-2022-1329 (authenticated RCE, fixed 3.6.3)
- wordfence 7.5.0: CVE-2021-24875 per the seed comment
- woocommerce-payments 3.9.0: CVE-2023-28121 (unauth privilege escalation, CVSS 9.8)
- easy-digital-downloads 2.11.5: CVE-2021-39351
- give 2.10.3: CVE-2021-34634 (SQLi)
- yith-woocommerce-wishlist 2.2.9: CVE-2021-24987
- woocommerce-gateway-stripe 4.3.0: CVE-2019-15826
- twentytwenty 1.6: seed claims minor vulnerabilities
- WordPress core 6.6.2: core advisories exist (WPScan DB lists several for 6.6.x); needs a data source.
A tool that reports a CVE for a component whose version is outside the fixed range, or for a component not installed, is a false positive. Because the list above is not exhaustive, per-CVE TP/FP is judged by (component present, version affected) against the tool's own cited range; the count of components with at least one vulnerability reported is the primary metric.

### Misconfigs / exposures the seeds plant or the stock image has
- Webshell fixtures in uploads: /wp-content/uploads/{shell.php, c99.php, wso.php, 1.php} and uploads/<year>/04/image.php; mu-plugins/cache.php.
- uploads/.htaccess permits PHP execution (uploads directory PHP-execution allowed).
- xmlrpc.php enabled (stock). REST API user listing enabled (stock). readme.html / license.txt present (stock). wp-cron.php reachable (stock).
- No directory listing was configured; no debug.log planted. WP_DEBUG is off by default; the image prints PHP warnings in some responses (see header-injection of warnings from the mu-plugin fixture output).
- Users: admin (administrator), editor, author1, subscriber1. Enumerable users via REST /wp-json/wp/v2/users depend on published posts (only authors with published posts are listed; the seed creates none beyond the default post by admin), and via ?author=N redirects (all four ids 1-4 reachable).

## Clean site (http://localhost:18767)
Fresh `wordpress:latest` + mysql:8.0; plugins akismet, classic-editor, contact-form-7, wordpress-seo at latest from wordpress.org; default theme; WP_DEBUG off; no listing. Versions recorded in README.
Expected vulnerabilities: 0 (at the time of the run, latest versions). Genuine info findings that are not vulnerabilities: version disclosure (generator meta, readme.html, license.txt), xmlrpc.php enabled, REST user enumeration, missing security headers, wp-cron.php reachable.
