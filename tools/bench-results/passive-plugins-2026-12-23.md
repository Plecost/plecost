# Passive plugin sources vs fast mode (2026-12-23)

Script: `tools/passive_plugins.py URL --out DIR` (raw JSON in `passive-plugins-2026-12-23/`, local only).
Targets: DVWP lab (WP 6.6.2, plain permalinks) and pruebas-wordpress.internal.gorriato.eu (WP 5.7.2).
Fast and deep are `plecost scan --modules fingerprint,plugins`, which already uses homepage asset paths
and the REST `namespaces` index.

## Plugins found

| Source | Extra requests | DVWP | pruebas | Added over today's fast |
|---|---|---|---|---|
| fast today | - | 14 | 5 | - |
| deep (reference) | about 4,750 more slugs | 15 | 5 | wpdiscuz (DVWP) |
| Homepage asset URLs (already used) | 0 | 4 | 2 | 0 |
| REST namespaces (already used) | 0 | 3 | 2 | 0 |
| REST routes, plugin asset paths | 0 (same GET, larger body) | 0 | 0 | 0 |
| Meta generator tags | 0 | 3 (EDD, Give, WooCommerce) | 1 (WooCommerce) | 0 |
| HTML comments | 0 | 0 | 1 (Yoast) | 0 |
| Body classes (read by hand) | 0 | 3 (Elementor, Give, WooCommerce) | 2 (Elementor, WooCommerce) | 0 |
| One inner page, asset URLs | 1 | 4 | 2 | 0 |
| RSS feed, asset URLs | 1 | 4 | 0 | 0 |

No source produced a slug that deep did not confirm (generators, comments and body classes checked by hand).

## Decision: nothing implemented

- No source adds a plugin on either target.
- The one miss, wpdiscuz 7.0.4, is installed but **inactive** in the lab (`wp plugin list`): WordPress does
  not load it, so it emits no asset, namespace, comment or class. Only a direct probe (`--deep`) finds it.
- An active wpdiscuz would be covered by the existing `wpdiscuz/v1` namespace mapping (not exercised here).
- Plugins outside the top 250 that are active (Give, Easy Digital Downloads) are already reported by fast.

## Unmapped namespaces seen

`wc/v3`, `yoast/v1`, `edd/v3`, `edd/webhooks/v1`, `wp-super-cache/v1`, `jetpack/v4` are not in
`plecost/data/rest_namespaces.json`. Every plugin behind them installed on these targets was already found,
so no mapping was added by hand.

## Limits

Two small sites. Inner pages of a real site (contact form, shop) may load assets the homepage does not;
that was not observed here.
