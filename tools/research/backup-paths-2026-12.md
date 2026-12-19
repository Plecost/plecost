# Backup paths probed by BackupsModule (2026-12)

One public source per path. "Plugin zip" = `https://downloads.wordpress.org/plugin/<slug>.zip`, searched for the literal path string on 2026-12-19. Plugins that are not on wp.org (Duplicator Pro name) were confirmed through the Lite zip, which ships both names.

## Backup folders (PC-BKP-003, directory listing only)

| Path | Source |
|---|---|
| /wp-content/updraft/ | https://plugins.svn.wordpress.org/updraftplus/trunk/readme.txt ("wp-content/updraft") |
| /wp-content/ai1wm-backups/ | https://plugins.svn.wordpress.org/all-in-one-wp-migration/trunk/constants.php (AI1WM_BACKUPS_NAME `ai1wm-backups`) |
| /wp-content/backups-dup-lite/ | Duplicator plugin zip (https://wordpress.org/plugins/duplicator/), string `backups-dup-lite` |
| /wp-content/backups-dup-pro/ | same Duplicator zip, string `backups-dup-pro` |
| /wp-snapshots/ | same Duplicator zip, string `wp-snapshots` (legacy storage folder in the web root) |
| /wp-content/backups/ | BackUpWordPress zip (https://wordpress.org/plugins/backupwordpress/), string `wp-content/backups` |
| /wp-content/wp-clone/ | Clone (wp-clone-by-wp-academy) zip, string `wp-clone` |
| /wp-content/wpvividbackups/ | WPvivid zip (https://wordpress.org/plugins/wpvivid-backuprestore/), string `wpvividbackups` |
| /wp-content/managewp/backups/ | ManageWP Worker zip (https://wordpress.org/plugins/worker/), string `managewp/backups` |
| /wp-content/wpbackitup_backups/ | WP BackItUp zip (https://wordpress.org/plugins/wp-backitup/), string `wpbackitup_backups` |

Dropped from the plan because no public source could be found in this pass (re-add with a source): `backup-db` (WP-DB-Backup uses `wp-content/backup-<random>`, not a fixed name), `backupbuddy_backups` (plugin not on wp.org), `ithemes-security/backups`, `snapshots`.

## Config copies (PC-BKP-001)

Vim swap/backup names (`.swp`, `.swo`), editor and deploy leftovers (`.tmp`, `.txt`, `.bak`, `.old`, `.orig`, `.save`, `.original`, `_orig`, `.1`, `.2`, `.copy`, `.backup`, `#...#` Emacs auto-save as `%23wp-config.php%23`):
- Vim swap files: https://vimhelp.org/recover.txt.html#swap-file
- Emacs auto-save `#file#`: https://www.gnu.org/software/emacs/manual/html_node/emacs/Auto-Save-Files.html
- Common exposed wp-config names: https://developer.wordpress.org/advanced-administration/security/hardening/ and https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information

Already covered by `misconfigs` and not repeated: wp-config.php, `.bak`, `~`, `.old`, `_bak`, `.orig`, `.save` on wp-config.php, `/backup.sql`, `/database.sql`.

## Database exports (PC-BKP-002)

Names `{host}`, `{host without TLD}`, `wordpress`, `wp`, `db`, `dump`, `mysql`, `data`, `site` are the default dump names of mysqldump/phpMyAdmin/WP-CLI exports (https://developer.wordpress.org/cli/commands/db/export/, https://dev.mysql.com/doc/refman/8.0/en/mysqldump.html). Hits are confirmed by content, never by status code.
