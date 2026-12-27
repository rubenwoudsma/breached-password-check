# Development and verification

Runtime PHP is in `woudloper-breached-password-check.php`, `includes/`, and `uninstall.php`. Development dependencies are never shipped in the installable plugin ZIP.

## Local checks

Use PHP 8.2+ with mysqli, mbstring, DOM/XML, and zip, plus Composer 2:

```sh
composer install
composer validate --strict
composer lint
composer standards
composer compatibility
composer audit --locked
composer metadata
composer package
```

The package script includes only explicitly listed runtime files, `readme.txt`, `LICENSE`, and `languages/`. It fails on inconsistent release metadata. Build output is `dist/woudloper-breached-password-check-VERSION.zip`.

WordPress Coding Standards applies to all shipped PHP. Composer resolves development dependencies for PHP 8.2.0 through `config.platform.php`, while CI also runs `composer check-platform-reqs` on each target PHP interpreter.

## Integration tests

Tests run against **real WordPress** on a disposable installed site rather than mocked WordPress functions. Never point them at a production site.

1. Create a fresh WordPress database and installation using WP-CLI or your local environment.
2. Add `define( 'BPC_TESTING', true );` to that disposable site's `wp-config.php`. `tests/bootstrap.php` refuses to run without this marker.
3. Set `BPC_WP_ROOT` to the absolute WordPress directory and run `composer test`.

```sh
export BPC_WP_ROOT=/tmp/bpc-wordpress
composer test
```

The test suite intercepts outbound `api.pwnedpasswords.com` HTTP requests deterministically via WordPress's `pre_http_request` filter and intercepts mail in memory. It verifies `k`-anonymity 5-character SHA-1 prefix isolation, `Add-Padding: true` handling, fail-open behavior on timeouts and malformed payloads, password reset/profile/REST/registration blocking, sign-in policies (`none`, `warn`, and `require` companion delegation), Application Password exclusion, capability and CSRF enforcement, multisite scoping, and clean uninstall behavior.

## WordPress pre-release testing

The separate **WordPress pre-release compatibility** workflow runs the integration suite on **WordPress 7.2-RC4** across PHP **8.2, 8.4, and 8.6** on single sites and PHP **8.4** on multisite. Update `.github/workflows/prerelease.yml` and `MATRICES["prerelease"]` in `.github/scripts/ci-report.py` together when moving to the next WordPress beta/RC, then run `python3 -m unittest discover -s tests/reporting -v`.

## Translations

The text domain is `woudloper-breached-password-check`. Regenerate the POT catalog with:

```sh
wp i18n make-pot . languages/woudloper-breached-password-check.pot --domain=woudloper-breached-password-check --exclude=vendor,tests,scripts,dist,build
```
