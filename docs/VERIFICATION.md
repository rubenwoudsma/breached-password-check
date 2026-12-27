# Verification and reports

Verification runs continuously in GitHub Actions and before every release.

## Automated CI overviews

Every [Quality and security](../.github/workflows/ci.yml) run publishes a combined **Summary** and downloadable **ci-report** artifact containing:

- Seven real WordPress + MySQL 8.0 integration environments (`WordPress 6.8 / PHP 8.2`, `latest` on `PHP 8.2–8.6`, and `latest` multisite on `PHP 8.4`), with verified `WP_DEBUG` log capture (`0` unreviewed diagnostic lines required).
- PHP syntax check, WordPress Coding Standards (`WPCS 3.2`), `PHPCompatibilityWP` (`8.2-`), locked Composer audit, release metadata parity, installable ZIP build, Python reporting regression tests, and official **WordPress Plugin Check**.

The separate [WordPress pre-release compatibility](../.github/workflows/prerelease.yml) workflow runs the integration suite against **WordPress 7.2-RC4** across PHP `8.2`, `8.4`, `8.6`, and `8.4` multisite, publishing its own **prerelease-report** artifact.

## Manual smoke check before tagging a release

On a disposable WordPress site (or WordPress Playground):

1. Activate **Woudloper Breached Password Check** and open **Users → Breached Passwords**.
2. Click **Test API connection** and confirm the `5BAA6` connectivity banner succeeds.
3. Attempt to set a known breached password (such as `Password123!`) on a user profile and on the lost-password reset screen; confirm it is rejected with a breach count while a unique passphrase succeeds.
4. Test `login_action = warn` and (with **Bulk Password Reset 2.2.0+** active) `login_action = require` on a test subscriber account, confirming administrator accounts remain non-blocking.
