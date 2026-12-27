# Woudloper Breached Password Check

A free, lightweight WordPress plugin that blocks known compromised passwords using privacy-preserving **Have I Been Pwned** `k`-anonymity range checks. No premium tier, API key, user cap, runtime Composer dependency, or telemetry is required.

Designed as a standalone security tool and a natural companion to [Bulk Password Reset](https://github.com/rubenwoudsma/bulk-password-reset) (`2.2.0+`). See the [security policy](SECURITY.md) for supported versions and vulnerability reporting.

## What administrators can do

Open **Users → Breached Passwords** to configure:

1. **Active protection & breach threshold** — Enable Pwned Passwords range lookups (`https://api.pwnedpasswords.com/range/{5-char-prefix}` with `Add-Padding: true`), live debounced password-meter feedback, and choose the minimum breach count required to reject a password (`1` by default, aligned with NIST SP 800-63B).
2. **Protected password surfaces** — Toggle screening independently for password resets (WordPress & WooCommerce), profile/user edits (WordPress, WooCommerce & REST `/wp/v2/users`), and new account creation/registration forms.
3. **Existing passwords at sign-in** — Keep sign-in untouched (default), show a non-blocking dashboard reminder when a verified password matches a breach, or delegate mandatory password reset enforcement to **Bulk Password Reset 2.2.0+** (with an explicit toggle controlling whether an automatic reset email is sent or users request their own link via *Lost your password?*).
4. **Live connectivity self-test** — Verify outbound HTTPS to `api.pwnedpasswords.com` using the fixed public documentation prefix `5BAA6` without sending any user data.

| Privacy & safety guarantee | Implementation |
| --- | --- |
| Password privacy | SHA-1 computed in PHP memory; only the 5-character uppercase prefix is sent over HTTPS; 35-character suffix compared locally via `hash_equals()` |
| Traffic-analysis protection | Sends `Add-Padding: true` and ignores synthetic `0`-count padded lines |
| Zero persistent hash storage | Range responses live only in a per-request PHP array; never stored in options, transients, or logs |
| Availability (fail-open) | 3-second timeout, zero redirects, TLS verification forced on; network or API errors fail open so users are never locked out |
| Privileged-account protection | Administrators, super administrators, `manage_options`, and `edit_users` accounts are never locked out at sign-in |

## Requirements and installation

WordPress 6.8+ and PHP 8.2+. Upload the installable ZIP through **Plugins → Add New Plugin → Upload Plugin**, or place the `woudloper-breached-password-check` directory inside `wp-content/plugins/`.

On multisite, only network super administrators may view or change settings under **Users → Breached Passwords**.

## Maintenance automation

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| Quality and security | Pull requests, `main` pushes, weekly, manual, release prerequisite | PHP lint, WordPress Coding Standards, PHPCompatibilityWP, dependency audit, metadata consistency, package build, real WordPress integration tests, official WordPress Plugin Check |
| WordPress pre-release compatibility | Pull requests, `main` pushes, weekly, manual | Integration suite against an explicitly pinned WordPress RC (`7.2-RC4`), including PHP 8.6 and multisite, with its own results overview |
| Dependency updates | Weekly through Dependabot | Composer and pinned GitHub Actions updates |
| Plugin readme preview | Public pull requests | Joost de Valk's listing preview and preflight comment; no PR checkout or code execution |
| Release plugin | Numeric `MAJOR.MINOR.PATCH` Git tag; manual preview | Reruns CI and verifies reviewed source. Tags publish a GitHub Release with changelog notes, tested plugin ZIP, and SHA256 checksum. SVN uploads run only when enabled (`WPORG_DEPLOY_ENABLED=true`). |
| Sync published readme | Manual, `main` only; dry run by default | Updates only the readme in `trunk` and the existing stable tag on WordPress.org SVN |

See [release setup](docs/RELEASING.md), [development and tests](CONTRIBUTING.md), [verification and reports](docs/VERIFICATION.md), and [security review](docs/SECURITY-REVIEW.md).

## License

GPL-2.0-or-later by Ruben Woudsma. Vector icon source is in `docs/icon-source.svg`; bundled asset attribution is in `assets/README.md`. See `LICENSE`.
