=== Woudloper Breached Password Check ===
Contributors: rubenw
Tags: password, security, hibp, pwned, login
Requires at least: 6.8
Tested up to: 7.2
Requires PHP: 8.2
Stable tag: 1.0.2
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Block known breached passwords in WordPress using privacy-preserving Have I Been Pwned range checks. Free, lightweight, and zero tracking.

== Description ==

Woudloper Breached Password Check stops WordPress users from choosing passwords that have already been exposed in public data breaches. It follows the NIST SP 800-63B recommendation to screen new passwords against known breach corpora, with instant inline feedback on password fields and zero bloat, upsells, user caps, or telemetry.

Every lookup uses the official **Have I Been Pwned (Pwned Passwords)** `k`-anonymity range API with response padding enabled. Plaintext passwords and full password hashes never leave the browser or your WordPress server.

Every feature is free and open source, with no API key required.

= Protected password surfaces =

* **Live inline password-meter check** — As users pause typing on Profile, Edit User, Add User, or Reset Password screens, the WordPress strength indicator immediately warns when a password appears in breaches, hides the weak-password override checkbox, and disables saving until a safe password is entered.
* **Password resets** — WordPress core and WooCommerce lost-password reset forms (enforced server-side on submit as well).
* **Profiles and user management** — WordPress profile updates, admin user edits, REST API `/wp/v2/users` requests, and WooCommerce account details.
* **Account creation** — Admin user creation, REST user creation, and custom or WooCommerce registration forms that accept a password directly.
* **Optional sign-in checks** — Keep sign-in untouched (default), show a non-blocking dashboard reminder when a verified password appears in breaches, or pair with **Bulk Password Reset 2.2.0+** to block breached sign-ins (with your choice of whether to send an automatic reset email or direct users to *Lost your password?*).

= Privacy and reliability by design =

* **Zero password exposure:** Candidate passwords are hashed with SHA-1 locally (via Web Crypto in the browser for live meter feedback and in PHP memory on form submission), sending only the first **5 hexadecimal characters** to `api.pwnedpasswords.com`. The remaining 35 characters are compared locally.
* **Response padding:** Requests include `Add-Padding: true` so response sizes cannot reveal whether a prefix has many or few breach matches.
* **No database hash caching:** Range responses live only in memory for the current page or PHP request. No passwords, SHA-1 prefixes, or hashes are stored in options, transients, or debug logs.
* **Fail-open availability:** If the external API times out or returns an error, both client-side and server-side checks fail open so legitimate users and administrators are never locked out during third-party outages.
* **Application Passwords excluded:** WordPress Application Passwords are machine-generated tokens and are skipped automatically.

= Works standalone or alongside Bulk Password Reset =

Woudloper Breached Password Check has zero required plugin dependencies. When installed alongside [Bulk Password Reset](https://wordpress.org/plugins/bulk-password-reset/) (version 2.2.0 or newer), the **Require password reset** sign-in policy records a pending password-change requirement while keeping administrator and user-management accounts protected from automatic lockouts.

== External services ==

This plugin connects to the **Have I Been Pwned — Pwned Passwords v3 range API** (`https://api.pwnedpasswords.com/range/{5-char-prefix}`) to check whether a candidate password appears in known public data breaches.

* **When it is contacted:** Only when Pwned Passwords checks are enabled under **Users → Breached Passwords**:
  1. From the browser (`assets/password-check.js`) after a short typing pause on WordPress Profile, Edit User, Add User, and Reset Password fields to display live inline breach feedback.
  2. From the WordPress server (`includes/class-hibp-client.php`) when a user submits a password on an enabled surface (password reset, profile/account update, registration, or optional verified sign-in), or when an administrator clicks **Test API connection** (which sends the fixed public documentation prefix `5BAA6`).
* **What data is sent:** Only the first 5 uppercase hexadecimal characters of the SHA-1 hash of the candidate password, together with standard HTTPS headers (`Add-Padding: true` and `Accept: text/plain`). Plaintext passwords, full password hashes, usernames, email addresses, and site-usage telemetry are never sent.
* **Service provider:** Have I Been Pwned Pty Ltd. Review the [Have I Been Pwned API Acceptable Use & Terms](https://haveibeenpwned.com/API/v3#AcceptableUse) and the [Have I Been Pwned Privacy Policy](https://haveibeenpwned.com/Privacy).

== Installation ==

1. Upload the `woudloper-breached-password-check` folder to `/wp-content/plugins/`, or install the plugin through the WordPress **Plugins** screen.
2. Activate **Woudloper Breached Password Check** through the **Plugins** menu.
3. Open **Users → Breached Passwords** to review your breach threshold, protected forms, optional sign-in action, email preference, and API connectivity self-test.

== Screenshots ==

1. Configure breach thresholds, protected password surfaces, sign-in policies, and automatic reset-email preferences under Users → Breached Passwords.
2. Live debounced feedback on the WordPress Profile password meter flags breached passwords immediately, suppresses the weak-password override, and disables saving.
3. Verify outbound k-anonymity range connectivity (5BAA6) while keeping standard WordPress security notices cleanly above the plugin interface.

== Frequently Asked Questions ==

= Do I need a Have I Been Pwned API key? =

No. The Pwned Passwords `k`-anonymity range endpoint is provided free of charge by Have I Been Pwned and does not require an API key or account registration.

= Does this plugin send user passwords to a third party? =

Never. Only the first 5 hexadecimal characters of a SHA-1 hash are sent over HTTPS—a prefix shared by hundreds of unrelated hashes—and the remaining 35 characters are matched locally.

= Why is automatic reset-email sending turned off by default for blocked sign-ins? =

Leaving automatic emails unchecked protects your mail reputation if automated bots test leaked credentials against your login form: sign-in is still blocked immediately, and legitimate users click *Lost your password?* to request a single-use reset link. You can enable automatic reset emails at any time in Section 03 of **Users → Breached Passwords**.

= What happens if Have I Been Pwned is unreachable? =

Checks fail open with a short 3-second timeout. Users and administrators can continue signing in and updating accounts normally even if outbound HTTPS to `api.pwnedpasswords.com` is blocked or temporarily unavailable.

= Can this scan existing WordPress user passwords in the database? =

No—and that is good news. WordPress stores salted one-way password hashes (`bcrypt` / `phpass`), which cannot be reversed into SHA-1 prefixes offline. Existing passwords can only be checked when a user enters their password during sign-in (if you enable a sign-in policy) or when you ask users to choose fresh passwords using [Bulk Password Reset](https://wordpress.org/plugins/bulk-password-reset/).

= How does multisite work? =

Only network super administrators can view or change **Users → Breached Passwords**. Settings are stored per site without autoloading.

== Changelog ==

= 1.0.2 =
* Rename the plugin to `Woudloper Breached Password Check` (`woudloper-breached-password-check`) with aligned namespaces, option/hook prefixes, and gettext translation catalog for WordPress.org Plugin Directory guidelines.

= 1.0.1 =
* Align the `readme.txt` display title with the plugin header (`Breached Password Check`) and remove third-party service names from the title.
* Include the complete gettext translation catalog (`languages/breached-password-check.pot`) and automated `.pot` completeness check.

= 1.0.0 =
* Initial release of Breached Password Check.
* Privacy-preserving Have I Been Pwned `k`-anonymity range lookups (`Add-Padding: true`, 5-character SHA-1 prefix only, strict fail-open timeout handling, zero database hash storage).
* Live debounced Web Crypto password-meter feedback on Profile, Edit User, Add User, and Reset Password screens (flags breached passwords inline, hides weak-password bypass, and disables submit).
* Server-side screening across WordPress and WooCommerce password resets, profile and admin user updates, REST API `/wp/v2/users`, and account creation/registration forms.
* Configurable minimum breach count and optional sign-in policies: disabled by default, non-blocking dashboard reminder, or reset enforcement via Bulk Password Reset 2.2.0+ (detecting active, deactivated, outdated, or uninstalled companion status and locking dependent sign-in controls until active).
* Scoped administration screen under **Users → Breached Passwords** with live `5BAA6` connectivity self-test and clean uninstall cleanup.

== Upgrade Notice ==

= 1.0.2 =
Renames the plugin to Woudloper Breached Password Check (woudloper-breached-password-check) for WordPress.org Plugin Directory launch.

= 1.0.1 =
Aligns directory display metadata with the plugin header and includes the complete translation catalog.

= 1.0.0 =
Initial release. Screens new and reset passwords against Have I Been Pwned range checks with live meter feedback and zero password exposure.
