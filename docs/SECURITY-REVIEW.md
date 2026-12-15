# Security and privacy design review

## Threat model and privacy invariants

1. **Zero credential leakage (`k`-anonymity):**
   - Candidate passwords are hashed once in memory via `strtoupper( sha1( $password ) )` inside `Hibp_Client::check_password()`.
   - Only the 5-character uppercase hexadecimal prefix (`^[0-9A-F]{5}$`) is concatenated onto `https://api.pwnedpasswords.com/range/`.
   - Requests enforce `sslverify => true`, `redirection => 0`, `timeout => 3`, and `Add-Padding: true`.
   - Synthetic padded entries with count `0` are validated structurally and ignored when matching the remaining 35-character suffix with `hash_equals()`.
   - Neither plaintext passwords, SHA-1 hashes, nor 5-character prefixes are persisted to WordPress options, transients, user meta, or debug logs.

2. **Availability and fail-open behavior:**
   - Network failures, TLS errors, non-200 HTTP statuses, empty payloads, and malformed bodies return `breached => false, error => true` without emitting PHP warnings or blocking user actions.
   - Invalid sign-in attempts never trigger range lookups because `Guard::inspect_authenticated_login()` runs at `authenticate` priority `22`, after WordPress core verifies credentials at priority `20`.
   - Machine-generated WordPress Application Passwords are excluded via per-call `application_password_did_authenticate` tracking reset at `authenticate` priority `19`.

3. **Login enforcement and privileged-account safety:**
   - Default `login_action` is `none` so installing the plugin never alters existing user sign-ins unexpectedly.
   - When `login_action` is `require` and **Bulk Password Reset 2.2.0+** is active, login enforcement is delegated only for non-privileged accounts and only after `retrieve_password()` confirms a recovery email was sent (or when a requirement is already pending). Administrators, super administrators, `manage_options`, and `edit_users` accounts always fall back to a non-blocking dashboard reminder.

4. **Administration access control and CSRF:**
   - All state-changing endpoints (`breached_password_check_save`, `breached_password_check_test`, `breached_password_check_dismiss`) require HTTP `POST`, capability verification (`manage_options`, plus `is_super_admin()` on multisite for plugin settings), and `check_admin_referer()` nonces.
