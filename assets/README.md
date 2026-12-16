# Admin and password-meter assets

`ruben-woudsma-logo.png` is the Ruben Woudsma logo supplied by the plugin author for inclusion in this GPL-2.0-or-later plugin. Original source: https://rubenwoudsma.nl/wp-content/uploads/2026/04/logo-ruben-woudsma-klein.png.

`plugin-icon.png` is generated from the vector source in `../docs/icon-source.svg`.

`admin.css` is enqueued only on **Users → Breached Password Check**. `password-check.js` is enqueued only on WordPress Profile, Edit User, Add User, and Reset Password screens when enabled; it hashes candidate passwords locally with Web Crypto (`SHA-1`) and sends only the 5-character prefix to `api.pwnedpasswords.com` with `Add-Padding: true`.
