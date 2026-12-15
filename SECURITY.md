# Security policy

## Supported versions

Security fixes target the [latest published release](https://github.com/rubenwoudsma/breached-password-check/releases/latest). Upgrade older installations to that release; fixes are not backported to older versions.

| Version | Security maintenance |
| --- | --- |
| Latest published release | Supported |
| Earlier releases | Upgrade to the latest release |

## Reporting a vulnerability

Report newly discovered vulnerabilities privately using GitHub's **Security → Report a vulnerability** when enabled. If unavailable, use the maintainer contact route linked on `https://rubenwoudsma.nl/` and request a private channel. Do not post credentials, personal account information, or exploit details in a public issue.

Include the plugin, WordPress, and PHP versions, single-site/multisite configuration, required attacker permissions, expected and observed behavior, and a minimal reproduction on a disposable site.

## Security boundaries

WordPress plugins run inside the same trusted PHP process. This plugin screens candidate passwords against public breach corpora; it does not replace multi-factor authentication, HTTPS, rate limiting, or general account-access controls. Outbound range queries fail open on network errors by design so availability of the Pwned Passwords service cannot lock administrators or users out of a WordPress site.
