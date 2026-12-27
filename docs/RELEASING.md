# Releasing Woudloper Breached Password Check

 Releases are gated by automated checks and separated into two explicit stages: **GitHub Releases** and **WordPress.org SVN**.

## Repository environment setup

Create a GitHub Actions environment named `wordpress-org` on `rubenwoudsma/breached-password-check`:

- Environment variable `WPORG_DEPLOY_ENABLED` set to `false` by default (keep `false` until WordPress.org Plugin Review approves the initial ZIP submission and grants SVN access, and restore `false` immediately after every live SVN release).
- Environment secrets `SVN_USERNAME` and `SVN_PASSWORD` configured only after WordPress.org provisions `https://plugins.svn.wordpress.org/woudloper-breached-password-check/`.

## Step 1: Preview before tagging

1. Ensure `Version` in `woudloper-breached-password-check.php`, `WOUDLOPER_BREACHED_PASSWORD_CHECK_VERSION`, `Stable tag` in `readme.txt`, and the top `== Changelog ==` heading in `readme.txt` all match `MAJOR.MINOR.PATCH` on `main`.
2. Run **Release plugin** via `workflow_dispatch` with `version: MAJOR.MINOR.PATCH` to verify the full CI matrix, Plugin Check, and `github-release-candidate` artifact without creating a GitHub Release or touching SVN.

## Step 2: Initial WordPress.org submission vs. subsequent releases

- **First WordPress.org submission:** Download the tested `woudloper-breached-password-check-VERSION.zip` built by CI and submit it at `https://wordpress.org/plugins/developers/add/`. Keep `WPORG_DEPLOY_ENABLED=false` while awaiting review.
- **Publishing a GitHub Release (and optional SVN upload once approved):**
  1. Only if SVN upload is authorized and provisioned, set `WPORG_DEPLOY_ENABLED=true`.
  2. Push an annotated numeric tag (`git tag -a 1.0.2 -m "Woudloper Breached Password Check 1.0.2" && git push origin 1.0.2`).
  3. Verify the published GitHub Release (`SHA256SUMS.txt` and ZIP contents) and, if SVN was enabled, reset `WPORG_DEPLOY_ENABLED=false` immediately afterward and verify it reads back `false`.
