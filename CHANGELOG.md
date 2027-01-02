# Changelog

The release workflow (`.github/workflows/release.yml`) copies the section whose
heading matches the tag into the GitHub Release notes.

## 1.1.0

- First Android build (`android/`, `cmd/adnesia-android`, `build-android.ps1`).
  The same Go core runs on the phone as a child process of a small Kotlin
  app: a VpnService carries every app's DNS queries to it, so ad and tracker
  domains are blocked device-wide (`internal/dnsfilter`); the VPN hands apps
  the core as the network's HTTP proxy, and browsers, which trust the
  user-installed certificate, get the full Windows treatment (request
  filtering, cosmetic rules, YouTube web strip, bot-block page). Other apps
  are tunneled untouched, except that a tunnel to a host the lists block
  outright is refused. Shared or tapped YouTube links open in an Adnesia
  Player that is routed through the core, which is as close as anyone gets to
  an ad-free YouTube app without patching it.
- Proxy: an optional per-CONNECT intercept policy and extra listen addresses
  (used by the Android build; Windows behaviour is unchanged).
- Proxy: one minted certificate per host is cached instead of signing a new
  one for every handshake. Android's WebView otherwise never gets past a
  certificate it was told to accept; Windows only saves the signing work.
- Dashboard: hides toggles the platform does not offer and words the
  certificate status for Android.
- Release workflow: builds the Android APK (all three ABIs) next to the exe
  and attaches it to the release, signed with the keystore from the
  `ADNESIA_KEYSTORE_*` repository secrets.

## 1.0.2

- Cosmetic CSS and the YouTube script are injected only into pages and frames
  (requests whose `Sec-Fetch-Dest` is `document`, `iframe` or `frame`), never
  into fetch/XHR replies, and only when the body starts with markup. Google's
  upload endpoints answer JSON under a `text/html` Content-Type; a `<style>`
  in front of that JSON broke Chrome Web Store uploads until Adnesia was
  turned off.
- Responses larger than the 8 MiB rewrite cap pass through whole instead of
  being cut off at the cap.
- The version lives in the `VERSION` file: `build.ps1` stamps it into the exe
  and the release workflow tags and publishes whatever it says when it changes
  on `main`. A bare `go build` reports `0.0.0-dev`.

## 1.0.1

- Upstream connections use Go's own TLS stack again; the Chrome-fingerprint
  transport (uTLS) and the patched HTTP/2 client are gone.
- When a site's bot protection rejects the intercepted connection (Akamai
  "Access Denied", a looping Cloudflare challenge), Adnesia shows its own page
  quoting the site's message with a "Stop filtering <site> and reload" button;
  a bar with the same button is added to a page whose own API calls keep being
  challenged. Connections intercepted before the click are moved onto fresh,
  tunneled ones.
- New default passthrough hosts: `challenges.cloudflare.com`,
  `passkeys.google.com`, `passwords.google.com`, `myaccount.google.com`, and
  Splashtop's domains. Kernel Mode relays port-443 connections that carry no
  TLS hostname untouched.

## 1.0.0

- First tagged release: self-update from GitHub Releases, Kernel Mode toggle,
  paginated Recently Blocked list.
