---
layout: default
title: Support — Recto Agentic
permalink: /support/
---

# Support — Recto Agentic

For support, email [support@rectophone.com](mailto:support@rectophone.com).

For bug reports, questions, and feature requests:
[https://github.com/Recto-LLC/Recto/issues](https://github.com/Recto-LLC/Recto/issues)

To report a vulnerability, do it privately, never in an issue:
[SECURITY.md](https://github.com/Recto-LLC/Recto/blob/main/SECURITY.md).

---

## Frequently asked questions

### I installed Recto but I have nothing to pair it with. What do I do?

Recto Agentic is the phone side of any service that integrates with the Recto substrate. If you don't yet use a service that integrates with Recto, the app waits idle. As services adopt Recto, your existing app installation can pair with them.

### My Face ID / Touch ID is failing during signing approval.

Recto uses your device's secure hardware to gate signing. The biometric prompt is from the operating system, not from Recto directly. If the biometric prompt is failing, the issue is typically:

- Face ID is turned off for the app. Turn it on in **iOS Settings → Recto Agentic → Face ID**; from iOS 18, Recto Agentic is under **Apps**.
- Face ID or a fingerprint was changed after you paired. The key this phone paired with then no longer works. Contact the service to pair again, before you erase anything in Recto.
- Your device's passcode is not set (biometric-protected keys need one).
- Hardware fault (rare).

Restart the app and try again. If the issue persists, [open an issue](https://github.com/Recto-LLC/Recto/issues) with your device model and iOS / Android version.

### Signing requests aren't arriving on my Android device.

Android's Doze mode aggressively suspends background apps. To ensure timely delivery:

- Disable battery optimization for Recto Agentic in **Android Settings → Apps → Recto Agentic → Battery → Unrestricted**.
- Keep the app open in the foreground when you expect imminent signing requests.

On any phone, open Recto to see every request that is waiting. Recto can also show a notice that something is waiting, where the service has set that up and notifications are on for the app. A notice can be late or missing; the list in the app is what counts.

### I lost my phone. How do I revoke my paired services?

Each paired service maintains its own list of paired devices and can revoke yours from its bootloader. Contact the service you paired with (your platform operator, your homelab admin) and ask them to revoke the device. Recto Agentic has no central revocation service of its own.

### Can I move my pairings to a new phone?

Your recovery phrase restores your signing keys on a new phone. Each phone also has its own identity, so pair the new phone with each service again.

### Is Recto Agentic open source?

Yes. The full source code is published at [github.com/Recto-LLC/Recto](https://github.com/Recto-LLC/Recto) under the Apache 2.0 license.

### How does Recto differ from Google Authenticator / Authy?

Google Authenticator and Authy generate time-based one-time passwords (TOTP / RFC 6238) for two-factor authentication. Recto performs cryptographic signing operations — the service sends a structured request, you approve it on your phone, and the signed response goes back. Use cases extend beyond 2FA: capability-bounded agent control, deployment approvals, credential release — anything that benefits from "operator phone approves with cryptographic evidence" as the trust primitive.

---

For developers integrating with Recto: the [README](https://github.com/Recto-LLC/Recto#readme) shows how.
