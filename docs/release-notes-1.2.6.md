# Recto Agentic 1.2.6 (build 25)

The phone app only. It follows 1.2.5 (build 23). A phone keeps its pairing with
the bootloader, its keys and its recovery phrase. A service it uses is paired
once more (below). The bootloader does not change, and nothing on the wire does.

This file is not a published page. The site publishes only the pages its
allowlist names (`docs/_config.yml`).

---

## Why

On an iPhone with Face ID turned off for the app, pairing sent the pairing code
first and tried to make the key after. The key could not be made, the code was
gone, and the app said the phone had no Secure Enclave. That was false, and each
try cost a new code.

## What changed for someone using the app

**The phone is asked before the code is sent.** Pair first asks the device
whether this app can use its biometric. If not, pairing stops there with the
reason and `Your code was not used.` The same check runs when the pairing screen
opens and when the app comes back to it.

**The reason is the true one, and says what to do.** On an iPhone:

| State | What the app says |
|---|---|
| Face ID is off for the app | `Face ID is off for Recto. Turn it on in Settings > Recto Agentic > Face ID (from iOS 18, Recto Agentic is under Apps), then try again.` |
| nothing enrolled | `Face ID is not set up on this phone. ...` |
| no passcode | `This phone has no passcode. ...` |
| locked after failed tries | `Face ID is locked after too many failed tries. ...` |
| no such hardware | `This phone has no Secure Enclave with Face ID or Touch ID. ...` |

A phone with Touch ID reads "Touch ID". Android has its own words for the same
states, read from its BiometricManager, and one more: a sensor that waits for a
system security update. Android has no per-app biometric switch.

**A button opens Settings.** On an iPhone it opens the app's own page, which
holds the Face ID switch; iOS lets an app open no other page, so it is shown for
that state alone. On Android it opens the security settings when there is no
screen lock or no fingerprint.

**The same words everywhere a key is made or used.** Approving a card, pairing or
unpairing a service, revoking a phone, reading grants and showing the recovery
phrase all give the same reasons. A cancelled prompt says so. A card this phone
did not sign is titled `This phone did not sign.`; it was titled `Couldn't reach
the bootloader.` A prompt the person cancelled is titled `Not approved.` It stays
until it is dismissed, another card is answered, or the device is ready again,
which the app reads when it comes back; it went at the next good poll, about
three seconds later.

**A key is called gone only when it is.** On an iPhone every failed read of the
key was told as a missing key, a locked phone included. Only the keychain's "not
found" is now. A phone whose key is gone is sent to `Unpair bootloader (keep
vault)`, which is enough. A key ended by a changed Face ID or fingerprint is told
as that, and the person is told to contact the service first: a bootloader does
not move a member's account to a new key without the old one (hard rule 15.n). A
new key still needs `Unpair all bootloaders`, and the app says what that erases.

**After the code is spent, the app says so.** A pairing that stops later says
`The pairing code has been used: get a new one before you pair again.`

**A refusal from the bootloader is told as one.** The pairing screen wrapped
every error in `Authentication failed. ... Try again, or restart the app.`

**The iPhone app starts the way iOS 27 asks.** An app built with Apple's current
tools must use window scenes or iOS stops it at launch. A link from a scanned code
now comes by the scene, both when the app was closed and when it was running. The
app framework moves to 10.0.130 with it.

**The recovery choice is folded away.** "Pair as the recovery device" is under
"Recovery device", beside "Test device" and "Owner reset", and says it is for the
bootloader's owner. It does what it did. A member's code has always ignored it.

**A service paired by an older app says so.** Since 1.2.4 a service can ask for a
person's approval only if the phone signed the service's pairing. An app before
that did not, and the refusal went to the service alone. The service's row now
says `Pair this service once more so it can ask for your approval. Your pairing
and recovery phrase stay.`, with one button to the service's page. A page that
shows the phone as paired may offer no new code until it is unpaired there; the
row says that too. The button opens the service this build pairs with, never an
address a request brought. The app keeps the date of each signed pairing, and the
words go once there is one. A service paired on 1.2.4 or 1.2.5 has no date and is
asked once as well. A date from before the phone paired its present bootloader
does not count: the key is kept by the bootloader the pairing went through.

**The page after a scanned code is in plain words.** `Connect your phone`, one
button, and the address the code names, with its port and in its encoded form
when it has letters of another alphabet. The page says the code does not prove
where it came from. The fields, the algorithm and a way back
to the ordinary page are under "Advanced". "Test device", "Owner reset" and
"Recovery device" are not shown there, and what was typed in them is cleared. On
a phone that has a bootloader, "Add a service" says the same in the same words.
It has no field for a typed code: a code typed by hand could never be paired.

**Opened without a scan,** the page first says how to connect. The line about a
server command is under "Advanced". The demo code's banner is as it was.

**A success says what is true.** `Your phone is connected to ...`, or, where the
service waits for a "yes" on its own page, `One step left`.

**Notifications are named before the phone asks.** On an iPhone the page says a
notice can be shown and that the phone will ask. When notifications are off, one
line says to open Recto to see what is waiting, with a button to Settings. Android
asks as the app first opens, as in 1.2.5.

**An error is titled by its cause.** An answer that did not reach the bootloader,
a request that has expired, one that is no longer waiting, a prompt the person
cancelled and a refusal each have their own title. So do a wrong or expired code, a used code and no connection on
the pairing page. A cancelled approval leaves the request waiting. A service's
own reason for refusing a pairing is shown; it read `HTTP 404`.

**The demo finishes on a phone with no biometric set up,** or with it turned off
for the app, and says that no face or fingerprint was checked. The warning about
the biometric says the demo works without it, and goes once the demo's code is
typed. A cancelled prompt
leaves the demo's request in place. Nothing but the demo has this.

## The order of a pairing

Every key and signature that does not need the bootloader's challenge is now made
before the code is sent: the identity key, the poll key and the identity key's
signature that delegates the poll key. So the first biometric prompt comes before
the code. iOS asks the person to allow Face ID at that first prompt and not
before, so "Don't Allow" costs no code either. The number of prompts, and the
bytes each signs, are the same.

One case keeps the code first: an Android phone making a new identity key, which
is attested over the challenge as it is made (hard rule 14.8). There the device's
answer still comes before the code. A prompt cancelled or a lockout met after it
costs the code, and the app says so.

A keystore that cannot say whether it holds the identity key now stops the
pairing. It was taken to hold none, and a new key was made over the old one.

## For someone building or running it

- The iOS and Mac Catalyst privacy manifests give reason CA92.1 for stored
  preferences. They gave 1C8F.1, which is for an App Group; the app has none.
- `scripts/appstore_ios_build.sh` stops when it finds more than one Apple
  Distribution identity, or more than one App Store profile, and none is named
  in `CODESIGN_KEY` or `CODESIGN_PROVISION`. It took the first of each.
- The privacy page no longer claims a history of approved and denied requests.
  The app keeps none. The support page no longer promises that a notice arrives.
- The owner reset's six-digit code stays until both stores serve 1.2.5 or later.

## What did not change

The identity key's protection: made in the Secure Enclave or the phone's secure
hardware, behind the current biometric, with a prompt for every use. There is no
passcode fallback and no software key. The device's answer only decides whether
to start.

## Known, and not in this build

- **A phone paired with its bootloader before member bindings existed** has none,
  and pairing the service again does not make one. If the service still cannot
  ask, choose `Unpair bootloader (keep vault)` in Settings and scan a new code.
- **The app cannot tell an owner's phone from a member's,** so an owner who
  paired a service sees the same words in its row, and can leave them.
- **Nothing here was run on a device.** The states were unit-tested from the
  platform's documented codes. On a real iPhone, before the build is uploaded:
  pair with Face ID off for the app, pair after "Don't Allow" at the first
  prompt, and approve a card with Face ID turned off.
- **Face ID that is broken or restricted by a device policy** may answer with the
  same code as Face ID turned off for the app. The app then says it is off.
- **Android reports a lockout only when a prompt is asked**, so the check before
  the code cannot see one.

---

## What's New (store text)

```text
Connecting a phone is simpler, and Recto now tells you plainly what went wrong when something does.

- Scan a service's code and tap Connect. That is all the page asks.
- If Face ID is off for Recto, not set up, or locked, Recto says so before your code is used, and takes you to Settings where it can.
- A request shows everything you are about to sign. If one has expired, or your phone is offline, you are told which.
- You can approve requests a service makes in your own name, from your own phone.
- If notifications are off, Recto says so. Open Recto at any time to see what is waiting.

Already using a service with Recto? After updating, pair that service once more so it can ask for your approval. If its page shows your phone as paired, unpair it there first, then scan the new code. Your recovery phrase stays.
```

Google Play takes 500 characters:

```text
Connecting a phone is simpler: scan a service's code and tap Connect. Recto now says plainly when Face ID or a fingerprint is off, when a code or request has expired, and when your phone is offline.

Already using a service with Recto? After updating, pair it once more so it can ask for your approval. If its page shows your phone as paired, unpair it there first, then scan the new code. Your recovery phrase stays.
```
