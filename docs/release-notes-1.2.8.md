# Recto Agentic 1.2.8 (build 30)

The phone app and the bootloader. It follows 1.2.7 (build 28). A phone keeps its
pairing, its keys and its recovery phrase, and nothing on the wire changes: either
side works with the other's earlier version.

This file is not a published page. The site publishes only the pages its
allowlist names (`docs/_config.yml`).

---

## What changed for someone using the app

**It asks less often.** With the app open and nothing waiting, the phone asked its
bootloader for cards every 3 seconds, for as long as it was open. It now does so for
a minute after you open it, and while a card waits, and then about every 20 seconds.
A push still brings a new card at once.

**Off the screen it does not go on asking.** Behind another app, or with the screen
off, nothing it found was shown. The notification that tells you of a card comes from
the push, as before, and opening Recto looks at once. A push that starts the app behind
a locked screen does not start the asking.

**A request to share a saved key now rings your phone.** A service's request for a
grant, or to end one, was the one kind of card that sent no push: you saw it only with
Recto open.

## When the slower pace holds

Only on a phone a push is known to reach. The first push that arrives, with the push
token the bootloader holds, is remembered on the phone; until then, and again after
the token changes, the phone keeps asking every 3 seconds while it is open. If pushes
stop arriving, one card can take about 20 seconds to show on an open, idle app; the
phone sees that no push came with it, sends its push token again and asks every 3
seconds until a push arrives.

Not asking is not the same as a stop: a phone that refused its bootloader's identity
does not begin to ask again because the app came back to the screen.

## The bootloader

- Up to 128 connections wait to be taken; it was 5, and callers that came in the same
  moment past that were refused.
- A line that repeats (a phone's good or unsigned check, an admitted key read, the
  five reads that repeat all day) is written at once the first time and then every
  five minutes with a count, and the time of the last (an admitted key read keeps its
  running total instead). A bad signature, a refused read
  and every other request are written each time.
- A user vault's grant request sends the wake its phone was owed, to that phone alone.
- A push the provider took is one line: the platform and the counts, nothing else.
