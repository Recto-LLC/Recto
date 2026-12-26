# Recto Agentic 1.2.7 (build 28)

The phone app only. It follows 1.2.6 (build 25). A phone keeps its pairing, its
keys and its recovery phrase. The bootloader does not change, and nothing on the
wire does.

This file is not a published page. The site publishes only the pages its
allowlist names (`docs/_config.yml`).

---

## What changed for someone using the app

**Three looks.** Settings has a Look at the top: Slate, Night or Paper. Slate is
the first. The choice is kept on the phone.

**What waits for you comes first.** The home page opens with the requests. The
connected services, the grants and the pairing details come after them, so
opening one of those moves no card. A scanned service code opens Add a service
above them, and Done or its heading puts it back.

**A card is easier to read.** The signed fields are names beside their values, and
each value in a list has its own box and line. The
service's web address is larger, and a long name or address wraps and is never
cut.

**Settings is laid out again.** Each section has its title and room around its
buttons. The Danger zone is last.

## Why a look cannot change a card

A look gives values to named colors, type and spacing, and nothing else. The
same page draws every card in each look, no page that draws a card can ask which
look is on, and no server, request or link can pick one. That is hard rule 15.ac;
`LooksTests` holds it, and reads each look's colors for contrast.
