# llave-temporal

Time-limited access grants for personal data, with a tamper-evident audit log. Pilot for a self-hosted "who saw what" layer over health and movement data (weight, steps, meals).

**Status:** working prototype, standard library only (Python 3.10+). Not audited; do not expose it to the internet without a reverse proxy and TLS.

## What it does

- Stores records (`peso`, `pasos`, `comida`, any kind) in a local SQLite file.
- The owner creates a **grant**: which kinds, which date range, for how long (default 1 hour). Only the SHA-256 of the token is stored.
- A viewer opens `/v/<token>` and sees exactly that slice until it expires or is revoked.
- Every event (grant created, viewed, denied, revoked) goes into a hash-chained log. `verify` fails if any line is edited or deleted.

## Use

    python3 llave.py add peso 2026-11-20 79.4
    python3 llave.py grant --kinds peso --hours 1 --label "Dr. Perez"
    python3 llave.py serve
    python3 llave.py audit
    python3 llave.py verify
    python3 -m unittest

## Limits (known)

- The audit log is tamper-evident, not tamper-proof: someone with write access to the database can rebuild the whole chain. Anchoring the latest hash somewhere the owner does not control is the next step.
- Viewers are identified by IP only; the design question of how a clinician proves who they are without opening an account is open.
- No ingestion from devices yet. Demo data only; the repository contains no personal data.

## Disclosure

Code written with AI assistance (Claude) and reviewed and run by the author.

## License

To be chosen by the author (AGPL-3.0 suggested for network services).
