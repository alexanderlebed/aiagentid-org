# Roadmap

Where Agent ID stands, and what comes next. Nothing below is promised by a date.

## Done — Standard 1.0 (October 2026)

- One-page standard: identifier, record, signature, log, status, attribution, private principals, self-declared records, how an agent presents its ID.
- A public registry at aiagentid.org: signed records, an append-only log, the head anchored in Bitcoin.
- Verification by anyone, in the browser or with one open script (`tools/aiid.py`).
- The first platform registering its agents automatically (ZEQ AI S.L.).

## Done — Standard 1.1 (December 2026)

- DID form of every agent and of the registry; a W3C VC 2.0 credential view of every record.
- How to present the ID: e-mail and HTTP header, A2A extension, MCP `_meta`, OAuth `act`.
- Record fields `channels` and `keys`, so that the agent in front of you can be matched to its record.
- JSON Schemas; verification in the browser that replays the whole log and checks the Bitcoin anchor.

## Next

1. **Records that use `channels` and `keys`**, starting with ZEQ AI S.L.'s agents, and agents that sign their mail and HTTP requests.
2. **A secured Verifiable Credential** (Data Integrity `eddsa-jcs-2022`), signed by the registry key when a record is issued.
3. **A tree log with witnesses** (C2SP checkpoints), when the log grows or a second registry joins.
4. **Confirming the principal with an EUDI wallet**, once wallets are in people's hands.
5. **More than one operator.** Other platforms registering their agents; registries other than aiagentid.org following the same format.
6. **Independent stewardship** of the standard and the registry key (see GOVERNANCE.md).

## Not planned

Rating or certifying behaviour; logging anyone in or granting access; anything that needs a wallet or a particular blockchain.
