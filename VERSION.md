# Agent ID — Version

Current version: **1.1** (9 December 2026) — <https://aiagentid.org/spec.html> (also <https://aiagentid.org/spec-1.1.html>)

| Version | Date | What it added |
|---|---|---|
| 0.1–0.3 | February 2026 | The concept: persistent agent identity, a principal who answers for the agent, a declared scope; unsigned records 1–4 and the first delegation record |
| **1.0** | 31 October 2026 | Ed25519 signatures over canonical JSON (RFC 8785); an append-only, hash-chained log; status (active, suspended, revoked); private principals behind a commitment; self-declared records on one's own domain; verification in the browser and from the command line; the head of the log anchored in Bitcoin through OpenTimestamps — kept at <https://aiagentid.org/spec-1.0.html> |
| **1.1** | 9 December 2026 | Adds, changes nothing: DID form of every Agent ID and of the registry (did:web); a W3C VC 2.0 credential view; optional `channels` and agent `keys` to bind the speaker to the record; how to present an ID in A2A (extension), MCP (`_meta`) and OAuth (`act`); keys as JWK; JSON Schemas; considerations. See CHANGELOG.md and ALIGNMENT.md |

Drafts 0.1–0.3 stay at their addresses, unchanged: <https://aiagentid.org/about.html#archive>.
