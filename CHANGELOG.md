# Changelog

Agent ID: the standard, the registry and this site. Newest first. Published versions are never edited; each change is a new version. Registry records themselves are logged in `registry/log.jsonl`, not here.

## 1.1 — 9 December 2026

Standard 1.1 (`spec.html`, also `spec-1.1.html`). Adds to 1.0, changes nothing in it: every 1.0 record and signature stays valid. 1.0 is kept at `spec-1.0.html`.

- **DID form** of every Agent ID: `did:web:aiagentid.org:agent:<number>`, and of the registry: `did:web:aiagentid.org`. DID documents are published at `/agent/<number>/did.json` and `/.well-known/did.json`.
- **Credential view**: each record in the shape of a W3C Verifiable Credential 2.0 at `/agent/<number>/credential.json`, pinned to the signed record by SHA-256. It carries no proof of its own.
- **New optional record fields** `channels` (where the agent speaks from) and `keys` (the agent's own Ed25519 keys), so that a verifier can tell the agent from someone citing its number (§11). A record that uses them declares `"standard": "aiid/1.1"`.
- **Presenting an Agent ID** (§10): the A2A extension `https://aiagentid.org/ext/a2a/v1` replaces the `agent_id` card field of 1.0 (A2A has no such field; verifiers still read it); MCP `_meta` key `org.aiagentid/aiid`; the OAuth `act` claim (RFC 8693).
- Key set entries may carry the key as a JWK (RFC 8037); the registry key now does. The key itself is unchanged.
- Self-declared records: the places `/.well-known/aiid.json` and `/.well-known/aiid-keys.json` are now in the standard.
- Verifiers must ignore fields they do not know (§3). Security and privacy considerations (§13).
- **JSON Schemas** in `schema/` for the record (1.0 and 1.1), key set, registry index, anchors and the A2A extension.
- **Verification in the browser** now also replays the whole log, finds the record in it and checks that the head covering it is the one stamped in Bitcoin; it accepts DIDs, credential views and A2A agent cards.
- New pages: How it works (`how.html`), What works today (`status.html`), the A2A extension, schemas, this changelog (`changes.html`). Compare rewritten as a decision table with dates. Dark mode; readable down to 320 px.
- `/keys/` is built with the rest of the site; the ZEQ export key on it is unchanged.
- Decision record with sources: `ALIGNMENT.md`.
- `my/`: a phone page in the ZEQ style that shows only the visitor's own agents (from the link, e.g. `/my/#137`, kept on the phone), with a short explanation; it can be added to the home screen. ZEQ links to it from Controls.
- `tools/aiid.py`: builds the DID documents and credential views; `issue` and `update` accept `channels` and `keys`; `verify` accepts a DID.

## 1.0 — 31 October 2026

Ed25519 signatures over canonical JSON (RFC 8785); an append-only, hash-chained log; status (active, suspended, revoked); private principals behind a commitment; self-declared records on one's own domain; verification in the browser and from the command line; the head of the log anchored in Bitcoin through OpenTimestamps. Records 1–4 of February re-issued, signed.

## 0.1–0.3 — February 2026

The concept and the founding declarations: persistent agent identity, a principal who answers for the agent, a declared scope; unsigned records 1–4 and the first delegation record. Kept unchanged at their addresses (`about.html#archive`); their own changelog is `CHANGELOG.html`.
