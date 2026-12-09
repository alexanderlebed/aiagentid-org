# Agent ID 1.1 — audit and alignment with the standards of December 2026

Written 9 December 2026, together with Standard 1.1. What was out of date or contradictory in this repository, how Agent ID stands next to each neighbouring standard, and what 1.1 adopts. Sources are primary where one exists; dates are as checked on 9 December 2026.

## 1. Audit of the repository (before 1.1)

**Sound and kept:** Standard 1.0 (`spec-1.0.html`): identifier, signed record, append-only log, status, attribution, private principals, self-declared records. 159 log entries, chain whole, every signature valid (`tools/aiid.py verify-log`). Bitcoin anchors through OpenTimestamps. The February 2026 declarations, kept unchanged at their addresses.

**Out of date or contradictory (fixed in 1.1 or marked):**

| Where | Problem | What was done |
|---|---|---|
| spec 1.0 §10, register page | Told agents to put `agent_id` in an A2A agent card. A2A has no such field; since A2A 0.3 the card is at `/.well-known/agent-card.json` and has an extension mechanism. | 1.1 §10 and the extension `https://aiagentid.org/ext/a2a/v1`; verifiers still read `agent_id`. |
| `schema/agent.json`, `CRITERIA*.json` | Describe the unsigned February records (`delegation`, `links`, status `inactive`, `execution_model`), not the 1.0 records. | Kept unchanged (published). New schemas `schema/record-1.0.json`, `record-1.1.json` and others; `schema/` page says which is current. |
| `CHANGELOG.html` | Stops at 5 February 2026. | Kept as the February changelog; `CHANGELOG.md` and `changes.html` continue it. |
| `STANDARD.html`, `STANDARD_CURRENT.html` | Say the current version is v0.2. | A dated note at the top points to 1.1; the February text below is unchanged. |
| `ANCHORING.md` | Says anchoring is "not part of v0.1, reserved for a future version"; 1.0 anchors every head in Bitcoin. | A note at its top points to spec §5; the text below is unchanged. |
| `/keys/` | Said the registry keys are in `registry.json` field `keys`; that field holds only a link. It was also outside the site build. | Built with the site; links to the key set and the DID document. The ZEQ key text is unchanged. |
| A ✓ proves the record, not the speaker | Known gap (ROADMAP item 2). | 1.1 §11: `channels` and agent `keys`; the verifier matches an agent card's domain against `channels`. No record uses them yet. |
| About page, archive | Did not list several February declarations (LAYER0, CORE_DECLARATION, IRREVERSIBILITY, IDENTITY_PERSISTENCE_GUARANTEE and others). | Listed in full. |
| Browser check | Checked the signature only. | Also replays the log and checks the Bitcoin anchor covering the record. |

**Left as it is, on purpose:** every published record, signature, hash and anchor; the texts of the declarations; the record format and the signing method (changing them would invalidate every record); `AUTHORS.md` and `AUTHORSHIP.html`.

## 2. Alignment, standard by standard

### W3C Decentralized Identifiers
- DID v1.0, W3C Recommendation, 19 July 2022 — https://www.w3.org/TR/did-1.0/
- DID v1.1, Candidate Recommendation since 5 March 2026, not yet a Recommendation — https://www.w3.org/TR/did-1.1/
- did:web, a W3C CCG community method (not a W3C standard) — https://w3c-ccg.github.io/did-method-web/ — `did:web:example.org:a:b` resolves to `https://example.org/a/b/did.json`; without a path, to `/.well-known/did.json`.
- Multikey — https://www.w3.org/TR/cid-1.0/ (Controlled Identifiers 1.0)

**Decision: adopt as a second form.** `did:web:aiagentid.org:agent:<14 digits>` for agents, `did:web:aiagentid.org` for the registry. did:web, because it needs nothing beyond this website, which the registry already relies on; no blockchain method, no wallet. The `aiid:` number stays the primary identifier and the one records carry. An agent's DID document lists the agent's own keys only while it is active.

### W3C Verifiable Credentials
- VC Data Model 2.0, Recommendation, 15 May 2025 — https://www.w3.org/TR/vc-data-model-2.0/
- Data Integrity EdDSA Cryptosuites v1.0, Recommendation, 15 May 2025, includes `eddsa-jcs-2022` — https://www.w3.org/TR/vc-di-eddsa/
- VC JOSE COSE, Recommendation (amended 13 October 2026) — https://www.w3.org/TR/vc-jose-cose/
- Bitstring Status List v1.0, Recommendation, 15 May 2025 — https://www.w3.org/TR/vc-bitstring-status-list/

**Decision: map now, secure next.** Each record is published as a credential view (`/agent/<n>/credential.json`): issuer `did:web:aiagentid.org`, subject the agent's DID, and `relatedResource` pinning the signed record by `digestSRI`. It has no `proof`; a wallet will not accept it as verified. The natural proof is `eddsa-jcs-2022` — the same Ed25519 and RFC 8785 the records already use — but it must be made with the registry key when a record is issued, on the registry's server. That is the next step, not done in 1.1. Status lists are not needed while status lives in the record itself.

### A2A (Agent2Agent)
- Specification 1.0 (frozen 12 March 2026) — https://a2a-protocol.org/latest/specification/
- Changelog: 0.3.0 (30 July 2025) moved the card from `agent.json` to `/.well-known/agent-card.json` and added card signatures (JWS over the JCS-canonical card) — https://github.com/a2aproject/A2A/blob/main/CHANGELOG.md
- Governance: Linux Foundation since June 2025; in the Agentic AI Foundation since August 2026.

**Decision: adopt A2A's own extension mechanism.** `capabilities.extensions[]` entry with `uri: https://aiagentid.org/ext/a2a/v1`, `params.aiid`. Replaces the `agent_id` field of 1.0, which A2A never had. A card's domain is matched against the record's `channels`; a card signed with a key listed in the record's `keys` is bound to it.

### MCP (Model Context Protocol)
- Revision 2026-07-28 — https://modelcontextprotocol.io/specification/latest
- Authorization: OAuth 2.1, RFC 9728 Protected Resource Metadata (MUST), Client ID Metadata Documents (SHOULD), dynamic registration deprecated — https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
- Server Cards, SEP-2127 (Final) — https://modelcontextprotocol.io/seps/2127-mcp-server-cards
- Governance: Agentic AI Foundation since 9 December 2025 — https://blog.modelcontextprotocol.io/posts/2025-12-09-mcp-joins-agentic-ai-foundation/

**Decision: map, change nothing in MCP.** The Agent ID travels in `_meta` under `org.aiagentid/aiid` (reverse-DNS prefix, as MCP asks of `_meta` keys); an MCP server URL can be listed as a channel of type `mcp`. Authorization stays with MCP's OAuth.

### OAuth and delegation to agents
- RFC 8693 Token Exchange: `act` (who acts) and `may_act` claims — https://www.rfc-editor.org/rfc/rfc8693
- RFC 9396 Rich Authorization Requests — https://www.rfc-editor.org/rfc/rfc9396
- OAuth 2.1 (draft) and WG documents — https://datatracker.ietf.org/wg/oauth/documents/
- Agent-specific drafts (e.g. draft-oauth-ai-agents-on-behalf-of-user) are individual and expired or unadopted — https://datatracker.ietf.org/doc/draft-oauth-ai-agents-on-behalf-of-user/
- IETF WIMSE (workload identity), no RFC yet — https://datatracker.ietf.org/wg/wimse/documents/

**Decision: map to `act`, do not do access control.** A token issued to an agent names it as `act.sub = did:web:aiagentid.org:agent:<n>`. The token grants access; the record declares whom the agent serves. We do not follow unadopted agent drafts.

### Signatures: Ed25519, JOSE/JWS
- RFC 8032 EdDSA — https://www.rfc-editor.org/rfc/rfc8032
- RFC 7515 JWS — https://www.rfc-editor.org/rfc/rfc7515 ; RFC 7797 unencoded payload — https://www.rfc-editor.org/rfc/rfc7797
- RFC 8037 OKP keys in JOSE — https://www.rfc-editor.org/rfc/rfc8037
- RFC 8785 JSON Canonicalization Scheme — https://www.rfc-editor.org/rfc/rfc8785
- RFC 9864 Fully-Specified Algorithms (October 2025): registers JOSE `alg` "Ed25519", deprecates "EdDSA" — https://datatracker.ietf.org/doc/rfc9864/
- RFC 9421 HTTP Message Signatures — https://www.rfc-editor.org/rfc/rfc9421

**Decision: keep the record signature, align the keys.** Records keep `proof: {alg: "Ed25519", key, value}` over JCS bytes; switching to JWS would have invalidated every published signature for no gain in security. The algorithm name already matches RFC 9864. Keys are also given as JWK (RFC 8037) and as Multikey in the DID document. Agents sign HTTP with RFC 9421, `keyid` a DID URL.

### Transparency logs
- Certificate Transparency 2.0, RFC 9162 (Experimental) — https://datatracker.ietf.org/doc/rfc9162/
- C2SP checkpoints, signed notes, witness cosignatures — https://c2sp.org/tlog-checkpoint , https://c2sp.org/signed-note , https://c2sp.org/tlog-cosignature
- SCITT architecture, RFC 9943 (June 2026) — https://datatracker.ietf.org/doc/draft-ietf-scitt-architecture/
- OpenTimestamps — https://opentimestamps.org

**Decision: keep the chain and the Bitcoin anchors; tree and witnesses later.** The log is a hash chain, which anyone can replay in full (the browser now does). What a tree log adds — short inclusion and consistency proofs, signed checkpoints co-signed by independent witnesses — matters when the log is large or several parties run it. Planned for then; not claimed now.

### EU AI Act
- Regulation (EU) 2024/1689 — https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- Article 50(1): providers must design AI systems meant to interact with people so that they are informed they are dealing with an AI system, unless obvious. Article 50 applies from 2 August 2026.
- The Digital Omnibus on AI, Regulation (EU) 2026/1744 — https://eur-lex.europa.eu/eli/reg/2026/1744/oj — did not postpone Article 50; it gave generative systems already on the market until 2 December 2026 for the marking duty of 50(2), and moved high-risk dates (Annex III to 2 December 2027, Annex I to 2 August 2028).
- Code of Practice on marking and labelling AI-generated content — https://digital-strategy.ec.europa.eu/en/news/commission-publishes-code-practice-marking-and-labelling-ai-generated-content

**Decision: support disclosure, claim no compliance.** An agent stating its Agent ID tells the other side it is an artificial agent and for whom it acts; spec §10 says so. Whether any use complies with the Act is for its provider and deployer. Agent ID does not mark content (50(2)) and does not classify risk.

### eIDAS 2.0 and the EUDI Wallet
- Regulation (EU) 2024/1183 — https://eur-lex.europa.eu/eli/reg/2024/1183/oj
- Wallets due in every Member State by the end of 2026 — https://digital-strategy.ec.europa.eu/en/policies/eudi-regulation
- Architecture and Reference Framework; PID in SD-JWT VC and ISO mdoc — https://eudi.dev/latest/main/ ; SD-JWT VC is still an IETF draft in the RFC Editor queue — https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/

**Decision: not adopted in 1.1.** The wallet proves who a person or company is; Agent ID records whom an agent acts for and keeps no personal data. The one place they meet is the registration step, where a principal confirms a request — today by e-mail. A wallet-based confirmation is a candidate for a later version, once wallets are actually in people's hands.

## 3. What 1.1 does not claim

- It is an independent open standard, not endorsed by W3C, IETF, the Linux Foundation or the EU.
- A ✓ does not prove the speaker is the agent unless the record lists channels or keys and the verifier checks them.
- The credential view is not a secured Verifiable Credential.
- There is one registry and one operator.

The same list, kept current, is on https://aiagentid.org/status.html.
