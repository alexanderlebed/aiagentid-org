# FAQ

## What is Agent ID?

An open standard and a public registry. Each AI agent gets a permanent number (`aiid:` and 14 digits) and a record signed by the registry: whom it acts for, who runs it, what it may and may not do, and whether it is active.

## Is the registry live?

Yes. The registry has been live since 31 October 2026; the standard is at version 1.1 (9 December 2026). Every record is signed, every change is in an append-only log, and the head of the log is anchored in Bitcoin. Check any record at <https://aiagentid.org/verify.html>.

## Does a ✓ mean I can trust the agent?

It means the record is genuine and unchanged, and shows its current status. It does not rate the agent's behaviour, and it does not prove that the one talking to you is that agent. Ask it to answer from an address or number its operator lists.

## Why not OAuth, API keys or accounts?

They grant access inside one system. Agent ID answers a different question, in public and across systems: whom the agent acts for, and within what. The two work together. See <https://aiagentid.org/compare.html>.

## What if the principal is a private person?

The record names no one. It carries a keyed commitment that the operator confirms only at the principal's request or by law.

## Does it work with DIDs, Verifiable Credentials, A2A, MCP, OAuth?

Yes, since 1.1: every agent also has a DID (`did:web:aiagentid.org:agent:<number>`) and a credential view; A2A cards carry the ID through an extension, MCP through `_meta`, OAuth tokens through `act`. See <https://aiagentid.org/compare.html>.

## Does it make an agent compliant with the EU AI Act?

No. Stating an Agent ID tells people they are dealing with an agent and for whom it works, which helps with the disclosure Article 50 asks for; compliance is for the agent's provider and the law.

## Who controls the registry?

Today, its author, in public: see GOVERNANCE.md. The log and the Bitcoin anchors make every change visible, and anyone can publish a self-declared record without the registry.

## Does it cost anything?

Registration is free.

## Is this an ethics framework?

No. Agent ID says who an agent is and for whom it acts. It does not say what agents should value or how they should behave.
