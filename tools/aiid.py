#!/usr/bin/env python3
"""aiid — issue, sign and verify Agent ID records (Agent ID Standard 1.1; reads 1.0 too).

    aiid verify aiid:00000000000005      check one record against the registry key
    aiid verify did:web:aiagentid.org:agent:00000000000005   the same, by its DID
    aiid verify https://x.org/agent.json  check a self-declared record against its own key
    aiid verify-log                       replay the whole registry chain
    aiid keygen my.key                    a key pair for a self-declared record
    aiid sign record.json --key my.key --key-id https://x.org/.well-known/aiid-keys.json#1

Registry operator only:
    aiid issue spec.json --key registry.key --root .
    aiid status aiid:00000000000005 suspended "reason" --key registry.key --root .
    aiid build --root .
    aiid anchor --root .                  stamp the chain's head in Bitcoin, complete pending proofs

Needs Python 3.10+ and `pip install cryptography`.
"""
import argparse
import base64
import datetime as dt
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

REGISTRY = "https://aiagentid.org"
KEYS_URL = REGISTRY + "/.well-known/aiid-registry.json"
STANDARD = "aiid/1.0"        # what a record declares when it uses nothing newer
STANDARD_1_1 = "aiid/1.1"    # a record that lists channels or keys of its own (standard 1.1 §11)
SPEC = "aiid/1.1"            # the current version of the standard
DID = "did:web:aiagentid.org"
DID_AGENT = DID + ":agent:"
CHANNEL_TYPES = ("domain", "email", "phone", "url", "a2a", "mcp")
STATUSES = ("active", "suspended", "revoked")


# --- the bytes that are signed -------------------------------------------------------

def canonical(obj) -> bytes:
    """RFC 8785 for the values records hold (strings, integers, booleans, null)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def digest(record: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical(record)).hexdigest()


def unsigned(record: dict) -> dict:
    return {k: v for k, v in record.items() if k != "proof"}


def number(aiid: str) -> str:
    n = aiid.split(":", 1)[-1]
    if not (len(n) == 14 and n.isdigit()):
        raise SystemExit(f"not an Agent ID: {aiid!r}")
    return n


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# --- keys ------------------------------------------------------------------------------

def private_key(path: str):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    return load_pem_private_key(Path(path).read_bytes(), password=None)


def public_raw(key) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign(record: dict, key, key_id: str) -> dict:
    body = unsigned(record)
    return {**body, "proof": {"alg": "Ed25519", "key": key_id,
                              "value": b64(key.sign(canonical(body)))}}


def fetch(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "aiid/1.1"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def key_for(key_id: str, keys: dict | None = None) -> bytes:
    """The public key a proof names: <url of a key set>#<id>."""
    url, _, kid = key_id.partition("#")
    keyset = keys if keys is not None and url == KEYS_URL else fetch(url)
    for k in keyset.get("keys", []):
        if k.get("id") == kid and k.get("alg") == "Ed25519":
            return unb64(k["public"])
    raise ValueError(f"no Ed25519 key {kid!r} at {url}")


def check(record: dict, keys: dict | None = None) -> str | None:
    """None when the signature holds; otherwise what is wrong."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    proof = record.get("proof") or {}
    if proof.get("alg") != "Ed25519" or not proof.get("key") or not proof.get("value"):
        return "the record carries no Ed25519 proof"
    try:
        pub = Ed25519PublicKey.from_public_bytes(key_for(proof["key"], keys))
        pub.verify(unb64(proof["value"]), canonical(unsigned(record)))
    except InvalidSignature:
        return "the signature does not match the record: it was changed after signing"
    except Exception as e:                                        # noqa: BLE001
        return f"the key could not be read: {e}"
    return None


# --- the registry on disk --------------------------------------------------------------

class Registry:
    def __init__(self, root: str):
        self.root = Path(root)
        self.v1 = self.root / "registry" / "v1"
        self.log = self.root / "registry" / "log.jsonl"
        self.keys_file = self.root / ".well-known" / "aiid-registry.json"

    def entries(self) -> list[dict]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines() if line.strip()]

    def current(self) -> dict[str, dict]:
        latest = {}
        for e in self.entries():
            latest[e["aiid"]] = e
        return latest

    def keys(self) -> dict:
        return json.loads(self.keys_file.read_text())

    def key_id(self) -> str:
        return KEYS_URL + "#" + self.keys()["keys"][-1]["id"]

    def append(self, record: dict, key) -> dict:
        entries = self.entries()
        record = {**record, "seq": len(entries) + 1,
                  "prev": digest(entries[-1]) if entries else None}
        signed = sign(record, key, self.key_id())
        problem = check(signed, self.keys())
        if problem:
            raise SystemExit(f"refused: {problem} (is this the registry key?)")
        self.v1.mkdir(parents=True, exist_ok=True)
        with self.log.open("a") as f:
            f.write(json.dumps(signed, ensure_ascii=False, sort_keys=True) + "\n")
        return signed

    def next_aiid(self) -> str:
        taken = [int(number(a)) for a in self.current()] + [4]   # 1–4: the records of February
        return f"aiid:{max(taken) + 1:014d}"


def issue(reg: Registry, spec: dict, key) -> dict:
    aiid = spec.get("aiid") or reg.next_aiid()
    number(aiid)
    if aiid in reg.current():
        raise SystemExit(f"{aiid} is already in the registry; use `status` to change it")
    for field in ("name", "kind", "principal", "scope"):
        if not spec.get(field):
            raise SystemExit(f"the spec needs {field!r}")
    stamp = now()
    record = {
        "standard": STANDARD, "aiid": aiid, "version": 1,
        "name": spec["name"], "kind": spec["kind"], "status": "active",
        "principal": spec["principal"], "operator": spec.get("operator"),
        "scope": spec["scope"],
        "registered_at": spec.get("registered_at") or stamp, "updated_at": stamp,
    }
    for extra in ("anchors", "legacy", "contact", "channels", "keys"):
        if spec.get(extra):
            record[extra] = spec[extra]
    check_new_fields(record)
    record["standard"] = standard_of(record)
    return reg.append(record, key)


def standard_of(record: dict) -> str:
    """A record declares the lowest version that has every field it uses."""
    return STANDARD_1_1 if record.get("channels") or record.get("keys") else STANDARD


def check_new_fields(record: dict) -> None:
    """The fields standard 1.1 adds (§11): channels the agent speaks from, keys of its own."""
    for c in record.get("channels") or []:
        if not (isinstance(c, dict) and c.get("type") in CHANNEL_TYPES
                and isinstance(c.get("value"), str) and c["value"]):
            raise SystemExit(f"a channel is {{type: {'|'.join(CHANNEL_TYPES)}, value}}; not {c!r}")
    for k in record.get("keys") or []:
        try:
            ok = (isinstance(k, dict) and k.get("alg") == "Ed25519" and str(k.get("id", ""))
                  and len(unb64(k.get("public", ""))) == 32)
        except Exception:                                        # noqa: BLE001
            ok = False
        if not ok:
            raise SystemExit(f"an agent key is {{id, alg: Ed25519, public: 32 bytes base64url}}; not {k!r}")


def ots() -> str:
    """The OpenTimestamps client, next to this Python or on the PATH."""
    near = Path(sys.executable).with_name("ots")
    return str(near) if near.exists() else (shutil.which("ots") or "ots")


def anchors(reg: Registry) -> list[dict]:
    f = reg.root / "registry" / "anchors.json"
    return json.loads(f.read_text()) if f.exists() else []


def save_anchors(reg: Registry, items: list[dict]) -> None:
    (reg.root / "registry" / "anchors.json").write_text(json.dumps(items, indent=2) + "\n")


def anchor(reg: Registry) -> str | None:
    """Timestamps the head of the chain in Bitcoin through OpenTimestamps: one proof covers
    every entry up to it. None when the head is already anchored."""
    entries = reg.entries()
    if not entries:
        return None
    head, items = digest(entries[-1]), anchors(reg)
    if any(a["head"] == head for a in items):
        return None
    folder = reg.root / "registry" / "anchors"
    folder.mkdir(exist_ok=True)
    text = folder / f"{len(entries):06d}.txt"
    text.write_text(f"aiagentid.org registry head ({len(entries)} entries): {head}\n")
    subprocess.run([ots(), "stamp", str(text)], check=True, capture_output=True, text=True)
    rel = f"anchors/{text.name}"
    items.append({"entries": len(entries), "head": head, "text": rel, "proof": rel + ".ots",
                  "network": "Bitcoin", "via": "OpenTimestamps", "stamped_at": now(),
                  "status": "pending"})
    save_anchors(reg, items)
    return head


def upgrade(reg: Registry) -> int:
    """Completes the pending proofs whose Bitcoin block has come; how many did."""
    items, done = anchors(reg), 0
    for a in items:
        if a["status"] != "pending":
            continue
        proof = str(reg.root / "registry" / a["proof"])
        subprocess.run([ots(), "upgrade", proof], capture_output=True, text=True)
        info = subprocess.run([ots(), "info", proof], capture_output=True, text=True).stdout
        heights = [int(h) for h in re.findall(r"BitcoinBlockHeaderAttestation\((\d+)\)", info)]
        if heights:
            a.update(status="bitcoin", block=min(heights))
            done += 1
    if done:
        save_anchors(reg, items)
    return done


def set_status(reg: Registry, aiid: str, status: str, reason: str, key) -> dict:
    if status not in STATUSES:
        raise SystemExit(f"status is one of {', '.join(STATUSES)}")
    old = reg.current().get(aiid)
    if old is None:
        raise SystemExit(f"{aiid} is not in the registry")
    if old["status"] == "revoked":
        raise SystemExit(f"{aiid} is revoked; a revoked identity stays revoked")
    record = {**unsigned(old), "status": status, "status_reason": reason,
              "version": old["version"] + 1, "updated_at": now()}
    return reg.append(record, key)


#: What a new version may change; the number, the status and the registration date stay.
MUTABLE = ("name", "kind", "principal", "operator", "scope", "contact", "channels", "keys")


def update(reg: Registry, aiid: str, changes: dict, key) -> dict | None:
    """A new version with the given fields changed (standard §3: version +1 with every
    change). None when nothing differs, so a repeated update adds nothing to the log."""
    old = reg.current().get(aiid)
    if old is None:
        raise SystemExit(f"{aiid} is not in the registry")
    if old["status"] == "revoked":
        raise SystemExit(f"{aiid} is revoked; a revoked identity stays revoked")
    unknown = set(changes) - set(MUTABLE)
    if unknown:
        raise SystemExit(f"an update may change only {', '.join(MUTABLE)}; not {', '.join(sorted(unknown))}")
    new = {**unsigned(old), **changes}
    if all(new.get(f) == old.get(f) for f in MUTABLE):
        return None
    check_new_fields(new)
    new.update(version=old["version"] + 1, updated_at=now(), standard=standard_of(new))
    return reg.append(new, key)


def verify_log(entries: list[dict], keys: dict) -> list[str]:
    problems, prev = [], None
    for i, e in enumerate(entries, 1):
        if e.get("seq") != i:
            problems.append(f"entry {i}: its seq is {e.get('seq')}")
        if e.get("prev") != prev:
            problems.append(f"entry {i} ({e.get('aiid')}): the chain is broken before it")
        problem = check(e, keys)
        if problem:
            problems.append(f"entry {i} ({e.get('aiid')}): {problem}")
        prev = digest(e)
    return problems


# --- the pages -------------------------------------------------------------------------

def esc(v) -> str:
    return html.escape(str(v if v is not None else ""))


#: Changes whenever the stylesheet does, so a browser never shows new pages with old styles.
_CSS = Path(__file__).resolve().parent.parent / "assets" / "aiid.css"
ASSETS_V = hashlib.sha256(_CSS.read_bytes()).hexdigest()[:8] if _CSS.exists() else "1"
_JS = Path(__file__).resolve().parent.parent / "assets" / "verify.js"
JS_V = hashlib.sha256(_JS.read_bytes()).hexdigest()[:8] if _JS.exists() else "1"


def page(title: str, body: str, desc: str = "", depth: int = 0) -> str:
    up = "../" * depth
    body = body.replace("{{up}}", up).replace("{{js}}", f"{up}assets/verify.js?v={JS_V}")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<meta name="description" content="{esc(desc)}">
<meta property="og:title" content="{esc(title)}">
<meta property="og:description" content="{esc(desc)}">
<meta property="og:site_name" content="Agent ID · aiagentid.org">
<meta name="theme-color" content="#1f4fd1">
<link rel="icon" href="{up}assets/mark.svg" type="image/svg+xml">
<link rel="stylesheet" href="{up}assets/aiid.css?v={ASSETS_V}">
</head>
<body>
<header class="top"><a class="brand" href="{up}index.html"><img src="{up}assets/mark.svg" alt="" width="22" height="22">Agent ID</a>
<nav><a href="{up}registry/index.html">Registry</a><a href="{up}verify.html">Verify</a><a href="{up}how.html">How it works</a><a href="{up}spec.html">Standard</a><a href="{up}register.html">Register</a><a href="{up}about.html">About</a></nav></header>
<main>
{body}
</main>
<footer><span>aiagentid.org · open standard and public registry · <a href="{up}spec.html">Standard 1.1</a> · <a href="{up}status.html">what works today</a> · <a href="{up}changes.html">changelog</a></span><span><a href="https://github.com/alexanderlebed/aiagentid-org">source</a> · <a href="mailto:contact@aiagentid.org">contact@aiagentid.org</a></span></footer>
</body>
</html>
"""


def who(p: dict | None) -> str:
    if not p:
        return "—"
    if p.get("disclosed") is False:
        kind = "person" if p.get("type") == "human" else p.get("type", "person")
        return f"A private {esc(kind)} (not disclosed)"
    name = esc(p.get("name", "—"))
    if p.get("url"):
        name = f'<a href="{esc(p["url"])}">{name}</a>'
    return f"{name} <span class=dim>({esc(p.get('type', ''))})</span>"


def items(xs) -> str:
    return "".join(f"<li>{esc(x)}</li>" for x in xs or [])


def anchor_rows(r: dict, items: list[dict]) -> list[tuple[str, str]]:
    """The first Bitcoin anchor covering this version of the record, or the pending one."""
    covering = [a for a in items if a["entries"] >= r["seq"]]
    done = [a for a in covering if a["status"] == "bitcoin"]
    a = (done or covering or [None])[0]
    if a is None:
        return [("Bitcoin", "<span class=dim>to be anchored with the next head of the chain</span>")]
    proof = f'<a href="../{esc(a["proof"])}">proof</a>'
    if a["status"] == "bitcoin":
        return [("Bitcoin", f"anchored in block {a['block']} with the head of {a['entries']} "
                            f"entries · {proof} · OpenTimestamps")]
    return [("Bitcoin", f"stamped {esc(a['stamped_at'][:10])}, waiting for a block · {proof}")]


# --- the derived forms: DID documents and the credential view (standard 1.1 §12) -------------

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58(raw: bytes) -> str:
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def multikey(public_b64url: str) -> str:
    """An Ed25519 public key as a W3C Multikey: base58btc of 0xed01 and the 32 bytes."""
    return "z" + base58(b"\xed\x01" + unb64(public_b64url))


def jwk(public_b64url: str) -> dict:
    """The same key as a JSON Web Key (RFC 8037)."""
    return {"kty": "OKP", "crv": "Ed25519", "x": public_b64url}


def agent_did(aiid: str) -> str:
    return DID_AGENT + number(aiid)


def from_did(did: str) -> str:
    """did:web:aiagentid.org:agent:<14 digits> -> aiid:<14 digits>."""
    if not did.startswith(DID_AGENT):
        raise SystemExit(f"not an Agent ID DID: {did!r}")
    return "aiid:" + number(did[len(DID_AGENT):])


def registry_did_doc(keys: dict) -> dict:
    vms = [{"id": f"{DID}#{k['id']}", "type": "Multikey", "controller": DID,
            "publicKeyMultibase": multikey(k["public"])}
           for k in keys.get("keys", []) if k.get("alg") == "Ed25519"]
    return {"@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": DID,
            "alsoKnownAs": [REGISTRY],
            "verificationMethod": vms,
            "assertionMethod": [v["id"] for v in vms],
            "service": [{"id": DID + "#registry", "type": "AgentIdRegistry",
                         "serviceEndpoint": REGISTRY + "/registry/registry.json"},
                        {"id": DID + "#log", "type": "AgentIdLog",
                         "serviceEndpoint": REGISTRY + "/registry/log.jsonl"},
                        {"id": DID + "#keys", "type": "AgentIdKeySet",
                         "serviceEndpoint": KEYS_URL}]}


def agent_did_doc(r: dict) -> dict:
    did, n = agent_did(r["aiid"]), number(r["aiid"])
    doc = {"@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
           "id": did, "controller": DID,
           "alsoKnownAs": [r["aiid"], f"{REGISTRY}/registry/v1/{n}.html"]}
    if r.get("status") == "active" and r.get("keys"):     # an inactive agent's keys prove nothing
        vms = [{"id": f"{did}#{k['id']}", "type": "Multikey", "controller": did,
                "publicKeyMultibase": multikey(k["public"])} for k in r["keys"]]
        doc.update(verificationMethod=vms, authentication=[v["id"] for v in vms],
                   assertionMethod=[v["id"] for v in vms])
    doc["service"] = [{"id": did + "#record", "type": "AgentIdRecord",
                       "serviceEndpoint": f"{REGISTRY}/registry/v1/{n}.json"},
                      {"id": did + "#credential", "type": "AgentIdCredential",
                       "serviceEndpoint": f"{REGISTRY}/agent/{n}/credential.json"}]
    return doc


def credential(r: dict, record_bytes: bytes) -> dict:
    """The record in the shape of a W3C Verifiable Credential 2.0. It carries no proof of its
    own: its integrity is the registry's signature on the record it pins by digest."""
    n = number(r["aiid"])
    subject = {"id": agent_did(r["aiid"]), "aiid": r["aiid"], "name": r["name"],
               "kind": r["kind"], "status": r["status"], "principal": r["principal"],
               "operator": r.get("operator"), "scope": r["scope"]}
    for f in ("status_reason", "channels", "contact"):
        if r.get(f):
            subject[f] = r[f]
    return {"@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": f"{REGISTRY}/agent/{n}/credential.json",
            "type": ["VerifiableCredential", "AgentIdCredential"],
            "name": f"Agent ID record {r['aiid']}, version {r['version']}",
            "description": "Unsecured view of a signed Agent ID record. Verify the record it "
                           "pins (relatedResource); the record is authoritative.",
            "issuer": {"id": DID, "name": "Agent ID registry (aiagentid.org)"},
            "validFrom": r["registered_at"],
            "credentialSubject": subject,
            "relatedResource": [{
                "id": f"{REGISTRY}/registry/v1/{n}.json",
                "mediaType": "application/json",
                "digestSRI": "sha256-" + base64.b64encode(hashlib.sha256(record_bytes).digest()).decode()}]}


def dump(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"


def record_page(r: dict, stamps: list[dict] | None = None) -> str:
    n = number(r["aiid"])
    s = r["scope"]
    rows = [("Agent ID", f"<code>{esc(r['aiid'])}</code>"), ("Kind", esc(r["kind"])),
            ("Status", f'<span class="st {esc(r["status"])}">{esc(r["status"])}</span>'
             + (f" — {esc(r['status_reason'])}" if r.get("status_reason") else "")),
            ("Principal", who(r["principal"])), ("Operator", who(r.get("operator"))),
            ("Registered", esc(r["registered_at"][:10])),
            ("Version", f"{r['version']} · updated {esc(r['updated_at'][:10])} · "
                        f"standard {esc(r.get('standard', STANDARD).split('/')[-1])}")]
    if r.get("contact"):
        rows.append(("Contact", esc(r["contact"])))
    for c in r.get("channels") or []:
        rows.append((f"Speaks from ({esc(c.get('type'))})", f"<code class=wrap>{esc(c.get('value'))}</code>"))
    for k in r.get("keys") or []:
        rows.append(("Agent key", f"<code class=wrap>{esc(k.get('id'))}: {esc(k.get('public'))}</code>"))
    for a in r.get("anchors") or []:
        rows.append((esc(a.get("network")), f"<code class=wrap>{esc(a.get('tx'))}</code>"))
    rows += anchor_rows(r, stamps or [])
    if r.get("legacy"):
        rows.append(("First record", f'<a href="{esc(r["legacy"])}">February 2026 record</a>'))
    rows.append(("DID", f'<a href="../../agent/{n}/did.json"><code class=wrap>{esc(agent_did(r["aiid"]))}</code></a>'))
    table = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows)
    cols = "".join(f'<div class="col {key}"><h3>{label}</h3><ul>{items(s[key])}</ul></div>'
                   for label, key in (("May", "may"), ("May not", "may_not"))
                   if s.get(key))
    lists = f'<div class=scope>{cols}</div>' if cols else ""
    if s.get("conditions"):
        lists += f"<h3>Conditions</h3><ul>{items(s['conditions'])}</ul>"
    body = f"""<p class=crumb><a href="../index.html">Registry</a> / {esc(r['aiid'])}</p>
<h1>{esc(r['name'])}</h1>
<p class=lead>{esc(s.get('summary', ''))}</p>
<div class=verify data-record="{n}.json">
<button type=button>Verify this record</button><span class=out>Checks the registry's signature, the log and the Bitcoin anchor, in your browser.</span>
</div>
<div class=scroll><table class=rec>{table}</table></div>
<h2>Delegated scope</h2>
{lists}
<h2>Machine-readable</h2>
<ul>
<li><a href="{n}.json">{n}.json</a> — the record, signed by the registry key; entry {r['seq']} of the <a href="../log.jsonl">append-only log</a>. This is the authoritative form.</li>
<li><a href="../../agent/{n}/did.json">DID document</a> — <code class=wrap>{esc(agent_did(r["aiid"]))}</code>, resolvable by any did:web resolver.</li>
<li><a href="../../agent/{n}/credential.json">Credential view</a> — the same record in the shape of a W3C Verifiable Credential 2.0, pinned to the signed record by its SHA-256.</li>
</ul>
<details><summary>Show it in an A2A agent card</summary>
<pre><code>"capabilities": {{
  "extensions": [{{
    "uri": "https://aiagentid.org/ext/a2a/v1",
    "description": "Agent ID: whom this agent acts for, and within what",
    "required": false,
    "params": {{ "aiid": "{esc(r['aiid'])}" }}
  }}]
}}</code></pre></details>
<script src="{{{{js}}}}"></script>"""
    return page(f"{r['name']} — {r['aiid']}", body, s.get("summary", ""), depth=2)


def registry_page(records: list[dict], head: str) -> str:
    rows = "".join(
        f'<tr><td><a href="v1/{number(r["aiid"])}.html"><code>{esc(r["aiid"])}</code></a></td>'
        f'<td><a href="v1/{number(r["aiid"])}.html">{esc(r["name"])}</a></td><td>{esc(r["kind"])}</td>'
        f'<td>{who(r["principal"])}</td><td><span class="st {esc(r["status"])}">{esc(r["status"])}</span></td>'
        f'<td class=nw>{esc(r["registered_at"][:10])}</td></tr>' for r in records)
    body = f"""<h1>Registry</h1>
<p class=lead>{len(records)} agents. Every record is signed by the registry key and chained to the one before it, so no record can be changed or removed without it showing.</p>
<div class=scroll><table class=list><thead><tr><th>Agent ID</th><th>Name</th><th>Kind</th><th>Principal</th><th>Status</th><th>Registered</th></tr></thead><tbody>{rows}</tbody></table></div>
<p class=dim>Head of the chain: <code class=wrap>{esc(head)}</code><br>
Anchored in Bitcoin through OpenTimestamps: <a href="anchors.json">anchors.json</a> · Machine-readable: <a href="registry.json">registry.json</a> · <a href="log.jsonl">log.jsonl</a> · <a href="../.well-known/aiid-registry.json">registry key</a> · <a href="../.well-known/did.json">registry DID</a><br>
The records of February 2026, before signatures: <a href="aiid-00000000000001.html">1</a> · <a href="aiid-00000000000002.html">2</a> · <a href="aiid-00000000000003.html">3</a> · <a href="aiid-00000000000004.html">4</a> · <a href="dar-00000000000001.html">dar 1</a></p>"""
    return page("Agent ID Registry", body, "The public registry of artificial agents: who acts, for whom, within what.", depth=1)


#: Pages served at a second address too: the latest standard is also at its versioned one.
ALIASES = {"spec.html": ["spec-1.1.html"]}


def redirect(to: str) -> str:
    return (f'<!doctype html><meta charset="utf-8"><title>Agent ID</title>'
            f'<link rel="canonical" href="{esc(to)}"><meta http-equiv="refresh" content="0; url={esc(to)}">'
            f'<p><a href="{esc(to)}">{esc(to)}</a></p>\n')


def build(reg: Registry) -> int:
    entries = reg.entries()
    keys = reg.keys()
    problems = verify_log(entries, keys)
    if problems:
        raise SystemExit("the log does not verify:\n  " + "\n  ".join(problems))
    current = sorted(reg.current().values(), key=lambda r: r["aiid"])
    reg.v1.mkdir(parents=True, exist_ok=True)
    stamps = anchors(reg)
    for r in current:
        n = number(r["aiid"])
        text = dump(r)
        (reg.v1 / f"{n}.json").write_text(text)
        (reg.v1 / f"{n}.html").write_text(record_page(r, stamps))
        agent = reg.root / "agent" / n
        agent.mkdir(parents=True, exist_ok=True)
        (agent / "did.json").write_text(dump(agent_did_doc(r)))
        (agent / "credential.json").write_text(dump(credential(r, text.encode())))
        (agent / "index.html").write_text(redirect(f"../../registry/v1/{n}.html"))
    (reg.root / ".well-known" / "did.json").write_text(dump(registry_did_doc(keys)))
    head = digest(entries[-1]) if entries else ""
    index = {"standard": STANDARD, "spec": SPEC, "registry": REGISTRY, "did": DID,
             "count": len(current), "entries": len(entries), "head": head, "keys": KEYS_URL,
             "log": REGISTRY + "/registry/log.jsonl", "anchors": REGISTRY + "/registry/anchors.json",
             "records": [{"aiid": r["aiid"], "did": agent_did(r["aiid"]), "name": r["name"],
                          "kind": r["kind"], "status": r["status"], "registered_at": r["registered_at"],
                          "url": f"{REGISTRY}/registry/v1/{number(r['aiid'])}.json"}
                         for r in current]}
    (reg.root / "registry" / "registry.json").write_text(dump(index))
    (reg.root / "registry" / "index.html").write_text(registry_page(current, head))
    site = reg.root / "site"
    pages = []
    for src in sorted(site.rglob("*.html")):
        # each source: a first line <!-- title | description -->, then the body
        rel = src.relative_to(site)
        first, _, body = src.read_text().partition("\n")
        title, _, desc = first.strip().removeprefix("<!--").removesuffix("-->").partition("|")
        body = body.replace("{{count}}", str(len(current))).replace("{{head}}", esc(head))
        out = page(title.strip(), body, desc.strip(), depth=len(rel.parts) - 1)
        if rel.name == "404.html":   # served at any depth: its links must start at the root
            out = re.sub(r'(href|src)="(?!https?:|mailto:|#|/)', r'\1="/', out)
        for name in [str(rel)] + ALIASES.get(str(rel), []):
            target = reg.root / name
            if target.parent.exists() and any(f.name.lower() == target.name.lower() != f.name
                                              for f in target.parent.iterdir()):
                # on a case-insensitive disk this would overwrite an archived page
                raise SystemExit(f"site/{rel} would collide with another file named like {name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(out)
            if rel.name != "404.html":
                pages.append(name.removesuffix("index.html"))
    urls = ([f"{REGISTRY}/{p}" for p in pages] + [f"{REGISTRY}/registry/index.html"]
            + [f"{REGISTRY}/registry/v1/{number(r['aiid'])}.html" for r in current])
    (reg.root / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + "".join(f"<url><loc>{esc(u)}</loc></url>\n" for u in urls) + "</urlset>\n")
    return len(current)


# --- command line ----------------------------------------------------------------------

def load_target(target: str) -> dict:
    if target.startswith(DID_AGENT):
        target = from_did(target)
    if target.startswith("aiid:"):
        return fetch(f"{REGISTRY}/registry/v1/{number(target)}.json")
    if target.startswith(("http://", "https://")):
        return fetch(target)
    return json.loads(Path(target).read_text())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="aiid", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="check a record's signature")
    v.add_argument("target", help="aiid:NNNNNNNNNNNNNN, did:web:aiagentid.org:agent:NNNNNNNNNNNNNN, a URL or a file")
    vl = sub.add_parser("verify-log", help="replay the registry chain")
    vl.add_argument("--root", help="a local copy of the registry (default: aiagentid.org)")
    kg = sub.add_parser("keygen", help="make a key pair for a self-declared record")
    kg.add_argument("out")
    sg = sub.add_parser("sign", help="sign a self-declared record")
    sg.add_argument("record"), sg.add_argument("--key", required=True), sg.add_argument("--key-id", required=True)
    for name in ("issue", "update", "status", "build", "anchor"):
        p = sub.add_parser(name)
        p.add_argument("--root", default=".")
        if name not in ("build", "anchor"):
            p.add_argument("--key", required=True)
        if name == "issue":
            p.add_argument("spec", help="a JSON file, or - for stdin")
        if name == "update":
            p.add_argument("aiid"), p.add_argument("changes", help="a JSON file, or - for stdin")
        if name == "status":
            p.add_argument("aiid"), p.add_argument("status"), p.add_argument("reason")
    a = ap.parse_args(argv)

    if a.cmd == "verify":
        r = load_target(a.target)
        problem = check(r)
        if problem:
            print(f"✗ {r.get('aiid', a.target)}: {problem}")
            return 1
        by = r["proof"]["key"]
        print(f"✓ {r['aiid']} {r['name']} — {r['status']}\n  signed by {by}")
        print(f"  principal: {r['principal'].get('name') or 'not disclosed'}; "
              f"scope: {r['scope'].get('summary', '')}")
        return 0
    if a.cmd == "verify-log":
        if a.root:
            reg = Registry(a.root)
            entries, keys = reg.entries(), reg.keys()
        else:
            raw = urllib.request.urlopen(REGISTRY + "/registry/log.jsonl", timeout=20).read().decode()
            entries, keys = [json.loads(x) for x in raw.splitlines() if x.strip()], fetch(KEYS_URL)
        problems = verify_log(entries, keys)
        print("\n".join(f"✗ {p}" for p in problems) or
              f"✓ {len(entries)} entries, chain whole, every signature valid; head {digest(entries[-1])}")
        return 1 if problems else 0
    if a.cmd == "keygen":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
        key = Ed25519PrivateKey.generate()
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        print(json.dumps({"id": "1", "alg": "Ed25519", "public": b64(public_raw(key))}))
        return 0
    if a.cmd == "sign":
        r = json.loads(Path(a.record).read_text())
        print(json.dumps(sign(r, private_key(a.key), a.key_id), ensure_ascii=False, indent=2))
        return 0
    reg = Registry(a.root)
    if a.cmd == "issue":
        spec = json.load(sys.stdin if a.spec == "-" else open(a.spec))
        r = issue(reg, spec, private_key(a.key))
        build(reg)
        print(r["aiid"])
        return 0
    if a.cmd == "update":
        changes = json.load(sys.stdin if a.changes == "-" else open(a.changes))
        r = update(reg, a.aiid, changes, private_key(a.key))
        build(reg)
        print(a.aiid, f"version {r['version']}" if r else "unchanged")
        return 0
    if a.cmd == "status":
        r = set_status(reg, a.aiid, a.status, a.reason, private_key(a.key))
        build(reg)
        print(r["aiid"], r["status"])
        return 0
    if a.cmd == "anchor":
        stamped, completed = anchor(reg), upgrade(reg)
        build(reg)
        print(f"stamped {stamped or 'nothing new'}; completed {completed}")
        return 0
    print(build(reg), "records")
    return 0


if __name__ == "__main__":
    sys.exit(main())
