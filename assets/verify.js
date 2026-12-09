// Agent ID — checks a record in the browser (Agent ID Standard 1.1; reads 1.0 records too).
// 1. the Ed25519 signature over the record's canonical JSON (RFC 8785), with the key it names;
// 2. for a registry record: that it is in the append-only log, the chain whole up to the head;
// 3. that the head covering it is the one stamped in Bitcoin (OpenTimestamps);
// 4. for an A2A agent card: that the card's own domain is a channel the record lists.
(function () {
  var REGISTRY = "https://aiagentid.org";
  var DID_AGENT = "did:web:aiagentid.org:agent:";
  var A2A_EXT = "https://aiagentid.org/ext/a2a/v1";

  function canonical(v) {
    if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
    if (v && typeof v === "object")
      return "{" + Object.keys(v).sort().map(function (k) {
        return JSON.stringify(k) + ":" + canonical(v[k]);
      }).join(",") + "}";
    return JSON.stringify(v);
  }
  function unb64(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); });
  }
  function hex(buf) {
    return Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }
  function base(url) {           // the registry's own files are read from this site
    return url.indexOf(REGISTRY + "/") === 0 ? new URL(url.slice(REGISTRY.length), location.origin).href : url;
  }
  async function getText(url) {
    var r = await fetch(base(url), { cache: "no-store" });
    if (!r.ok) throw new Error(url + " answered " + r.status);
    return r.text();
  }
  async function getJSON(url) { return JSON.parse(await getText(url)); }
  function unsigned(record) {
    var body = {};
    Object.keys(record).forEach(function (f) { if (f !== "proof") body[f] = record[f]; });
    return body;
  }
  async function digest(entry) {
    return "sha256:" + hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical(entry))));
  }

  var keyCache = {};
  async function keyFor(keyId) {
    var parts = keyId.split("#");
    if (!keyCache[parts[0]]) keyCache[parts[0]] = getJSON(parts[0]);
    var keys = await keyCache[parts[0]];
    var k = (keys.keys || []).filter(function (x) { return x.id === parts[1] && x.alg === "Ed25519"; })[0];
    if (!k) throw new Error("no key " + parts[1] + " at " + parts[0]);
    return crypto.subtle.importKey("raw", unb64(k.public), { name: "Ed25519" }, false, ["verify"]);
  }
  // Resolves to the record when its signature holds; throws saying what is wrong.
  async function verify(record) {
    var proof = record.proof || {};
    if (proof.alg !== "Ed25519" || !proof.key || !proof.value)
      throw new Error("the record carries no Ed25519 proof");
    if (!(window.crypto && crypto.subtle))
      throw new Error("this browser cannot check signatures here; use the command line on the Verify page");
    var pub;
    try { pub = await keyFor(proof.key); }
    catch (e) {
      if (/Ed25519|Algorithm|NotSupported/i.test(e.name + e.message))
        throw new Error("this browser has no Ed25519 yet; update it, or use the command line on the Verify page");
      throw e;
    }
    var ok = await crypto.subtle.verify({ name: "Ed25519" }, pub, unb64(proof.value),
                                        new TextEncoder().encode(canonical(unsigned(record))));
    if (!ok) throw new Error("the signature does not match: the record was changed after signing");
    return record;
  }

  // Replays the registry log: every signature, every link; then finds the record in it and
  // the Bitcoin anchor that covers it. Resolves to a sentence; throws when something is wrong.
  async function inLog(record) {
    var lines = (await getText(REGISTRY + "/registry/log.jsonl")).split("\n").filter(Boolean);
    var entries = lines.map(function (l) { return JSON.parse(l); });
    var prev = null, heads = [];
    for (var i = 0; i < entries.length; i++) {
      var e = entries[i];
      if (e.seq !== i + 1) throw new Error("the log is out of order at entry " + (i + 1));
      if (e.prev !== prev) throw new Error("the log's chain is broken before entry " + (i + 1));
      await verify(e);
      prev = await digest(e);
      heads.push(prev);
    }
    var mine = entries[record.seq - 1];
    if (!mine || canonical(mine) !== canonical(record))
      throw new Error("this version of the record is not entry " + record.seq + " of the registry log");
    var anchors = [];
    try { anchors = await getJSON(REGISTRY + "/registry/anchors.json"); } catch (e) { /* none yet */ }
    var cover = anchors.filter(function (a) { return a.entries >= record.seq; });
    var done = cover.filter(function (a) { return a.status === "bitcoin"; })[0];
    var a = done || cover[0];
    var text = "In the log: entry " + record.seq + " of " + entries.length + ", chain whole, " +
               entries.length + " signatures checked.";
    if (!a) return text + " Not yet stamped in Bitcoin: the next head will be.";
    if (heads[a.entries - 1] !== a.head)
      throw new Error("the head stamped in Bitcoin (" + a.head + ") is not the head of the log at " +
                      a.entries + " entries: the log was rewritten");
    return text + (a.status === "bitcoin"
      ? " Its head of " + a.entries + " entries is anchored in Bitcoin block " + a.block + "."
      : " Its head of " + a.entries + " entries is stamped and waits for a Bitcoin block.");
  }

  function hostOf(url) { try { return new URL(url).hostname.toLowerCase(); } catch (e) { return ""; } }
  // standard 1.1 §11: is the place the agent spoke from one its record lists?
  function listsHost(record, host) {
    return (record.channels || []).some(function (c) {
      var v = String(c.value || "").toLowerCase();
      if (c.type === "domain") return host === v || host.slice(-(v.length + 1)) === "." + v;
      if (c.type === "url" || c.type === "a2a" || c.type === "mcp") return hostOf(v) === host;
      if (c.type === "email") return v.split("@")[1] === host;
      return false;
    });
  }
  // An A2A agent card names its Agent ID in the extension https://aiagentid.org/ext/a2a/v1.
  function fromCard(card) {
    var exts = ((card.capabilities || {}).extensions) || [];
    var ext = exts.filter(function (x) { return x && x.uri === A2A_EXT; })[0];
    return (ext && ext.params && ext.params.aiid) || card.agent_id;   // agent_id: standard 1.0 §10
  }

  async function load(target) {
    target = target.trim();
    var from = null, json;
    if (target.indexOf(DID_AGENT) === 0) target = "aiid:" + target.slice(DID_AGENT.length);
    if (/^https?:\/\//.test(target)) { json = await getJSON(target); from = target; }
    else if (target.charAt(0) === "{") json = JSON.parse(target);
    else {
      // an Agent ID anywhere in the text: a bare number, aiid:…, or a pasted e-mail header
      var m = target.match(/aiid:(\d{14})/) || target.match(/^(\d{14})$/);
      if (m) return { record: await getJSON(REGISTRY + "/registry/v1/" + m[1] + ".json") };
      // a domain: its self-declared record (standard §9), else its A2A agent card
      if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(target)) {
        try { json = await getJSON("https://" + target + "/.well-known/aiid.json"); }
        catch (e) {
          from = "https://" + target + "/.well-known/agent-card.json";
          json = await getJSON(from);
        }
      } else throw new Error("give an Agent ID, a DID, a record URL, a domain, an agent card or a record itself");
    }
    if (json && json.proof) return { record: json };
    if (json && json.credentialSubject && json.credentialSubject.aiid)        // the credential view
      return { record: await getJSON(REGISTRY + "/registry/v1/" + json.credentialSubject.aiid.slice(5) + ".json") };
    if (json && json.id && String(json.id).indexOf(DID_AGENT) === 0)          // a DID document
      return { record: await getJSON(REGISTRY + "/registry/v1/" + json.id.slice(DID_AGENT.length) + ".json") };
    var aiid = json && fromCard(json);
    if (aiid) {
      var mm = String(aiid).match(/^aiid:(\d{14})$/);
      if (!mm) throw new Error("the agent card names " + aiid + ", which is not an Agent ID");
      return { record: await getJSON(REGISTRY + "/registry/v1/" + mm[1] + ".json"), card: from || "pasted card" };
    }
    throw new Error("found no Agent ID record there");
  }
  window.AgentID = { verify: verify, load: load, canonical: canonical, inLog: inLog };

  function line(out, cls, text) {
    var p = document.createElement("div");
    p.className = "out " + cls;
    p.textContent = text;
    out.appendChild(p);
    return p;
  }
  function start(out) { out.className = "out"; out.textContent = ""; return line(out, "", "Checking…"); }
  function done(el, ok, text) { el.className = "out " + (ok ? "ok" : "bad"); el.textContent = (ok ? "✓ " : "✗ ") + text; }
  // a valid signature on a suspended or revoked agent is still a warning (standard §6)
  function standing(out, r) {
    if (r.status === "active") return;
    line(out, "warn", "! This agent is " + r.status + (r.status_reason ? " (" + r.status_reason + ")" : "") +
                      ": nothing it does now is within its declared scope.");
  }
  async function more(out, r, card) {
    if (card) {
      var host = hostOf(card);
      if (!host) line(out, "warn", "! A pasted card cannot show where it came from: give its URL to check the domain.");
      else if (listsHost(r, host)) line(out, "ok", "✓ The card's domain, " + host + ", is a channel this record lists.");
      else line(out, "warn", "! The record does not list " + host + " among the places this agent speaks from: the card names this Agent ID, but nothing ties the two.");
    }
    if (!/^aiid:\d{14}$/.test(r.aiid || "") || (r.proof || {}).key.indexOf(REGISTRY + "/") !== 0) return;
    var el = line(out, "", "Replaying the registry log…");
    try { done(el, true, await inLog(r)); } catch (e) { done(el, false, e.message); }
  }

  document.querySelectorAll(".verify[data-record]").forEach(function (box) {
    var out = box.querySelector(".out");
    box.querySelector("button").addEventListener("click", async function () {
      var el = start(out);
      try {
        var r = await verify(await getJSON(new URL(box.getAttribute("data-record"), location.href).href));
        done(el, true, "Signed by the registry key. Status: " + r.status + ", version " + r.version + ".");
        standing(out, r);
        await more(out, r);
      } catch (e) { done(el, false, e.message); }
    });
  });
  var form = document.getElementById("check");
  if (form) form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var out = document.getElementById("result");
    var el = start(out);
    try {
      var got = await load(form.target_.value);
      var r = await verify(got.record);
      var p = r.principal || {};
      done(el, true, (r.aiid || "self-declared") + " · " + r.name + " · " + r.status + " — acts for " +
          (p.disclosed === false ? "a private " + (p.type === "organization" ? "organization" : "person") + " (not disclosed)" : (p.name || "?")) +
          ". Scope: " + ((r.scope || {}).summary || "") + " Signed by " + r.proof.key);
      standing(out, r);
      await more(out, r, got.card);
    } catch (e) { done(el, false, e.message); }
  });
})();
