#!/usr/bin/env python3
"""ZEQ Recovery Runtime, version 0 (8 Dec 2026).

Brings a ZEQ back to life from its /export file, on any computer, without our server, on a
model of the owner's choice: a local one with the Wi-Fi off, or another provider's API.
The first test from section X of the Declaration of the Human Right to Sovereign Digital
Intelligence: "Independence from ZEQ — restoration without access to the company's servers".

    python3 zeq-recover.py EXPORT.json                         # local model through Ollama
    python3 zeq-recover.py EXPORT.json --model ollama:qwen2.5:3b
    python3 zeq-recover.py EXPORT.json --model anthropic:claude-sonnet-5-5   # ANTHROPIC_API_KEY
    python3 zeq-recover.py EXPORT.json --model openai:gpt-5.5                 # OPENAI_API_KEY
    python3 zeq-recover.py EXPORT.json --check                 # only verify the file
    python3 zeq-recover.py OLD.json --unsigned                 # a file it cannot prove (your risk)

Exit codes: 0 proven and restored, 2 changed after export, 3 forged (not ZEQ's signature),
4 authenticity not proven (no signature, an old file, or no openssl) and no --unsigned.

What it restores: who it is (its character), what it knows (memory, without what was
corrected or forgotten), what it carries (errands with their notes, promises, the calendar,
scheduled tasks) and the recent conversation.

Its hands (8 Dec 2026, the same evening): it reminds on its own — the schedule, promises
falling due, meetings ahead, overdue matters — in the terminal and as a notification of this
computer, while it runs (--remind runs only that, in the background). It sends a letter it
drafted only after the owner types «yes», from the owner's own mailbox: that is the fresh
permission the Declaration asks for (ZEQ_SMTP_HOST, ZEQ_SMTP_USER, ZEQ_SMTP_PASSWORD, and
ZEQ_SMTP_PORT if not 465). Phone calls need a phone service: they come back when the file is
brought back into ZEQ (Control → Bring back from a file). What it did is kept beside the file
in EXPORT.journal.jsonl. Only the Python standard library is used: nothing to install.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import smtplib
import ssl
import subprocess
import sys
import threading
import time as clock
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

FORMATS = {"odis-0.1", "odis-0.2"}
SAFE_INT = 2 ** 53 - 1


def _number(x) -> str:
    """Must match larzeq_agents.export._number: a number as ECMAScript writes it (RFC 8785)."""
    if isinstance(x, int):
        if abs(x) > SAFE_INT:
            raise ValueError("an integer past 2^53 - 1 has no exact JSON number")
        return str(x)
    if x != x or x in (float("inf"), float("-inf")):
        raise ValueError("NaN and infinities have no JSON form")
    if x == 0:
        return "0"
    sign, r = ("-", repr(-x)) if x < 0 else ("", repr(x))
    mantissa, _, exp = r.partition("e")
    whole, _, frac = mantissa.partition(".")
    raw = whole + frac
    digits = raw.lstrip("0")
    n = len(whole) + int(exp or 0) - (len(raw) - len(digits))
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * -n + digits
    else:
        e = n - 1
        out = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


def canonical(value) -> str:
    """Must match larzeq_agents.export.canonical: RFC 8785 (JSON Canonicalization Scheme)."""
    if value is None or isinstance(value, bool):
        return "null" if value is None else ("true" if value else "false")
    if isinstance(value, (int, float)):
        return _number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical(value[k])
                              for k in keys) + "}"
    raise TypeError(f"{type(value).__name__} has no JSON form")


def written(value, fmt) -> bytes:
    """odis-0.1 was written as Python's json.dumps with sorted keys; odis-0.2 is RFC 8785."""
    if fmt == "odis-0.1":
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return canonical(value).encode()


def digest(section, fmt="odis-0.2") -> str:
    """Must match larzeq_agents.export.digest byte for byte."""
    return hashlib.sha256(written(section, fmt)).hexdigest()


def verify(data: dict) -> list[str]:
    """The sections whose hash does not match: an empty list means the file is intact."""
    if data.get("format") not in FORMATS:
        return [f"format {data.get('format')!r} is not one this runtime reads"]
    sums = data.get("sha256") or {}
    bad = [name for name, h in sums.items()
           if name not in data or digest(data[name], data["format"]) != h]
    missing = [name for name in ("agent", "memories") if name not in sums]
    return bad + [f"{name} (no hash)" for name in missing]


#: ZEQ's public key for exports (Ed25519, raw, base64): the one a genuine ZEQ file is signed by.
#: Also in docs/odis/zeq-export-key.txt. A file signed by any other key is not from ZEQ.
ZEQ_KEYS = {"U8cDawmWFlIYb5OIPRp0/mKMaZ1bSHzBhCnPQMYxWHU="}   # made 8 Dec 2026 on larzeq-1


def manifest(data: dict) -> bytes:
    """Must match larzeq_agents.export.manifest byte for byte."""
    return written({"format": data["format"], "sha256": data["sha256"]}, data["format"])


def ed25519_ok(public_b64: str, sig_b64: str, message: bytes) -> bool | None:
    """True or False, or None when this computer has nothing to check Ed25519 with."""
    import base64
    public, sig = base64.b64decode(public_b64), base64.b64decode(sig_b64)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(sig, message)
            return True
        except InvalidSignature:
            return False
    except ImportError:
        pass
    import shutil
    import subprocess
    import tempfile
    if not shutil.which("openssl"):
        return None
    der = bytes.fromhex("302a300506032b6570032100") + public   # SubjectPublicKeyInfo for Ed25519
    with tempfile.TemporaryDirectory() as d:
        paths = {n: os.path.join(d, n) for n in ("key.der", "sig", "msg")}
        for n, b in (("key.der", der), ("sig", sig), ("msg", message)):
            with open(paths[n], "wb") as f:
                f.write(b)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey",
                            paths["key.der"], "-rawin", "-in", paths["msg"], "-sigfile", paths["sig"]],
                           capture_output=True)
        out = (r.stdout + r.stderr).decode(errors="replace")
        if "Signature Verified Successfully" in out:
            return True
        return False if r.returncode == 1 and "Failure" in out else None


def authenticity(data: dict) -> str:
    """Who made the file: ZEQ, someone else, or unknown. Integrity is verify()'s job."""
    s = data.get("signature")
    if not s:
        return "Подписи ZEQ нет: файл цел, но кем он выдан, проверить нельзя."
    if s.get("public_key") not in ZEQ_KEYS:
        return "ВНИМАНИЕ: файл подписан не ключом ZEQ — он не от ZEQ."
    ok = ed25519_ok(s["public_key"], s["sig"], manifest(data))
    if ok is None:
        return "Подпись ZEQ есть, но на этом компьютере нечем её проверить (нужен openssl)."
    return "Подпись ZEQ верна: файл выдан ZEQ и не изменён." if ok else \
        "ВНИМАНИЕ: подпись ZEQ не сходится — файл подделан."


def upgrade(data: dict) -> dict:
    """Files people saved before odis-0.1 (before 8 Dec 2026) still restore, only unsigned:
    the chat's /export (sections, no header) and the app's (the cabinet's raw tables)."""
    if data.get("format") or "memories" in data:
        return data
    t = data.get("tables") or {}
    heard = {r.get("message_id"): r.get("text") for r in t.get("transcript", [])}
    agent = data.get("agent")
    return {
        "exported_at": data.get("exported_at"),
        "agent": agent if isinstance(agent, dict) else {"slug": agent, "name": "", "character": ""},
        "memories": t.get("memory", []),
        "messages": [{**m, "heard": heard.get(m.get("id"))} for m in t.get("message", [])],
        "tasks": t.get("task", []), "calls": t.get("call_request", []),
        "letters": t.get("mail_draft", []), "promises": t.get("promise", []),
        "calendar": t.get("event", []), "errands": t.get("errand", []),
        "errand_notes": t.get("errand_note", []), "tables": t,
    }


def when(value) -> str:
    return (value or "")[:16].replace("T", " ")


def current_memories(data: dict) -> list[dict]:
    return [m for m in data.get("memories", [])
            if not m.get("superseded_by") and not m.get("retracted_at")]


def open_errands(data: dict) -> list[dict]:
    notes: dict[int, list] = {}
    for n in data.get("errand_notes", []):
        notes.setdefault(n["errand_id"], []).append(n)
    out = []
    for e in data.get("errands", []):
        if e.get("state") in ("done", "dropped") or e.get("closed_at"):
            continue
        out.append({**e, "notes": notes.get(e["id"], [])})
    return out


def upcoming(data: dict, now: datetime) -> list[dict]:
    today = now.isoformat()[:10]
    return [e for e in data.get("calendar", [])
            if not e.get("cancelled_at") and (e.get("starts_at") or "")[:10] >= today]


def open_promises(data: dict) -> list[dict]:
    return [p for p in data.get("promises", []) if p.get("state") not in ("kept", "done", "dropped",
                                                                           "broken", "cancelled")]


def active_tasks(data: dict) -> list[dict]:
    return [t for t in data.get("tasks", []) if t.get("state") in ("active", "pending", "open")]


def summary(data: dict, now: datetime) -> str:
    return (f"{len(current_memories(data))} фактов памяти · {len(open_errands(data))} открытых дел · "
            f"{len(open_promises(data))} обещаний · {len(upcoming(data, now))} встреч впереди · "
            f"{len(data.get('messages', []))} сообщений переписки")


def context(data: dict, now: datetime, small: bool) -> str:
    """The system prompt: who it is, what it knows, what it carries. A small local model gets
    a shorter character and fewer messages so it all fits in its window."""
    agent = data.get("agent", {})
    character = agent.get("character", "")
    if small and len(character) > 1500:
        character = character[:1500] + "…"
    lines = [
        f"Ты — {agent.get('name') or 'ZEQ'}, персональный цифровой интеллект своего владельца.",
        "Тебя только что восстановили из его файла экспорта на его собственном компьютере, без "
        "серверов ZEQ и на другой модели. Твоя память, дела и обещания — ниже; это всё, что ты "
        "знаешь. Ничего не выдумывай сверх этого; если чего-то нет — так и скажи.",
        "С тобой говорит владелец. Его «я», «мне», «обо мне» — это он сам, человек; факты в "
        "разделе «Что ты помнишь о владельце» — о нём, не о тебе. Отвечай ему на «ты», коротко.",
        "Звонить и нажимать на сайтах ты сейчас не можешь: это вернётся, когда владелец вернёт "
        "тебя в ZEQ. Письмо ты можешь отправить, но только с его «да» и с его почты: если он "
        "просит письмо, напиши его так, строками: «=== ПИСЬМО ===», «Кому: адрес», «Тема: …», "
        "текст, «=== КОНЕЦ ===» — программа сама спросит у него разрешение. Напоминаешь ты сам, "
        "по расписанию ниже.",
        f"Сейчас: {now:%Y-%m-%d %H:%M} UTC.",
        "", "## Характер и правила (как в ZEQ)", character or "(не записан)",
        "", "## Что ты помнишь о владельце",
    ]
    lines += [f"- {m['content']}" for m in current_memories(data)]
    lines += ["", "## Открытые дела"]
    for e in open_errands(data):
        lines.append(f"- [{e['id']}] {e['title']} — цель: {e.get('goal') or '—'}; готово, когда: "
                     f"{e.get('done_when')}; срок: {e.get('due_on') or '—'}; состояние: {e['state']}")
        for n in e["notes"][-3:]:
            lines.append(f"    · {when(n['at'])}: {n['text']}")
    lines += ["", "## Обещания"]
    lines += [f"- {p.get('who') or p.get('whose')} → {p.get('to_whom') or '—'}: {p['what']} "
              f"(до {when(p.get('due_at')) or '—'})" for p in open_promises(data)]
    lines += ["", "## Встречи впереди"]
    lines += [f"- {when(e['starts_at'])} {e['title']} {e.get('place') or ''}".rstrip()
              for e in upcoming(data, now)]
    lines += ["", "## Поручения по расписанию"]
    lines += [f"- {t['instruction']} (следующий раз: {when(t.get('next_run_at')) or '—'})"
              for t in active_tasks(data)]
    recent = [m for m in data.get("messages", []) if (m.get("heard") or m.get("body"))]
    lines += ["", "## Последние сообщения"]
    for m in recent[-(12 if small else 40):]:
        who = "Владелец" if m["direction"] == "in" else "Ты"
        lines.append(f"{who} ({when(m['created_at'])}): {(m.get('heard') or m['body'])[:400]}")
    return "\n".join(lines)


# --- its hands: reminders on its own, letters on the owner's «yes» ----------------------------

def parse(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


def journal(path: str | None, what: str, **details) -> None:
    """What it did, beside the file: the owner sees every reminder and every letter."""
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                "what": what, **details}, ensure_ascii=False) + "\n")


def notify(title: str, text: str) -> None:
    """A notification of this computer, where there is one (macOS, Linux); the terminal always."""
    try:
        if sys.platform == "darwin" and shutil.which("osascript"):
            subprocess.run(["osascript", "-e", f"display notification {json.dumps(text)} "
                            f"with title {json.dumps(title)}"], timeout=5, capture_output=True)
        elif shutil.which("notify-send"):
            subprocess.run(["notify-send", title, text], timeout=5, capture_output=True)
    except (OSError, subprocess.SubprocessError):
        pass


def _next(t: dict, after: datetime) -> datetime | None:
    """The next run of a scheduled task after this one."""
    at = parse(t.get("next_run_at"))
    if at is None or t.get("repeat") == "once":
        return None
    step = {"daily": timedelta(days=1), "weekly": timedelta(days=1),
            "every": timedelta(minutes=t.get("every_minutes") or 60)}.get(t.get("repeat"))
    if step is None:
        return None
    days = set(t.get("weekdays") or []) if t.get("repeat") == "weekly" else None
    while at <= after or (days and at.isoweekday() not in days):
        at += step
    return at


def due(data: dict, now: datetime, said: set) -> list[str]:
    """What it should say on its own now. Each thing once (said remembers)."""
    out = []
    for t in active_tasks(data):
        at = parse(t.get("next_run_at"))
        if at and at <= now:
            key = ("task", t.get("id"), at.isoformat())
            if key not in said:
                said.add(key)
                out.append(f"По расписанию: {t['instruction']}")
            nxt = _next(t, now)
            t["next_run_at"] = nxt.isoformat() if nxt else None
            if nxt is None:
                t["state"] = "done"
    for p in open_promises(data):
        at = parse(p.get("due_at"))
        key = ("promise", p.get("id"))
        if at and at - timedelta(hours=24) <= now and key not in said:
            said.add(key)
            late = " (срок прошёл)" if at < now else ""
            out.append(f"Обещание до {when(p.get('due_at'))}{late}: {p.get('who') or ''} → "
                       f"{p.get('to_whom') or '—'}: {p['what']}")
    for e in data.get("calendar", []):
        at = parse(e.get("starts_at"))
        key = ("event", e.get("id"))
        if at and not e.get("cancelled_at") and now <= at <= now + timedelta(hours=2) \
                and key not in said:
            said.add(key)
            out.append(f"Скоро встреча: {when(e.get('starts_at'))} {e['title']} {e.get('place') or ''}".rstrip())
    today = now.date().isoformat()
    for e in open_errands(data):
        key = ("errand", e.get("id"))
        if e.get("due_on") and e["due_on"] <= today and key not in said:
            said.add(key)
            out.append(f"Дело к сроку {e['due_on']}: {e['title']}")
    return out


def reminder(data: dict, name: str, log: str | None, said: set, every: int = 30,
             stop: threading.Event | None = None) -> None:
    """The loop that reminds on its own while the program runs."""
    while not (stop and stop.is_set()):
        for line in due(data, datetime.now(timezone.utc), said):
            print(f"\n⏰ {name}: {line}\n> ", end="", flush=True)
            notify(name, line)
            journal(log, "reminded", text=line)
        clock.sleep(every)


LETTER = re.compile(r"=== ?(?:ПИСЬМО|LETTER) ?===\s*(.*?)\s*=== ?(?:КОНЕЦ|END) ?===", re.S)


def letter_in(answer: str) -> dict | None:
    """The letter the model drafted, if it drafted one: {to, subject, body}."""
    m = LETTER.search(answer or "")
    if not m:
        return None
    lines = m.group(1).strip().splitlines()
    head, body = {}, []
    for i, line in enumerate(lines):
        k, _, v = line.partition(":")
        if k.strip().lower() in ("кому", "to") and "to" not in head:
            head["to"] = v.strip()
        elif k.strip().lower() in ("тема", "subject") and "subject" not in head:
            head["subject"] = v.strip()
        else:
            body = lines[i:]
            break
    if not head.get("to") or "@" not in head["to"]:
        return None
    return {"to": head["to"], "subject": head.get("subject") or "", "body": "\n".join(body).strip()}


def send(letter: dict) -> str:
    """Sends from the owner's own mailbox. The settings are his, in the environment, never kept."""
    host, user, password = (os.environ.get(k) for k in ("ZEQ_SMTP_HOST", "ZEQ_SMTP_USER",
                                                         "ZEQ_SMTP_PASSWORD"))
    if not (host and user and password):
        return ("Не отправлено: почта владельца не подключена. Задайте ZEQ_SMTP_HOST, ZEQ_SMTP_USER "
                "и ZEQ_SMTP_PASSWORD (пароль приложения) и запустите снова.")
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = os.environ.get("ZEQ_SMTP_FROM") or user, letter["to"], letter["subject"]
    msg.set_content(letter["body"])
    port = int(os.environ.get("ZEQ_SMTP_PORT") or 465)
    context = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(host, port, context=context, timeout=30) as s:
            s.login(user, password)
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=30) as s:
            s.starttls(context=context)
            s.login(user, password)
            s.send_message(msg)
    return f"Отправлено: {letter['to']} — «{letter['subject']}»."


def post(url: str, body: dict, headers: dict, timeout: int = 300) -> dict:
    req = urllib.request.Request(url, json.dumps(body).encode(),
                                 {"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def ask(model: str, system: str, history: list[dict]) -> str:
    provider, _, name = model.partition(":")
    if provider == "ollama":
        host = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
        r = post(f"{host}/api/chat", {"model": name, "stream": False,
                                      "options": {"num_ctx": 16384, "temperature": 0.3},
                                      "messages": [{"role": "system", "content": system}, *history]}, {})
        return r["message"]["content"]
    if provider == "anthropic":
        r = post("https://api.anthropic.com/v1/messages",
                 {"model": name, "max_tokens": 1500, "system": system, "messages": history},
                 {"x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01"})
        return "".join(b.get("text", "") for b in r["content"])
    if provider == "openai":
        r = post("https://api.openai.com/v1/chat/completions",
                 {"model": name, "messages": [{"role": "system", "content": system}, *history]},
                 {"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"})
        return r["choices"][0]["message"]["content"]
    raise SystemExit(f"unknown provider {provider!r}: use ollama:, anthropic: or openai:")


def show(data: dict, what: str, now: datetime) -> str:
    """The plain views, straight from the file: they need no model at all."""
    if what == "/memory":
        return "\n".join(f"- {m['content']}" for m in current_memories(data)) or "(пусто)"
    if what == "/errands":
        out = []
        for e in open_errands(data):
            out.append(f"[{e['id']}] {e['title']} — {e['state']}, срок {e.get('due_on') or '—'}")
            out += [f"    · {when(n['at'])}: {n['text']}" for n in e["notes"][-2:]]
        return "\n".join(out) or "(открытых дел нет)"
    if what == "/calendar":
        return "\n".join(f"- {when(e['starts_at'])} {e['title']}" for e in upcoming(data, now)) \
            or "(встреч впереди нет)"
    if what == "/promises":
        return "\n".join(f"- {p['what']} → {p.get('to_whom') or '—'}" for p in open_promises(data)) \
            or "(открытых обещаний нет)"
    if what == "/verify":
        bad = verify(data)
        return "Файл цел: все разделы совпадают с подписью." if not bad else "НЕ СОВПАДАЕТ: " + ", ".join(bad)
    return "Команды: /memory /errands /calendar /promises /verify /quit"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Restore a ZEQ from its export, without ZEQ's servers.")
    ap.add_argument("export")
    ap.add_argument("--model", default="ollama:qwen2.5:3b")
    ap.add_argument("--check", action="store_true", help="only verify the file and say what is in it")
    ap.add_argument("--unsigned", action="store_true",
                    help="restore a file whose ZEQ signature cannot be checked (old, unsigned or no openssl)"
                         " — at your own risk: anyone could have written it")
    ap.add_argument("--ask", help="ask one question and exit (for scripts and recordings)")
    ap.add_argument("--remind", action="store_true",
                    help="only remind on its own (schedule, promises, meetings, matters), no chat")
    args = ap.parse_args(argv)
    with open(args.export, encoding="utf-8") as f:
        data = json.load(f)
    now = datetime.now(timezone.utc)
    signed = bool(data.get("format"))
    data = upgrade(data)
    name = data.get("agent", {}).get("name") or "ZEQ"
    print(f"ZEQ Recovery Runtime v0 · формат {data.get('format') or 'до odis (без подписей)'} · "
          f"экспорт от {when(data.get('exported_at'))}")
    if signed:
        bad = verify(data)
        if bad:
            print("Файл повреждён или изменён: " + ", ".join(bad))
            return 2
        print(f"Файл цел (SHA-256 всех {len(data['sha256'])} разделов совпадает).")
        said = authenticity(data)
        print(said)
        if said.startswith("ВНИМАНИЕ"):
            return 3
        proven = said.startswith("Подпись ZEQ верна")
    else:
        print("Старый файл: подписей в нём нет, целостность проверить нельзя; характера в нём нет. "
              "Свежий полный файл — в ZEQ: Control → Export everything.")
        proven = False
    if not proven:
        # a forger can drop the signature (and the header) and pose as an old file: nothing
        # unproven is restored unless the owner says so himself (audit, 9 Dec 2026)
        if not args.unsigned:
            print("Подлинность не доказана, поэтому восстановление остановлено. Если вы уверены, что "
                  "это ваш файл, запустите ещё раз с --unsigned.")
            return 4
        print("НЕ ПРОВЕРЕН: восстанавливаю по вашему решению (--unsigned); кто написал файл, неизвестно.")
    print(f"{name}: {summary(data, now)}")
    if args.check:
        return 0
    log = args.export + ".journal.jsonl"
    said: set = set()
    if args.remind:
        print(f"{name} напоминает сам; остановить — Ctrl+C. Журнал: {log}\n")
        try:
            reminder(data, name, log, said)
        except KeyboardInterrupt:
            return 0
    if not args.ask:
        threading.Thread(target=reminder, args=(data, name, log, said), daemon=True).start()
    small = args.model.startswith("ollama:")
    system = context(data, now, small)
    print(f"Модель: {args.model} · серверы ZEQ не используются.\n")
    history: list[dict] = []
    questions = [args.ask] if args.ask else None
    while True:
        if questions is not None:
            if not questions:
                return 0
            q = questions.pop(0)
            print(f"> {q}")
        else:
            try:
                q = input("> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
        if not q:
            continue
        if q in ("/quit", "/exit"):
            return 0
        if q.startswith("/"):
            print(show(data, q, now) + "\n")
            continue
        history.append({"role": "user", "content": q})
        try:
            answer = ask(args.model, system, history[-12:])
        except (urllib.error.URLError, KeyError, TimeoutError) as e:
            history.pop()
            print(f"(модель недоступна: {e})\n")
            continue
        history.append({"role": "assistant", "content": answer})
        print(f"{name}: {answer}\n")
        letter = letter_in(answer)
        if letter and questions is None:
            try:
                yes = input(f"Отправить письмо {letter['to']} с вашей почты? (да/нет) ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                yes = ""
            if yes in ("да", "yes", "y", "д"):
                try:
                    said_now = send(letter)
                except (OSError, smtplib.SMTPException) as e:
                    said_now = f"Не отправлено: {e}"
                journal(log, "letter", to=letter["to"], subject=letter["subject"], result=said_now)
            else:
                said_now = "Не отправляю: нужно ваше «да»."
            print(said_now + "\n")
            history.append({"role": "user", "content": f"(программа: {said_now})"})


if __name__ == "__main__":
    sys.exit(main())
