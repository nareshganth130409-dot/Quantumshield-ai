"""Risk scanner and assistant logic (shared knowledge lives in knowledge.json)."""
import json
import logging
import os
import re
from datetime import date
from pathlib import Path

DATA = json.loads((Path(__file__).parent / "knowledge.json").read_text(encoding="utf-8"))
ALGOS = {a["id"]: {**a, "rx": re.compile(a["pattern"])} for a in DATA["algorithms"]}
KB = DATA["knowledge"]
PENALTY = {"vulnerable": 28, "weak": 12, "safe": 0}
log = logging.getLogger("quantumshield")


def clean_ids(ids):
    return [i for i in dict.fromkeys(ids or []) if isinstance(i, str) and i in ALGOS]


def score(ids):
    ids = clean_ids(ids)
    if not ids:
        return None
    return max(0, 100 - sum(PENALTY[ALGOS[i]["status"]] for i in ids))


def grade(s):
    return "Quantum-ready" if s >= 80 else "At risk" if s >= 50 else "Critical"


def checklist(ids):
    items = [ALGOS[i] for i in clean_ids(ids)]
    bad = [a for a in items if a["status"] == "vulnerable"]
    weak = [a for a in items if a["status"] == "weak"]
    s = ["Inventory every place cryptography is used: TLS, VPN, code signing, databases and backups."]
    s += [f"Replace {a['name']}: {a['fix']}." for a in bad]
    s += [f"Fix {a['name']}: {a['fix']}." for a in weak]
    if bad:
        s += ["Deploy hybrid mode (classical plus post-quantum) during the transition.",
              "Protect data that must stay secret for 10 or more years first."]
    s += ["Keep algorithm choices in configuration so they can be swapped later.", "Re-scan after each change."]
    return s


def scan(ids):
    ids = clean_ids(ids)
    sc = score(ids)
    findings = [{"id": i, "name": ALGOS[i]["name"], "status": ALGOS[i]["status"],
                 "why": ALGOS[i]["why"], "fix": ALGOS[i]["fix"]} for i in ids]
    return {"score": sc, "grade": grade(sc) if sc is not None else None,
            "findings": findings, "checklist": checklist(ids) if ids else []}


def report_text(ids):
    ids = clean_ids(ids)
    if not ids:
        return "Select algorithms in the Risk checker to generate a report."
    r = scan(ids)
    lines = [f"[{f['status'].capitalize()}] {f['name']}: {f['why']}" + ("" if f["status"] == "safe" else f"\n    Fix: {f['fix']}.")
             for f in r["findings"]]
    return ("QUANTUMSHIELD AI SECURITY REPORT\n"
            f"Date: {date.today():%d/%m/%Y}\n"
            f"Quantum-readiness score: {r['score']}/100 ({r['grade']})\n\n"
            "FINDINGS\n" + "\n".join(lines) + "\n\nMIGRATION CHECKLIST\n" + "\n".join("[ ] " + s for s in r["checklist"]))


def detect(text):
    t = text.lower()
    return [i for i, a in ALGOS.items() if a["rx"].search(t)]


def kb_answer(text):
    t = text.lower()
    best, top = 0, None
    for e in KB:
        n = sum(1 for w in e["keywords"] if re.search(r"\b" + re.escape(w) + r"\b", t))
        if n > best:
            best, top = n, e
    return top


FALLBACK = ("I do not have an answer for that yet. Try asking about Kyber, Shor’s algorithm, harvest now "
            "decrypt later, hybrid encryption or migration, or list the algorithms you use.")
SYSTEM = ("You are QuantumShield, a cybersecurity assistant that explains post-quantum cryptography to students "
          "and small businesses. Use plain language, keep answers under 150 words, and give concrete next steps. "
          "Stay on topic (cryptography, quantum threats, migration); politely steer other questions back. "
          "Never claim any system is perfectly secure. NIST standards: ML-KEM FIPS 203, ML-DSA FIPS 204, SLH-DSA FIPS 205.")


def llm_answer(message, history, detected):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return None
    try:
        import anthropic
        system = SYSTEM
        if detected:
            system += "\nAlgorithms the user mentioned, with our risk ratings: " + "; ".join(
                f"{ALGOS[i]['name']} = {ALGOS[i]['status']} ({ALGOS[i]['why']})" for i in detected)
        msgs = [m for m in (history or [])[-10:] if isinstance(m, dict) and m.get("role") in ("user", "assistant")
                and isinstance(m.get("content"), str)]
        while msgs and msgs[0]["role"] != "user":
            msgs.pop(0)
        msgs = [{"role": m["role"], "content": m["content"][:2000]} for m in msgs]
        msgs.append({"role": "user", "content": message})
        r = anthropic.Anthropic(api_key=key).messages.create(
            model=os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5"), max_tokens=500, system=system, messages=msgs)
        text = "".join(b.text for b in r.content if b.type == "text").strip()
        return text or None
    except Exception as e:  # network error, bad key, rate limit: fall back to the knowledge base
        log.warning("LLM call failed, using knowledge base: %s", e)
        return None


def chat(message, history=None):
    detected = detect(message)
    text = llm_answer(message, history, detected)
    if text:
        return {"reply": text, "detected": detected, "source": "claude"}
    parts = []
    if detected:
        rows = [f"• {ALGOS[i]['name']} ({ALGOS[i]['status'].capitalize()}): {ALGOS[i]['why']}"
                + ("" if ALGOS[i]["status"] == "safe" else f" Fix: {ALGOS[i]['fix']}.") for i in detected]
        parts.append("Here is what I found in your setup:\n" + "\n".join(rows) +
                     f"\n\nI added these to your Risk checker. Your score is now {score(detected)}/100.")
    top = kb_answer(message)
    if top and not (detected and top["keywords"][0] in ("rsa", "aes", "hash")):
        parts.append(top["answer"])
    return {"reply": "\n\n".join(parts) or FALLBACK, "detected": detected, "source": "knowledge-base"}
