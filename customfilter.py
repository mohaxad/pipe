"""
title: PII / DLP Guard Filter
author: anas
date: 2025-09-15
version: 1.0
license: MIT
description: Blocks or redacts prompts that contain PII or sensitive org data. Uses regex + a tiny local model via Ollama (gemma3:4b).
requirements: httpx
"""

from typing import List, Optional
from pydantic import BaseModel
import os, re, json, time, asyncio
import httpx

OLLAMA_URL  = os.getenv("OLLAMA_URL", "http://10.0.0.95:11434")
CLASS_MODEL = os.getenv("CLASS_MODEL", "gemma3:4b")
PII_THRESHOLD = float(os.getenv("PII_THRESHOLD", "0.55"))  # final risk threshold
MODE = os.getenv("DLP_MODE", "redact")  # "block" or "redact"
AUDIT = os.getenv("DLP_AUDIT", "/app/backend/data/dlp_audit.log")

# --- Fast regex / keywords ---
PATTERNS = [
    (re.compile(r"\bSA\d{22}\b"), "SA**********************"),             # KSA IBAN
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "****-****-****-****"),        # card-like
    (re.compile(r"\b05\d{8}\b"), "05********"),                            # KSA mobile
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "***@***"),
    (re.compile(r"(?i)\b(api[_-]?key|secret|password|token)\b[:=]\s*[\w\-\.]{8,}"), r"\1=***"),
    (re.compile(r"\b\d{10}\b"), "**********"),                             # nat. ID-like (tune)
]
KEYWORDS = [
    "confidential","internal only","do not distribute","ssn","passport","iban","api key","access token",
    "سري","حساس","للاستخدام الداخلي","رقم الهوية","آيبان","رمز الدخول",
]
ORG_TERMS = ["AwqafEServicesDb","PresidencyDb","tenant_","secrets.yml","prod_token"]

def redact(text: str) -> str:
    out = text
    for rx, mask in PATTERNS:
        out = rx.sub(mask, out)
    return out

def regex_hits(text: str) -> int:
    hits = 0
    for rx, _ in PATTERNS:
        if rx.search(text):
            hits += 1
    low = text.lower()
    if any(k in low for k in KEYWORDS): hits += 1
    if any(t.lower() in low for t in ORG_TERMS): hits += 1
    return hits

async def classify_with_ollama(text: str) -> float:
    """
    Returns probability (0..1) that text contains PII/sensitive data.
    Conservative fallback if anything fails.
    """
    prompt = f"""You are a strict PII/DLP classifier.
Text: ```{text}```
If the text includes personal identifiers, credentials, financial numbers, phone/emails, IDs, or internal project codes, respond with ONLY JSON:
{{"pii": true/false, "confidence": 0..1}}"""
    data = {"model": CLASS_MODEL, "prompt": prompt, "stream": False}
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            r = await client.post(f"{OLLAMA_URL}/api/generate", json=data)
            r.raise_for_status()
            out = r.json().get("response","").strip()
            try:
                js = json.loads(out)
                conf = float(js.get("confidence", 0.0))
                return conf if js.get("pii") else (1.0 - conf)
            except Exception:
                return 0.8 if "true" in out.lower() else 0.2
    except Exception:
        return 0.7

def audit(entry: dict):
    try:
        with open(AUDIT, "a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass

class Pipeline:
    class Valves(BaseModel):
        pipelines: List[str] = ["*"]      # attach to all model pipelines
        priority: int = 0                 # run early
        # tweakable from UI:
        threshold: float = PII_THRESHOLD
        mode: str = MODE                  # "block"|"redact"

    def __init__(self):
        self.type = "filter"
        self.name = "PII / DLP Guard"
        self.valves = self.Valves()
        self._client = None

    async def on_startup(self):
        # warm-up tiny request to ensure Ollama is reachable (non-fatal)
        try:
            self._client = httpx.AsyncClient(timeout=10)
            await self._client.get(f"{OLLAMA_URL}/api/tags")
        except Exception:
            pass

    async def on_shutdown(self):
        if self._client:
            await self._client.aclose()

    async def inlet(self, body: dict, user: Optional[dict] = None) -> dict:
        msg = body["messages"][-1]["content"]
        user_id = (user or {}).get("id", "unknown")

        # 1) fast regex/keywords
        rscore = 1.0 if regex_hits(msg) > 0 else 0.0

        # 2) tiny-model opinion
        lscore = await classify_with_ollama(msg)

        # 3) combine (weighted)
        risk = 0.6 * rscore + 0.4 * lscore
        action = "allow"

        if risk >= float(self.valves.threshold):
            if self.valves.mode == "block":
                body["messages"][-1]["content"] = "[BLOCKED by DLP]"
                action = "block"
            else:
                body["messages"][-1]["content"] = redact(msg)
                action = "redact"

        body.setdefault("metadata", {})
        body["metadata"]["dlp"] = {"risk": round(risk,3), "action": action}

        audit({"ts": int(time.time()), "phase":"inlet", "user": user_id, "risk": risk, "action": action})
        return body

    async def outlet(self, body: dict, user: Optional[dict] = None) -> dict:
        # sanitize model reply too
        reply = body.get("content", "")
        safe = redact(reply)
        if safe != reply:
            audit({"ts": int(time.time()), "phase":"outlet", "redacted": True})
        body["content"] = safe
        return body
