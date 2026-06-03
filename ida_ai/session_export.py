"""Session export utilities for replay/training data."""

import gzip
import json
import os
import re


def load_session(path):
    if path.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            return json.load(fh)
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def redact_text(text):
    text = re.sub(r'(sk|gsk|sk-or-v1)-[\w-]{12,}', '[REDACTED_KEY]', str(text))
    text = re.sub(r'Bearer\s+[\w.-]+', 'Bearer [REDACTED]', text)
    return text


def export_training_jsonl(session_path, output_path, privacy=True):
    session = load_session(session_path)
    turns = session.get("turns", [])
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    count = 0
    with open(output_path, "w", encoding="utf-8") as out:
        for turn in turns:
            response = turn.get("response") or turn.get("response_preview", "")
            record = {
                "session_id": session.get("session_id"),
                "session_name": session.get("name"),
                "turn": turn.get("turn"),
                "timestamp": turn.get("timestamp"),
                "assistant_response": redact_text(response) if privacy else response,
                "commands": turn.get("commands", []),
                "results": turn.get("results", []),
            }
            if privacy:
                record["results"] = json.loads(redact_text(json.dumps(record["results"], default=str)))
            out.write(json.dumps(record, default=str) + "\n")
            count += 1
    return {"output_path": output_path, "turns_exported": count}


def export_share_bundle(session_path, output_path, privacy=True):
    session = load_session(session_path)
    if privacy:
        raw = redact_text(json.dumps(session, default=str))
        session = json.loads(raw)
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(session, fh, indent=2, default=str)
    return {"output_path": output_path, "turns": len(session.get("turns", []))}

