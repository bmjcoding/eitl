"""Reading a Temporal history the way a leak scan must: everything it stores."""

import base64
import binascii
import json

MAX_DEPTH = 8  # payloads that hold JSON that holds payloads, and so on, this deep


def readable(history_json: str) -> str:
    """A history as a scan must see it: its JSON, every string value as parsed (so
    an escaped `File "` reads as written), and every payload decoded, its data and
    each metadata value, with or without metadata; decoded bytes that are JSON are
    parsed the same way, recursively to MAX_DEPTH (payload bytes are base64 in the
    JSON, and a JSON payload escapes its own strings, so a plain search would miss
    what activities carry)."""
    seen = []

    def decode(text):
        try:
            return base64.b64decode(text, validate=True).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            return None

    def read(text, depth):
        seen.append(text)
        if depth < MAX_DEPTH:
            try:
                walk(json.loads(text), depth + 1)
            except ValueError:
                pass

    def walk(node, depth):
        if isinstance(node, dict):
            if isinstance(node.get("data"), str):  # a Payload, whatever else it has
                read(decode(node["data"]) or "", depth)
            if isinstance(node.get("metadata"), dict):
                for value in node["metadata"].values():
                    if isinstance(value, str):
                        read(decode(value) or "", depth)
            for value in node.values():
                walk(value, depth)
        elif isinstance(node, list):
            for value in node:
                walk(value, depth)
        elif isinstance(node, str):
            seen.append(node)
    walk(json.loads(history_json), 0)
    return "\n".join([history_json, *seen])
