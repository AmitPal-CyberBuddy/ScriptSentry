"""Screen installed Nuclei templates into a bounded HTTP-only scan snapshot.

Full upstream libraries include code, browser, raw sockets and multi-target
workflows. Those cannot be contained by an HTTP proxy. Reject them, rather than
pretending that preflight URL validation makes arbitrary templates safe.
PyYAML is a small optional dependency; native/nmap do not need it.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

MAX_TEMPLATE_BYTES = 256 * 1024
MAX_TEMPLATES = 20000
MAX_TEMPLATE_TOTAL = 128 * 1024 * 1024
TOP_KEYS = {"id", "info", "http", "variables", "constants"}
HTTP_KEYS = {"method", "path", "headers", "body", "matchers", "matchers-condition",
             "extractors", "redirects", "host-redirects", "max-redirects",
             "stop-at-first-match", "req-condition", "cookie-reuse", "disable-cookie",
             "payloads", "attack", "max-size", "skip-variables-check"}
EXCLUDED_TAGS = {"dos", "fuzz", "bruteforce", "headless", "code", "oast"}


def screen_template(data):
    if not isinstance(data, dict) or set(data) - TOP_KEYS:
        return "non_http_or_executable"
    if not isinstance(data.get("id"), str) or not isinstance(data.get("info"), dict):
        return "invalid"
    info = data["info"]
    tags = info.get("tags", [])
    tags = tags.split(",") if isinstance(tags, str) else tags
    if not isinstance(tags, list) or EXCLUDED_TAGS.intersection(str(t).strip().lower() for t in tags):
        return "intrusive_or_oast"
    requests = data.get("http")
    if not isinstance(requests, list) or not requests:
        return "non_http_or_executable"
    for req in requests:
        if not isinstance(req, dict) or set(req) - HTTP_KEYS:
            return "raw_or_unsupported_http"
        method = req.get("method", "GET")
        if not isinstance(method, str) or method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"}:
            return "unsupported_method"
        headers = req.get("headers", {})
        if not isinstance(headers, dict):
            return "invalid_headers"
        if any(str(name).lower() in {"host", "forwarded", "x-forwarded-host", "x-forwarded-for", "x-real-ip"}
               for name in headers):
            return "host_or_forwarded_probe"
        paths = req.get("path")
        if not isinstance(paths, list) or not paths:
            return "invalid_paths"
        for path in paths:
            if not isinstance(path, str) or not any(
                path == base or path.startswith(base + "/") or path.startswith(base + "?")
                for base in ("{{BaseURL}}", "{{RootURL}}")
            ):
                return "out_of_scope_path"
        # External payload files can read arbitrary local files or resolve out of
        # the copied directory. Inline payloads only in this first adapter.
        payloads = req.get("payloads", {})
        if not isinstance(payloads, dict) or any(not isinstance(v, list) for v in payloads.values()):
            return "external_payload"
    if "interactsh" in json.dumps(data).lower():
        return "intrusive_or_oast"
    return ""


def stage_templates(source, destination, cancel_check=None):
    try:
        import yaml
    except ImportError as exc:
        raise ValueError('Nuclei adapter needs PyYAML: pip install "scriptsentry[engines]"') from exc
    root = Path(source).expanduser().resolve()
    if not root.is_dir():
        raise ValueError("Nuclei templates directory does not exist; see docs/ENGINES.md")
    dest = Path(destination)
    dest.mkdir(parents=True, exist_ok=True)
    accepted, rejected = [], Counter()
    total = 0
    # Walk lazily: no unbounded directory listing or symlink recursion.
    import os
    visited = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and not Path(directory, d).is_symlink())
        for name in sorted(files):
            if cancel_check and cancel_check():
                raise RuntimeError("Scan canceled")
            if not name.endswith((".yaml", ".yml")):
                continue
            visited += 1
            if visited > MAX_TEMPLATES:
                raise ValueError("Template count exceeds adapter limit")
            path = Path(directory, name)
            if path.is_symlink():
                rejected["symlink"] += 1
                continue
            with path.open("rb") as handle:
                raw = handle.read(MAX_TEMPLATE_BYTES + 1)
            if len(raw) > MAX_TEMPLATE_BYTES:
                raw = b""
            if not raw:
                rejected["size"] += 1
                continue
            total += len(raw)
            if total > MAX_TEMPLATE_TOTAL:
                raise ValueError("Template library exceeds adapter byte limit")
            try:
                # SafeLoader forbids Python object construction. Limit aliases
                # too: hostile recursive YAML is not a useful scan template.
                text = raw.decode("utf-8")
                if any(isinstance(tok, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken))
                       for tok in yaml.scan(text)):
                    rejected["yaml_alias"] += 1
                    continue
                data = yaml.safe_load(text)
                reason = screen_template(data)
            except (ValueError, TypeError, RecursionError, yaml.YAMLError):
                rejected["invalid_yaml"] += 1
                continue
            if reason:
                rejected[reason] += 1
                continue
            digest = hashlib.sha256(raw).hexdigest()
            (dest / f"{len(accepted):05d}-{digest[:12]}.yaml").write_bytes(raw)
            accepted.append({"id": data["id"], "sha256": digest,
                             "source": str(path.relative_to(root))})
    if not accepted:
        raise ValueError(f"No supported HTTP templates; rejected: {dict(rejected)}")
    manifest_hash = hashlib.sha256(json.dumps(accepted, sort_keys=True).encode()).hexdigest()
    return {"accepted": len(accepted), "rejected": dict(rejected),
            "manifest_sha256": manifest_hash, "templates": accepted}
