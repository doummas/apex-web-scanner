"""Configuration-file reviewers: Dockerfile, Kubernetes, Terraform, GitHub Actions, IAM policy JSON.
They review supplied documents; they do not touch live infrastructure."""
from __future__ import annotations
import json, re
from pathlib import Path
import yaml


def _f(rule, file, line, title, sev, detail=""):
    return {"rule_id": rule, "file": file, "line": line, "title": title, "severity": sev, "detail": detail}


def analyze_dockerfile(path: str, text: str) -> list[dict]:
    out, user_set, from_seen = [], False, False
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        up = line.upper()
        if up.startswith("FROM "):
            from_seen = True
            img = line.split()[1] if len(line.split()) > 1 else ""
            if img.lower() != "scratch" and (":" not in img.split("/")[-1] or img.endswith(":latest")) and "@sha256" not in img and "$" not in img:
                out.append(_f("IAC-DOCKER-001", path, i, f"Unpinned base image '{img}'", "low"))
        elif up.startswith("USER "):
            user_set = line.split()[1].lower() not in ("root", "0")
        elif up.startswith("ADD ") and re.search(r"https?://", line):
            out.append(_f("IAC-DOCKER-001", path, i, "ADD from remote URL (no integrity check)", "medium"))
        elif up.startswith("ENV ") or up.startswith("ARG "):
            if re.search(r"(PASSWORD|SECRET|TOKEN|API_?KEY)\s*=?\s*\S{6,}", line, re.I) and not re.search(r"\$\{?\w+", line.split("=", 1)[-1]):
                out.append(_f("IAC-DOCKER-001", path, i, "Secret-like value in ENV/ARG (persisted in image layers)", "high"))
        if re.search(r"(curl|wget)[^|]*\|\s*(sh|bash)", line):
            out.append(_f("IAC-DOCKER-001", path, i, "Pipe-to-shell installation", "medium"))
    if from_seen and not user_set:
        out.append(_f("IAC-DOCKER-001", path, 1, "Container runs as root (no non-root USER)", "medium"))
    return out


def analyze_k8s(path: str, text: str) -> list[dict]:
    out = []
    try:
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    except yaml.YAMLError:
        return out
    for d in docs:
        kind = d.get("kind", "")
        spec = d.get("spec", {}) or {}
        if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet"):
            spec = (spec.get("template", {}) or {}).get("spec", {}) or {}
        if kind == "CronJob":
            spec = (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec", {}) or {}
        if not isinstance(spec, dict) or "containers" not in spec:
            continue
        nm = (d.get("metadata") or {}).get("name", "?")
        for k in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(k):
                out.append(_f("IAC-K8S-001", path, 1, f"{kind}/{nm}: {k}=true", "high"))
        for v in spec.get("volumes", []) or []:
            if "hostPath" in v:
                out.append(_f("IAC-K8S-001", path, 1, f"{kind}/{nm}: hostPath volume {v['hostPath'].get('path')}", "medium"))
        for c in spec.get("containers", []) + (spec.get("initContainers") or []):
            sc = c.get("securityContext") or {}
            cn = f"{kind}/{nm}/{c.get('name')}"
            if sc.get("privileged"):
                out.append(_f("IAC-K8S-001", path, 1, f"{cn}: privileged container", "critical"))
            if sc.get("allowPrivilegeEscalation", True) is not False:
                out.append(_f("IAC-K8S-001", path, 1, f"{cn}: allowPrivilegeEscalation not disabled", "low"))
            if sc.get("runAsNonRoot") is not True and not (sc.get("runAsUser") or 0) > 0:
                out.append(_f("IAC-K8S-001", path, 1, f"{cn}: may run as root (runAsNonRoot not set)", "medium"))
            if not (c.get("resources") or {}).get("limits"):
                out.append(_f("IAC-K8S-001", path, 1, f"{cn}: no resource limits", "low"))
            if str(c.get("image", "")).endswith(":latest") or ":" not in str(c.get("image", "")).split("/")[-1]:
                out.append(_f("IAC-K8S-001", path, 1, f"{cn}: image tag not pinned", "low"))
    return out


def analyze_terraform(path: str, text: str) -> list[dict]:
    out = []
    lines = text.splitlines()
    for i, l in enumerate(lines, 1):
        s = l.strip()
        if re.search(r'cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"', s):
            ctx = "\n".join(lines[max(0, i - 8): i + 3])
            port = re.search(r"from_port\s*=\s*(\d+)", ctx)
            if re.search(r'type\s*=\s*"ingress"|ingress\s*\{', ctx) and (not port or port.group(1) in ("22", "3389", "0", "3306", "5432")):
                out.append(_f("IAC-TF-001", path, i, f"Ingress open to 0.0.0.0/0 (port {port.group(1) if port else 'any'})", "high"))
        if re.search(r'acl\s*=\s*"public-read(-write)?"', s):
            out.append(_f("IAC-TF-001", path, i, "S3 bucket ACL is public", "high"))
        if re.search(r"storage_encrypted\s*=\s*false|encrypted\s*=\s*false", s):
            out.append(_f("IAC-TF-001", path, i, "Storage encryption disabled", "medium"))
        if re.search(r"publicly_accessible\s*=\s*true", s):
            out.append(_f("IAC-TF-001", path, i, "Database publicly accessible", "high"))
    return out


def analyze_gha(path: str, text: str) -> list[dict]:
    out = []
    try:
        wf = yaml.safe_load(text)
    except yaml.YAMLError:
        return out
    if not isinstance(wf, dict):
        return out
    on = wf.get("on", wf.get(True, {}))
    triggers = list(on) if isinstance(on, (dict, list)) else [on]
    perms = wf.get("permissions")
    if perms == "write-all":
        out.append(_f("CI-GHA-001", path, 1, "permissions: write-all", "high"))
    for jn, job in (wf.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for st in job.get("steps", []) or []:
            uses = st.get("uses", "")
            if uses and "@" in uses and not uses.startswith("./") and not re.search(r"@[0-9a-f]{40}$", uses) and not uses.startswith("actions/"):
                out.append(_f("CI-GHA-001", path, 1, f"{jn}: third-party action not pinned to a commit SHA ({uses})", "medium"))
            run = st.get("run", "")
            if re.search(r"\$\{\{\s*github\.event\.(issue|pull_request|comment|head_commit|review)[^}]*\}\}", run or ""):
                out.append(_f("CI-GHA-001", path, 1, f"{jn}: untrusted event data interpolated into run script (script injection)", "high"))
            if "pull_request_target" in triggers and "actions/checkout" in uses and re.search(r"head\.(sha|ref)", json.dumps(st.get("with", {}))):
                out.append(_f("CI-GHA-001", path, 1, f"{jn}: pull_request_target checks out untrusted PR head", "critical"))
    return out


def analyze_iam(path: str, text: str) -> list[dict]:
    out = []
    try:
        doc = json.loads(text)
    except ValueError:
        return out
    stmts = doc.get("Statement", [])
    stmts = [stmts] if isinstance(stmts, dict) else stmts
    for s in stmts:
        if s.get("Effect") != "Allow":
            continue
        acts = s.get("Action", [])
        acts = [acts] if isinstance(acts, str) else acts
        res = s.get("Resource", [])
        res = [res] if isinstance(res, str) else res
        princ = s.get("Principal")
        if "*" in acts and "*" in res:
            out.append(_f("CLOUD-IAM-001", path, 1, "Allow Action:* on Resource:* (full administrative access)", "critical"))
        elif any(a.endswith(":*") for a in acts) and "*" in res:
            out.append(_f("CLOUD-IAM-001", path, 1, f"Service-wide wildcard action {acts} on all resources", "medium"))
        if princ == "*" or (isinstance(princ, dict) and "*" in (princ.get("AWS") if isinstance(princ.get("AWS"), list) else [princ.get("AWS")])):
            if not s.get("Condition"):
                out.append(_f("CLOUD-IAM-001", path, 1, "Principal '*' without Condition (publicly accessible)", "high"))
    return out


ANALYZERS = {"Dockerfile": analyze_dockerfile}


def analyze_path(root: str | Path) -> list[dict]:
    root = Path(root)
    out: list[dict] = []
    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]
    for f in files:
        name, suf, p = f.name, f.suffix.lower(), str(f)
        try:
            txt = f.read_text(errors="replace")
        except OSError:
            continue
        if name == "Dockerfile" or name.startswith("Dockerfile."):
            out += analyze_dockerfile(p, txt)
        elif suf == ".tf":
            out += analyze_terraform(p, txt)
        elif suf in (".yml", ".yaml"):
            if ".github" in f.parts and "workflows" in f.parts:
                out += analyze_gha(p, txt)
            elif re.search(r"^kind:\s*\w+", txt, re.M) and "apiVersion" in txt:
                out += analyze_k8s(p, txt)
        elif suf == ".json" and '"Statement"' in txt:
            out += analyze_iam(p, txt)
    return out
