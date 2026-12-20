"""Platform reviewers: containers, cloud exports, privacy, wireless/IoT, ICS, WordPress inventory."""
from __future__ import annotations
import hashlib, json, re, struct
from datetime import date, datetime
from pathlib import Path
from .base import Issue, reviewer, iter_files, read, lines, kv_lines, ini, find_line, truthy, falsy, load_data, walk

NA = "__not_applicable__"


def _i(rule, title, sev, detail, p="", line=0, snip="", state="CONFIRMED"):
    return Issue(rule, title, sev, detail, str(p), line, str(snip)[:200], state)


def _date(s):
    try:
        return datetime.fromisoformat(str(s)[:10]).date()
    except ValueError:
        return None


def _docs(paths, suffixes=(".json", ".yaml", ".yml")):
    for p in iter_files(paths, suffixes=suffixes):
        try:
            d = load_data(p)
        except Exception:
            continue
        yield p, d


# ====================================================================== CNT-PROV-001
TRUSTED_REG = {"docker.io", "ghcr.io", "gcr.io", "quay.io", "mcr.microsoft.com", "public.ecr.aws", "registry.k8s.io", "registry.access.redhat.com"}


@reviewer("CNT-PROV-001")
def provenance(paths, opts=None):
    out: list[Issue] = []
    trusted = TRUSTED_REG | set((opts or {}).get("trusted_registries", []))
    for p in iter_files(paths):
        n = p.name.lower()
        if n.startswith("dockerfile") or n.endswith(".dockerfile"):
            args = {}
            for i, raw in enumerate(lines(p), 1):
                s = raw.strip()
                m = re.match(r"^ARG\s+(\w+)(?:=(.*))?$", s, re.I)
                if m:
                    args[m.group(1)] = m.group(2)
                m = re.match(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+\S+)?\s*$", s, re.I)
                if not m:
                    continue
                img = m.group(1)
                if img.lower() == "scratch":
                    continue
                if "$" in img:
                    out.append(_i("img-unresolved", "Base image uses a build argument", "info", f"{img} cannot be resolved statically", p, i, s, "INFORMATIONAL"))
                    continue
                digest = "@sha256:" in img
                name = img.split("@")[0]
                first = name.split("/")[0]
                reg = first if ("." in first or ":" in first or first == "localhost") and "/" in name else "docker.io"
                tag = name.rsplit(":", 1)[1] if ":" in name.rsplit("/", 1)[-1] else ""
                if reg not in trusted:
                    out.append(_i("img-registry", f"Base image from unlisted registry {reg}", "medium", "Registry is not in the trusted list", p, i, s))
                if not digest and tag in ("", "latest"):
                    out.append(_i("img-mutable-tag", "Base image uses a mutable tag", "medium", f"{img}: no version tag or 'latest'", p, i, s))
                elif not digest:
                    out.append(_i("img-no-digest", "Base image not pinned by digest", "low", f"{img}: tags can be re-pointed", p, i, s))
        elif n.endswith(".json"):
            try:
                d = json.loads(read(p))
            except ValueError:
                continue
            for it in (d if isinstance(d, list) else [d]):
                if not isinstance(it, dict) or "Config" not in it:
                    continue
                cfg = it.get("Config") or {}
                lab = cfg.get("Labels") or {}
                ref = (it.get("RepoTags") or ["?"])[0]
                if "org.opencontainers.image.source" not in lab:
                    out.append(_i("img-no-source-label", f"{ref}: no OCI source label", "low", "Provenance cannot be traced to a repository", p, 0, ref))
                if not it.get("RepoDigests"):
                    out.append(_i("img-no-repodigest", f"{ref}: no registry digest recorded", "low", "Image was not pulled by digest or never pushed", p, 0, ref))
                if cfg.get("User") in ("", None, "root", "0"):
                    out.append(_i("img-root-user", f"{ref}: runs as root by default", "medium", "Config.User is empty or root", p, 0, ref))
    return out


# ====================================================================== CNT-RBAC-001
BROAD = {"system:authenticated", "system:unauthenticated", "system:anonymous"}


def _k8s_items(d):
    if isinstance(d, list):
        for x in d:
            yield from _k8s_items(x)
    elif isinstance(d, dict):
        if d.get("kind", "").endswith("List") and "items" in d:
            for x in d["items"]:
                yield from _k8s_items(x)
        elif "kind" in d:
            yield d


@reviewer("CNT-RBAC-001")
def rbac(paths, opts=None):
    out: list[Issue] = []
    for p, d in _docs(paths):
        for o in _k8s_items(d):
            k, nm = o.get("kind"), (o.get("metadata") or {}).get("name", "?")
            if k in ("ClusterRoleBinding", "RoleBinding"):
                ref = (o.get("roleRef") or {}).get("name")
                for s in o.get("subjects") or []:
                    sn, sk = s.get("name", ""), s.get("kind")
                    if ref == "cluster-admin":
                        if sn in BROAD:
                            out.append(_i("rbac-admin-broad", f"{nm}: cluster-admin granted to {sn}", "critical", "Everyone matching this subject is cluster administrator", p, 0, f"{nm}->{sn}"))
                        elif sk == "ServiceAccount" and sn == "default":
                            out.append(_i("rbac-admin-default-sa", f"{nm}: cluster-admin granted to a default service account", "high", f"namespace {s.get('namespace')}", p, 0, f"{nm}->{sn}"))
                        elif sn != "system:masters":
                            out.append(_i("rbac-admin-subject", f"{nm}: cluster-admin granted to {sk} {sn}", "low", "Review whether this subject needs cluster-wide administration", p, 0, f"{nm}->{sn}", "INFORMATIONAL"))
                    elif sn in BROAD and not str(ref).startswith("system:"):
                        out.append(_i("rbac-broad-subject", f"{nm}: {ref} bound to {sn}", "high", "Role granted to all authenticated/anonymous users", p, 0, f"{nm}->{sn}"))
            elif k in ("ClusterRole", "Role") and not nm.startswith("system:") and nm != "cluster-admin":
                for r in o.get("rules") or []:
                    verbs, res = set(r.get("verbs") or []), set(r.get("resources") or [])
                    if "*" in verbs and "*" in res:
                        out.append(_i("rbac-wildcard-all", f"{k} {nm}: all verbs on all resources", "high", "Equivalent to administrator", p, 0, nm))
                    elif "*" in verbs:
                        out.append(_i("rbac-wildcard-verbs", f"{k} {nm}: wildcard verbs on {sorted(res)}", "medium", "", p, 0, nm))
                    if verbs & {"escalate", "bind", "impersonate"}:
                        out.append(_i("rbac-escalation-verbs", f"{k} {nm}: grants {sorted(verbs & {'escalate', 'bind', 'impersonate'})}", "high", "Allows privilege escalation", p, 0, nm))
                    if "secrets" in res and verbs & {"get", "list", "watch", "*"}:
                        out.append(_i("rbac-secrets-read", f"{k} {nm}: can read secrets", "medium", "", p, 0, nm))
                    if "pods/exec" in res and verbs & {"create", "*"}:
                        out.append(_i("rbac-exec", f"{k} {nm}: can exec into pods", "medium", "", p, 0, nm))
    return out


# ====================================================================== CNT-NETPOL-001
@reviewer("CNT-NETPOL-001")
def netpol(paths, opts=None):
    out: list[Issue] = []
    ns_all: dict[str, Path] = {}
    deny: set[str] = set()
    any_docs = False
    for p, d in _docs(paths):
        for o in _k8s_items(d):
            md = o.get("metadata") or {}
            if o.get("kind") == "Namespace":
                any_docs = True
                ns_all[md.get("name", "?")] = p
            elif o.get("kind") == "NetworkPolicy":
                any_docs = True
                sp = o.get("spec") or {}
                types = sp.get("policyTypes") or []
                if not sp.get("podSelector") and "Ingress" in types and not sp.get("ingress"):
                    deny.add(md.get("namespace", "default"))
                for ing in sp.get("ingress") or []:
                    for fr in ing.get("from") or []:
                        if (fr.get("ipBlock") or {}).get("cidr") in ("0.0.0.0/0", "::/0"):
                            out.append(_i("netpol-any", f"NetworkPolicy {md.get('name')} allows ingress from any address", "medium", f"namespace {md.get('namespace')}", p, 0, md.get("name", "")))
    for ns, p in ns_all.items():
        if ns.startswith("kube-"):
            continue
        if ns not in deny:
            out.append(_i("netpol-no-default-deny", f"Namespace {ns} has no default-deny ingress policy", "medium",
                          "Pods accept traffic from every other pod (assuming the CNI enforces NetworkPolicy)", p, 0, ns))
    if not any_docs:
        return []
    return out


# ====================================================================== CLOUD
ADMIN = {22, 23, 3389, 5900, 3306, 5432, 6379, 27017, 9200, 445, 1433, 1521, 2375}


@reviewer("CLOUD-AWS-001")
def aws(paths, opts=None):
    out: list[Issue] = []
    for p, d in _docs(paths, (".json",)):
        if not isinstance(d, dict) or not ({"SecurityGroups", "Buckets", "CredentialReport", "Volumes"} & set(d)):
            continue
        exp = _date(d.get("exported")) or date.today()
        for sg in d.get("SecurityGroups", []):
            for perm in sg.get("IpPermissions", []):
                cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])] + [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
                if not set(cidrs) & {"0.0.0.0/0", "::/0"}:
                    continue
                lo, hi = perm.get("FromPort", -1), perm.get("ToPort", -1)
                if perm.get("IpProtocol") == "-1" or lo == -1:
                    out.append(_i("aws-sg-all", f"{sg.get('GroupId')}: all traffic open to the internet", "critical", "", p, 0, sg.get("GroupId", "")))
                else:
                    ports = sorted(x for x in ADMIN if lo <= x <= hi)
                    if ports:
                        out.append(_i("aws-sg-admin", f"{sg.get('GroupId')}: admin/database ports {ports} open to the internet", "high", f"{lo}-{hi}", p, 0, sg.get("GroupId", "")))
        for b in d.get("Buckets", []):
            pab = b.get("PublicAccessBlock") or {}
            if not (pab and all(pab.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))):
                out.append(_i("aws-s3-pab", f"Bucket {b.get('Name')}: public access block incomplete", "medium", "Not all four block settings are enabled", p, 0, b.get("Name", "")))
            if b.get("Encryption") in (None, False, {}):
                out.append(_i("aws-s3-enc", f"Bucket {b.get('Name')}: no default encryption", "low", "", p, 0, b.get("Name", "")))
        for u in d.get("CredentialReport", []):
            nm = u.get("user")
            if nm == "<root_account>":
                if truthy(u.get("access_key_1_active")) or truthy(u.get("access_key_2_active")):
                    out.append(_i("aws-root-keys", "Root account has active access keys", "critical", "", p, 0, nm))
                if not truthy(u.get("mfa_active")):
                    out.append(_i("aws-root-mfa", "Root account has no MFA", "critical", "", p, 0, nm))
                continue
            if truthy(u.get("password_enabled")) and not truthy(u.get("mfa_active")):
                out.append(_i("aws-user-no-mfa", f"User {nm}: console password without MFA", "medium", "", p, 0, nm))
            r = _date(u.get("access_key_1_last_rotated"))
            if truthy(u.get("access_key_1_active")) and r and (exp - r).days > 90:
                out.append(_i("aws-key-old", f"User {nm}: access key older than 90 days", "low", f"{(exp - r).days} days", p, 0, nm))
        for v in d.get("Volumes", []):
            if v.get("Encrypted") is False:
                out.append(_i("aws-ebs-unencrypted", f"Volume {v.get('VolumeId')} is unencrypted", "low", "", p, 0, v.get("VolumeId", "")))
    return out


@reviewer("CLOUD-AZ-001")
def azure(paths, opts=None):
    out: list[Issue] = []
    for p, d in _docs(paths, (".json",)):
        if not isinstance(d, dict) or not ({"storageAccounts", "networkSecurityGroups", "keyVaults"} & set(d)):
            continue
        for s in d.get("storageAccounts", []):
            nm = s.get("name")
            if s.get("allowBlobPublicAccess") is True:
                out.append(_i("az-blob-public", f"Storage {nm}: public blob access allowed", "high", "", p, 0, nm))
            if s.get("supportsHttpsTrafficOnly") is False:
                out.append(_i("az-https-off", f"Storage {nm}: HTTPS-only disabled", "medium", "", p, 0, nm))
            if s.get("minimumTlsVersion") in ("TLS1_0", "TLS1_1"):
                out.append(_i("az-tls-min", f"Storage {nm}: minimum TLS {s['minimumTlsVersion']}", "medium", "", p, 0, nm))
        for g in d.get("networkSecurityGroups", []):
            for r in g.get("securityRules", []):
                src = str(r.get("sourceAddressPrefix", ""))
                port = str(r.get("destinationPortRange", ""))
                if r.get("direction") == "Inbound" and r.get("access") == "Allow" and src in ("*", "0.0.0.0/0", "Internet", "Any"):
                    if port in ("*", "any"):
                        out.append(_i("az-nsg-any", f"NSG {g.get('name')}/{r.get('name')}: any port from the internet", "critical", "", p, 0, g.get("name", "")))
                    elif port.isdigit() and int(port) in ADMIN:
                        out.append(_i("az-nsg-admin", f"NSG {g.get('name')}/{r.get('name')}: port {port} from the internet", "high", "", p, 0, g.get("name", "")))
        for k in d.get("keyVaults", []):
            if not k.get("enablePurgeProtection"):
                out.append(_i("az-kv-purge", f"Key Vault {k.get('name')}: purge protection off", "medium", "", p, 0, k.get("name", "")))
            if k.get("enableSoftDelete") is False:
                out.append(_i("az-kv-softdelete", f"Key Vault {k.get('name')}: soft delete off", "medium", "", p, 0, k.get("name", "")))
    return out


@reviewer("CLOUD-GCP-001")
def gcp(paths, opts=None):
    out: list[Issue] = []
    for p, d in _docs(paths, (".json",)):
        if not isinstance(d, dict) or not ({"firewalls", "buckets", "serviceAccountKeys", "projectIamBindings"} & set(d)):
            continue
        exp = _date(d.get("exported")) or date.today()
        for f in d.get("firewalls", []):
            if f.get("disabled") or f.get("direction", "INGRESS") != "INGRESS":
                continue
            if "0.0.0.0/0" in (f.get("sourceRanges") or []):
                for a in f.get("allowed", []):
                    ports = a.get("ports") or ["all"]
                    if ports == ["all"] or a.get("IPProtocol") == "all":
                        out.append(_i("gcp-fw-any", f"Firewall {f.get('name')}: all ports from the internet", "critical", "", p, 0, f.get("name", "")))
                    else:
                        hit = []
                        for pr in ports:
                            lo, _, hi = str(pr).partition("-")
                            lo, hi = int(lo), int(hi or lo)
                            hit += [x for x in ADMIN if lo <= x <= hi]
                        if hit:
                            out.append(_i("gcp-fw-admin", f"Firewall {f.get('name')}: ports {sorted(hit)} from the internet", "high", "", p, 0, f.get("name", "")))
        for b in d.get("buckets", []):
            for bd in b.get("iamBindings", []):
                if set(bd.get("members", [])) & {"allUsers", "allAuthenticatedUsers"}:
                    out.append(_i("gcp-bucket-public", f"Bucket {b.get('name')}: {bd.get('role')} granted to a public principal", "high", "", p, 0, b.get("name", "")))
        for k in d.get("serviceAccountKeys", []):
            t = _date(k.get("validAfterTime"))
            if k.get("keyType") == "USER_MANAGED" and t and (exp - t).days > 90:
                out.append(_i("gcp-sa-key-old", f"{k.get('serviceAccount')}: user-managed key older than 90 days", "medium", f"{(exp - t).days} days", p, 0, k.get("serviceAccount", "")))
        for bd in d.get("projectIamBindings", []):
            if bd.get("role") in ("roles/owner", "roles/editor"):
                for m in bd.get("members", []):
                    if m in ("allUsers", "allAuthenticatedUsers") or m.endswith("-compute@developer.gserviceaccount.com"):
                        out.append(_i("gcp-primitive-role", f"{bd['role']} granted to {m}", "high", "Primitive role on a public or default identity", p, 0, m))
    return out


# ====================================================================== PRIV-LOG-001
def _luhn(num: str) -> bool:
    ds = [int(c) for c in num[::-1]]
    return sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(ds)) % 10 == 0


TEST_CARDS = {"4111111111111111", "4242424242424242", "5555555555554444", "378282246310005", "6011111111111117", "4012888888881881"}
RX_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@(?!example\.|test\.|localhost)[A-Za-z0-9.\-]+\.(?!invalid\b|test\b|example\b)[A-Za-z]{2,}\b")
RX_CARD = re.compile(r"\b(?:\d[ \-]?){13,19}\b")
RX_SSN = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
RX_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\b")
RX_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/\-]{16,}")
RX_PW = re.compile(r"(?i)\b(password|passwd|pwd)\s*[=:]\s*[^\s&\"',]{3,}")


@reviewer("PRIV-LOG-001")
def pii_logs(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".log", ".txt", ".out", ".jsonl", ".csv", ".1", ".err")):
        found: dict[str, list[int]] = {}
        for i, raw in enumerate(lines(p), 1):
            if RX_EMAIL.search(raw):
                found.setdefault("email", []).append(i)
            for m in RX_CARD.finditer(raw):
                digits = re.sub(r"\D", "", m.group(0))
                if 13 <= len(digits) <= 19 and digits not in TEST_CARDS and _luhn(digits) and len(set(digits)) > 3:
                    found.setdefault("card", []).append(i)
            if RX_SSN.search(raw):
                found.setdefault("national-id", []).append(i)
            if RX_JWT.search(raw) or RX_BEARER.search(raw):
                found.setdefault("token", []).append(i)
            if RX_PW.search(raw):
                found.setdefault("password", []).append(i)
        sev = {"email": "low", "card": "high", "national-id": "high", "token": "high", "password": "high"}
        for kind, ls in found.items():
            out.append(_i(f"log-{kind}", f"{kind} values found in log ({len(ls)} line(s))", sev[kind], f"first at line {ls[0]}; values not stored", p, ls[0], f"[{kind} redacted]", "POTENTIAL"))
    return out


# ====================================================================== PRIV-BKP-001
@reviewer("PRIV-BKP-001")
def backups(paths, opts=None):
    out: list[Issue] = []
    for p, d in _docs(paths):
        if isinstance(d, dict) and "backups" in d:
            mx = d.get("max_retention_days")
            for b in d["backups"]:
                nm = b.get("name", "?")
                if b.get("encrypted") is False:
                    out.append(_i("bkp-unencrypted", f"Backup {nm}: not encrypted", "high", "", p, 0, nm))
                if isinstance(mx, int) and isinstance(b.get("retention_days"), int) and b["retention_days"] > mx:
                    out.append(_i("bkp-retention", f"Backup {nm}: retention {b['retention_days']}d exceeds maximum {mx}d", "medium", "", p, 0, nm))
                if "deletion_policy" in b and not b["deletion_policy"]:
                    out.append(_i("bkp-no-deletion", f"Backup {nm}: no deletion policy", "medium", "Data is kept indefinitely", p, 0, nm))
                if b.get("public") is True:
                    out.append(_i("bkp-public", f"Backup {nm}: publicly accessible", "critical", "", p, 0, nm))
    for p in iter_files(paths, suffixes=(".txt",)):
        if "listing" not in p.name.lower() and "backup" not in p.name.lower():
            continue
        for i, raw in enumerate(lines(p), 1):
            m = re.match(r"^(-[rwx\-]{9})\s+\d+\s+\S+\s+\S+\s+\d+.*?\s(\S+\.(?:bak|sql|dump|tar\.gz|tgz|zip|7z|gpg|enc))\s*$", raw)
            if m and m.group(1)[7] == "r":
                out.append(_i("bkp-world-readable", f"Backup file {m.group(2)} readable by everyone", "high", m.group(1), p, i, raw.strip()))
    return out


# ====================================================================== IOT-WIFI-001
@reviewer("IOT-WIFI-001")
def wifi(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths):
        n = p.name.lower()
        if n == "hostapd.conf" or n.endswith("hostapd.conf"):
            kv = {k: (i, v) for i, k, v in kv_lines(p, sep="=")}
            if "ssid" in kv and kv.get("wpa", (0, "0"))[1] in ("0", ""):
                out.append(_i("wifi-open", "Access point is open or WEP", "high", "wpa is 0/absent", p, kv["ssid"][0], "ssid=..."))
            if kv.get("wpa", (0, ""))[1] == "1":
                out.append(_i("wifi-wpa1", "WPA1 only", "high", "wpa=1", p, kv["wpa"][0], "wpa=1"))
            if "wep_default_key" in kv:
                out.append(_i("wifi-wep", "WEP configured", "critical", "wep_default_key present", p, kv["wep_default_key"][0], "wep_default_key"))
            pw = kv.get("wpa_pairwise", (0, ""))
            if "TKIP" in pw[1].upper() and "CCMP" not in pw[1].upper():
                out.append(_i("wifi-tkip", "TKIP-only pairwise cipher", "medium", pw[1], p, pw[0], f"wpa_pairwise={pw[1]}"))
            ps = kv.get("wpa_passphrase")
            if ps and len(ps[1]) < 12:
                out.append(_i("wifi-short-psk", "Short WPA passphrase", "low", f"length {len(ps[1])} (value not shown)", p, ps[0], "wpa_passphrase=[redacted]"))
            if kv.get("wps_state", (0, "0"))[1] == "2":
                out.append(_i("wifi-wps", "WPS configured", "medium", "wps_state=2", p, kv["wps_state"][0], "wps_state=2"))
            if "WPA-PSK" in kv.get("wpa_key_mgmt", (0, ""))[1] and "SAE" not in kv.get("wpa_key_mgmt", (0, ""))[1] and kv.get("ieee80211w", (0, "0"))[1] == "0":
                out.append(_i("wifi-no-pmf", "Protected management frames not enabled", "low", "ieee80211w=0", p, kv.get("ieee80211w", (0, 0))[0], "ieee80211w=0", "CONFIRMED"))
        elif n == "wpa_supplicant.conf":
            for i, k, v in kv_lines(p, sep="="):
                if k == "key_mgmt" and v.upper() == "NONE":
                    out.append(_i("wifi-client-open", "Client profile for an open network", "medium", "key_mgmt=NONE", p, i, f"{k}={v}"))
                elif k == "proto" and v.upper() == "WPA":
                    out.append(_i("wifi-client-wpa1", "Client allows WPA1 only", "medium", v, p, i, f"{k}={v}"))
                elif k in ("pairwise", "group") and "TKIP" in v.upper() and "CCMP" not in v.upper():
                    out.append(_i("wifi-client-tkip", "Client allows TKIP only", "medium", v, p, i, f"{k}={v}"))
                elif k.startswith("wep_key"):
                    out.append(_i("wifi-client-wep", "WEP key configured", "critical", "value not shown", p, i, f"{k}=[redacted]"))
        elif n == "wireless" or n.endswith("/config/wireless"):
            for i, raw in enumerate(lines(p), 1):
                m = re.match(r"^\s*option\s+(\w+)\s+'?([^']*)'?\s*$", raw)
                if not m:
                    continue
                k, v = m.groups()
                if k == "encryption" and v == "none":
                    out.append(_i("wifi-open", "Wireless network has no encryption", "high", raw.strip(), p, i, raw.strip()))
                elif k == "encryption" and v.startswith(("wep", "psk+tkip", "psk")) and not v.startswith(("psk2", "sae")) and "ccmp" not in v:
                    out.append(_i("wifi-weak-enc", f"Weak wireless encryption '{v}'", "high" if v.startswith("wep") else "medium", raw.strip(), p, i, raw.strip()))
                elif k == "key" and 0 < len(v) < 12:
                    out.append(_i("wifi-short-psk", "Short wireless key", "low", f"length {len(v)} (value not shown)", p, i, "option key [redacted]"))
                elif k == "wps_pushbutton" and v == "1":
                    out.append(_i("wifi-wps", "WPS push button enabled", "low", raw.strip(), p, i, raw.strip()))
    return out


# ====================================================================== IOT-FW-001
@reviewer("IOT-FW-001")
def firmware(paths, opts=None):
    out: list[Issue] = []
    from ..sast.secrets import scan_text
    for p in iter_files(paths, limit=5000):
        rel = str(p)
        n = p.name.lower()
        try:
            txt = read(p)
        except OSError:
            continue
        if n == "shadow":
            for i, raw in enumerate(txt.splitlines(), 1):
                f = raw.split(":")
                if len(f) < 2 or raw.startswith("#"):
                    continue
                user, h = f[0], f[1]
                if h == "":
                    out.append(_i("fw-empty-pw", f"Account {user} has an empty password", "critical", "", p, i, f"{user}:[empty]", "CONFIRMED"))
                elif h.startswith("$1$"):
                    out.append(_i("fw-md5crypt", f"Account {user} uses MD5-crypt hash", "medium", "hash scheme only; no cracking attempted", p, i, f"{user}:$1$[redacted]", "CONFIRMED"))
                elif not h.startswith(("$", "*", "!")) and len(h) == 13:
                    out.append(_i("fw-des-crypt", f"Account {user} uses DES-crypt hash", "high", "hash scheme only; no cracking attempted", p, i, f"{user}:[des hash redacted]", "CONFIRMED"))
        elif n == "passwd":
            for i, raw in enumerate(txt.splitlines(), 1):
                f = raw.split(":")
                if len(f) >= 3 and f[2] == "0" and f[0] != "root":
                    out.append(_i("fw-uid0", f"Non-root account {f[0]} has UID 0", "high", "", p, i, raw.split(":")[0], "CONFIRMED"))
                if len(f) >= 2 and f[1] not in ("x", "*", "!", "") and not f[1].startswith("$") and len(f[1]) == 13:
                    out.append(_i("fw-passwd-hash", f"Password hash stored in passwd for {f[0]}", "medium", "hash scheme only", p, i, f"{f[0]}:[hash redacted]", "CONFIRMED"))
        if re.search(r"(^|/)(etc/(init\.d|rc|inittab|inetd\.conf|xinetd\.d)|etc/rc\.local)", rel):
            for i, raw in enumerate(txt.splitlines(), 1):
                s = raw.strip()
                if s.startswith("#"):
                    continue
                for rx, rule, title, sev in ((r"\btelnetd\b", "fw-telnetd", "telnet daemon started", "high"), (r"\bgdbserver\b", "fw-gdbserver", "gdbserver started", "high"),
                                              (r"\btftpd\b", "fw-tftpd", "TFTP daemon started", "medium"), (r"\bftpd\b|\bvsftpd\b", "fw-ftpd", "FTP daemon started", "medium")):
                    if re.search(rx, s):
                        out.append(_i(rule, title, sev, s, p, i, s, "POTENTIAL"))
        for s in scan_text(rel, txt):
            if s["kind"] == "Private key block":
                out.append(_i("fw-private-key", "Private key embedded in firmware image", s["severity"], "value not stored", p, s["line"], "[private key redacted]", "CONFIRMED"))
            else:
                out.append(_i("fw-secret", f"{s['kind']} embedded in firmware image", s["severity"], "value not stored", p, s["line"], "[redacted]", "POTENTIAL"))
    return out


# ====================================================================== ICS-NET-001 (pcap)
PROTO = {502: "Modbus/TCP", 102: "S7comm", 20000: "DNP3", 44818: "EtherNet/IP", 47808: "BACnet/IP"}
MODBUS_WRITE = {5: "write single coil", 6: "write single register", 15: "write multiple coils", 16: "write multiple registers", 22: "mask write register", 23: "read/write multiple registers"}
S7_FUNC = {0x05: "write variable", 0x28: "PLC control", 0x29: "PLC stop", 0x1a: "request download", 0x1b: "download block", 0x1d: "request upload"}
DNP3_FUNC = {2: "write", 3: "select", 4: "operate", 5: "direct operate", 13: "cold restart", 14: "warm restart", 18: "stop application"}


def read_pcap(path: Path):
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError("file too short for a pcap")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        raise ValueError("pcapng format is not supported; convert with 'editcap -F pcap'")
    le = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
    if not le:
        raise ValueError("not a libpcap capture")
    link = struct.unpack(le + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        _, _, incl, _ = struct.unpack(le + "IIII", data[off:off + 16])
        off += 16
        yield link, data[off:off + incl]
        off += incl


def _l3(link: int, pkt: bytes):
    if link == 1:
        if len(pkt) < 14:
            return None
        et = struct.unpack(">H", pkt[12:14])[0]
        o = 14
        if et == 0x8100 and len(pkt) >= 18:
            et = struct.unpack(">H", pkt[16:18])[0]; o = 18
        return pkt[o:] if et == 0x0800 else None
    if link in (101, 228):
        return pkt
    return None


@reviewer("ICS-NET-001")
def ot_pcap(paths, opts=None):
    out: list[Issue] = []
    masters = set((opts or {}).get("ics_masters", []))
    for p in iter_files(paths, suffixes=(".pcap", ".cap")):
        try:
            seen_proto: dict[str, int] = {}
            writes: dict[tuple, int] = {}
            for link, pkt in read_pcap(p):
                ip = _l3(link, pkt)
                if not ip or len(ip) < 20 or ip[0] >> 4 != 4:
                    continue
                ihl = (ip[0] & 15) * 4
                proto = ip[9]
                src = ".".join(map(str, ip[12:16])); dst = ".".join(map(str, ip[16:20]))
                l4 = ip[ihl:]
                if proto == 6 and len(l4) >= 20:
                    sp, dp = struct.unpack(">HH", l4[:4]); payload = l4[(l4[12] >> 4) * 4:]
                elif proto == 17 and len(l4) >= 8:
                    sp, dp = struct.unpack(">HH", l4[:4]); payload = l4[8:]
                else:
                    continue
                port = dp if dp in PROTO else sp if sp in PROTO else None
                if port is None or not payload:
                    continue
                client, server = (src, dst) if port == dp else (dst, src)
                if port == 502 and len(payload) >= 8 and payload[2:4] == b"\x00\x00" and port == dp:
                    seen_proto["Modbus/TCP"] = seen_proto.get("Modbus/TCP", 0) + 1
                    fc = payload[7]
                    if fc in MODBUS_WRITE:
                        writes[("Modbus/TCP", client, server, f"fc{fc} {MODBUS_WRITE[fc]}")] = writes.get(("Modbus/TCP", client, server, f"fc{fc} {MODBUS_WRITE[fc]}"), 0) + 1
                elif port == 102 and len(payload) > 17 and payload[0] == 3 and port == dp:
                    seen_proto["S7comm"] = seen_proto.get("S7comm", 0) + 1
                    s7 = 5 + payload[4]
                    if len(payload) > s7 + 10 and payload[s7] == 0x32 and payload[s7 + 1] == 1:
                        fn = payload[s7 + 10]
                        if fn in S7_FUNC:
                            k = ("S7comm", client, server, f"{S7_FUNC[fn]} (0x{fn:02x})"); writes[k] = writes.get(k, 0) + 1
                elif port == 20000 and payload[:2] == b"\x05\x64" and port == dp:
                    seen_proto["DNP3"] = seen_proto.get("DNP3", 0) + 1
                    if len(payload) > 12 and payload[12] in DNP3_FUNC:
                        k = ("DNP3", client, server, f"{DNP3_FUNC[payload[12]]} (fc{payload[12]})"); writes[k] = writes.get(k, 0) + 1
                elif port == 44818 and len(payload) >= 24 and struct.unpack("<H", payload[:2])[0] in (0x65, 0x6f, 0x70, 0x04, 0x63):
                    seen_proto["EtherNet/IP"] = seen_proto.get("EtherNet/IP", 0) + 1
                elif port == 47808 and payload[0] == 0x81:
                    seen_proto["BACnet/IP"] = seen_proto.get("BACnet/IP", 0) + 1
            for name, cnt in seen_proto.items():
                out.append(_i(f"ot-proto-{name.split('/')[0].lower()}", f"{name} traffic present ({cnt} packets to the server port)", "low",
                              "Industrial protocols carry no authentication or encryption by default; keep them on segmented networks", p, 0, name, "INFORMATIONAL"))
            for (name, c, s, what), cnt in sorted(writes.items()):
                allowed = c in masters
                if masters and allowed:
                    continue
                out.append(_i("ot-write", f"{name} {what} from {c} to {s}", "high" if masters else "medium",
                              f"{cnt} packet(s); " + ("source is not on the supplied master allowlist" if masters else "no master allowlist supplied, so this is only an observation"), p, 0, f"{c}->{s} {what}", "POTENTIAL"))
        except ValueError as e:
            out.append(_i("pcap-unreadable", f"Capture not analysed: {e}", "info", str(e), p, 0, "", "INFORMATIONAL"))
    return out


# ====================================================================== ICS-PLC-001
def leaf_items(p: Path):
    suf = p.suffix.lower()
    if suf in (".json", ".yaml", ".yml"):
        d = load_data(p)
        for path, k, v in walk(d):
            if not isinstance(v, (dict, list)):
                yield path, str(k), v
    elif suf in (".ini", ".cfg", ".conf"):
        cp = ini(p)
        for sec in cp.sections():
            for k, v in cp.items(sec):
                yield f"{sec}/{k}", k, v
    elif suf == ".xml":
        import xml.etree.ElementTree as ET
        root = ET.fromstring(read(p))
        for el in root.iter():
            if len(el) == 0 and (el.text or "").strip():
                yield el.tag, el.tag.split("}")[-1], el.text.strip()
            for a, v in el.attrib.items():
                yield f"{el.tag}@{a}", a, v


DEFAULT_PW = {"", "admin", "password", "1234", "12345", "123456", "plc", "default", "siemens", "0000", "user", "root", "changeme"}


@reviewer("ICS-PLC-001")
def plc(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".json", ".yaml", ".yml", ".ini", ".cfg", ".xml")):
        try:
            items = list(leaf_items(p))
        except Exception:
            continue
        for path, k, v in items:
            kl = re.sub(r"[^a-z0-9]", "", k.lower())
            vs = str(v).strip()
            if kl in ("password", "passwd", "pwd", "adminpassword", "userpassword") and vs.lower() in DEFAULT_PW:
                out.append(_i("plc-default-cred", "Default or empty credential configured", "critical", f"{path} (value not shown)", p, 0, f"{k}=[redacted]", "POTENTIAL"))
            elif kl in ("remoteprogramming", "remoteprogrammode", "remoteprogram", "remotedownload") and truthy(v):
                out.append(_i("plc-remote-prog", "Remote programming enabled", "high", path, p, 0, f"{k}={vs}", "POTENTIAL"))
            elif kl in ("authentication", "authenabled", "accesscontrol", "usermanagement", "modbusauth", "requireauth") and falsy(v):
                out.append(_i("plc-no-auth", "Authentication/access control disabled", "high", path, p, 0, f"{k}={vs}", "POTENTIAL"))
            elif kl in ("firmwaresignaturecheck", "secureboot", "signedfirmware", "verifyfirmware") and falsy(v):
                out.append(_i("plc-no-fw-sig", "Firmware signature verification disabled", "high", path, p, 0, f"{k}={vs}", "POTENTIAL"))
            elif kl in ("protectionlevel", "accesslevel") and vs.lower() in ("0", "none", "fullaccess", "full access", "full"):
                out.append(_i("plc-protection", "Controller protection level allows full access", "high", path, p, 0, f"{k}={vs}", "POTENTIAL"))
            elif kl in ("telnet", "ftp", "telnetenabled", "ftpenabled") and truthy(v):
                out.append(_i("plc-cleartext-service", f"{k} service enabled", "medium", path, p, 0, f"{k}={vs}", "POTENTIAL"))
            elif kl in ("webserverhttps", "https", "httpsonly") and falsy(v):
                out.append(_i("plc-web-http", "Web server without HTTPS", "medium", path, p, 0, f"{k}={vs}", "POTENTIAL"))
    return out


# ====================================================================== WordPress inventory based
DEFAULT_CAPS = {
    "subscriber": {"read"},
    "contributor": {"read", "edit_posts", "delete_posts"},
    "author": {"read", "edit_posts", "delete_posts", "upload_files", "publish_posts", "edit_published_posts", "delete_published_posts"},
}
DANGEROUS = {"unfiltered_html": "high", "edit_files": "high", "edit_plugins": "high", "edit_themes": "high", "install_plugins": "high", "upload_plugins": "high",
             "activate_plugins": "high", "manage_options": "high", "update_core": "high", "edit_users": "high", "create_users": "high", "promote_users": "high",
             "delete_users": "high", "unfiltered_upload": "high", "import": "medium", "export": "medium", "edit_theme_options": "medium", "list_users": "low",
             "edit_others_posts": "medium", "publish_pages": "medium", "upload_files": "low", "publish_posts": "low", "edit_published_posts": "low"}


def _agent_doc(p: Path):
    try:
        d = json.loads(read(p))
    except ValueError:
        return None
    return d if isinstance(d, dict) and d.get("schema") == "apex-wp-diagnostic/1" else None


@reviewer("WP-ROLE-001")
def wp_roles(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".json",)):
        d = _agent_doc(p)
        if not d or "roles" not in d:
            continue
        for r in d["roles"]:
            slug, caps = r.get("slug", "?"), set(r.get("caps") or [])
            base = DEFAULT_CAPS.get(slug)
            if base is not None:
                extra = caps - base
            elif slug in ("editor", "administrator", "shop_manager"):
                extra = set()
            else:
                extra = caps
            for c in sorted(extra):
                sev = DANGEROUS.get(c)
                if sev and (base is not None or slug not in ("editor", "administrator")):
                    out.append(_i("wp-role-cap", f"Role '{slug}' has capability '{c}'", sev, "Not part of the WordPress default for this role" if base is not None else "Custom role holds a sensitive capability", p, 0, f"{slug}:{c}"))
        if d.get("users_can_register") is True or (d.get("config") or {}).get("users_can_register") is True:
            dr = d.get("default_role", "subscriber")
            if dr != "subscriber":
                out.append(_i("wp-default-role", f"Open registration assigns role '{dr}'", "high" if dr in ("editor", "administrator", "shop_manager") else "medium", "default_role is not subscriber", p, 0, dr))
        adm = (d.get("users_by_role") or {}).get("administrator")
        if isinstance(adm, int) and adm > 3:
            out.append(_i("wp-many-admins", f"{adm} administrator accounts", "low", "Reduce administrators to those who need them", p, 0, str(adm), "INFORMATIONAL"))
    return out


@reviewer("WP-APPPW-001")
def wp_apppw(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".json",)):
        d = _agent_doc(p)
        if not d or "app_credentials" not in d:
            continue
        a = d["app_credentials"]
        if a.get("available") and a.get("site_https") is False:
            out.append(_i("wp-apppw-http", "Application credentials available on a non-HTTPS site", "high", "Credentials would travel in clear text", p, 0, "site_https=false"))
        if a.get("available") and isinstance(a.get("total"), int) and a["total"] > 0:
            out.append(_i("wp-apppw-count", f"{a['total']} application credential(s) in use by {a.get('users_with_credentials', '?')} user(s)", "info", "Review and revoke unused credentials", p, 0, str(a["total"]), "INFORMATIONAL"))
        if a.get("available") and a.get("filter_disabled") is not True and (d.get("config") or {}).get("xmlrpc_filter_present") is False:
            pass
    return out


@reviewer("WP-MS-002")
def wp_multisite(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".json",)):
        d = _agent_doc(p)
        if not d:
            continue
        ms = d.get("multisite_details")
        if not ms or not ms.get("is_multisite"):
            out.append(Issue(NA, "Not a multisite install", "info", "No multisite_details with is_multisite=true in the inventory", str(p), state="INFORMATIONAL"))
            continue
        if isinstance(ms.get("super_admin_count"), int) and ms["super_admin_count"] > 2:
            out.append(_i("ms-super-admins", f"{ms['super_admin_count']} super administrators", "medium", "Network-wide control; keep this minimal", p, 0, str(ms["super_admin_count"])))
        if ms.get("registration") in ("all", "blog"):
            out.append(_i("ms-open-registration", f"Network registration mode '{ms['registration']}'", "medium", "Anyone can create sites", p, 0, ms["registration"]))
        if ms.get("upload_plugins_menu") is True:
            out.append(_i("ms-upload-plugins", "Site administrators can upload plugins", "high", "Allows arbitrary PHP on the network", p, 0, "upload_plugins_menu=true"))
        if ms.get("site_admin_unfiltered_html") is True:
            out.append(_i("ms-unfiltered-html", "Site administrators have unfiltered_html", "medium", "", p, 0, "unfiltered_html"))
    return out


@reviewer("WP-INTEG-001")
def wp_integrity(paths, opts=None):
    out: list[Issue] = []
    roots = [Path(x) for x in paths if Path(x).is_dir()]
    sums = [q for x in paths for q in iter_files([x], suffixes=(".json",)) if "checksum" in q.name.lower()]
    if not roots or not sums:
        return [Issue(NA, "Need a WordPress directory and a checksum JSON", "info", "Fetch https://api.wordpress.org/core/checksums/1.0/?version=<ver>&locale=<loc> and save it as checksums.json", "", state="INFORMATIONAL")]
    try:
        doc = json.loads(read(sums[0]))
        cs = doc.get("checksums") or doc
    except ValueError:
        return [Issue(NA, "Checksum file unreadable", "info", str(sums[0]), str(sums[0]), state="INFORMATIONAL")]
    for root in roots:
        if not (root / "wp-includes" / "version.php").exists():
            continue
        known = set()
        for rel, md5 in cs.items():
            if rel.startswith("wp-content/") or not isinstance(md5, str):
                continue
            known.add(rel)
            f = root / rel
            if not f.exists():
                out.append(_i("wp-core-missing", f"Core file missing: {rel}", "low", "Listed in the official checksums but absent", f, 0, rel, "CONFIRMED"))
            elif hashlib.md5(f.read_bytes()).hexdigest() != md5:
                out.append(_i("wp-core-modified", f"Core file modified: {rel}", "high", "MD5 differs from the official checksum for this version", f, 0, rel, "CONFIRMED"))
        for sub in ("wp-admin", "wp-includes"):
            for f in (root / sub).rglob("*.php") if (root / sub).exists() else []:
                rel = str(f.relative_to(root)).replace("\\", "/")
                if rel not in known:
                    out.append(_i("wp-core-extra", f"Unexpected PHP file in core directory: {rel}", "high", "Not part of the official file list", f, 0, rel, "POTENTIAL"))
    return out


@reviewer("WP-WOO-002")
def woo_perms(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".php",)):
        src = read(p)
        for m in re.finditer(r"register_rest_route\s*\((.*?)\)\s*;", src, re.S):
            blk = m.group(1)
            if re.search(r"order|customer|refund|coupon", blk, re.I):
                line = src[:m.start()].count("\n") + 1
                if "permission_callback" not in blk:
                    out.append(_i("woo-route-no-perm", "Order/customer REST route without permission_callback", "high", "WordPress treats a missing callback as public (and warns)", p, line, blk.strip()[:120], "POTENTIAL"))
                elif re.search(r"permission_callback['\"]\s*=>\s*['\"]?__return_true", blk):
                    out.append(_i("woo-route-public", "Order/customer REST route is public (__return_true)", "high", "", p, line, blk.strip()[:120], "POTENTIAL"))
        for m in re.finditer(r"add_action\s*\(\s*['\"]wp_ajax_nopriv_(\w*(?:order|customer|refund)\w*)['\"]", src, re.I):
            out.append(_i("woo-nopriv-ajax", f"Unauthenticated AJAX action '{m.group(1)}' on order data", "high", "", p, src[:m.start()].count("\n") + 1, m.group(0), "POTENTIAL"))
        for m in re.finditer(r"function\s+(\w+)\s*\([^)]*\)\s*\{(.*?)\n\}", src, re.S):
            body = m.group(2)
            if re.search(r"wc_get_order\s*\(\s*\$_(GET|POST|REQUEST)", body) or (re.search(r"wc_get_order\s*\(\s*\$(order_id|id)", body) and re.search(r"\$_(GET|POST|REQUEST)\[['\"](order_id|id)", body)):
                if not re.search(r"current_user_can|get_customer_id|get_current_user_id|check_ajax_referer.*\n.*current_user", body):
                    out.append(_i("woo-order-idor", f"Function {m.group(1)} loads an order from request input without an ownership check", "high", "", p, src[:m.start()].count("\n") + 1, m.group(1), "POTENTIAL"))
    return out


@reviewer("WP-AGENT-001")
def wp_agent(paths, opts=None):
    from ..intel.providers import LocalAdvisoryProvider
    from ..intel.versions import match, Verdict
    out: list[Issue] = []
    advs = None
    af = (opts or {}).get("advisory_file")
    if af:
        try:
            advs = LocalAdvisoryProvider(af)._load()
        except (OSError, ValueError, KeyError) as e:
            out.append(_i("agent-advisory-unavailable", "Advisory file unreadable; version correlation incomplete", "info", str(e), "", 0, "", "INFORMATIONAL"))
    else:
        out.append(_i("agent-no-advisories", "No advisory source supplied; correlation not performed", "info", "No findings here is not evidence the site is up to date", "", 0, "", "INFORMATIONAL"))
    for p in iter_files(paths, suffixes=(".json",)):
        d = _agent_doc(p)
        if not d:
            continue
        from ..wordpress.agent import import_agent_inventory
        inv = import_agent_inventory(d)
        comps = [("core", "wordpress", inv["core_version"])] + [("plugin", x["slug"], x["version"]) for x in inv["plugins"]] + [("theme", x["slug"], x["version"]) for x in inv["themes"]]
        for ct, name, ver in comps:
            for a in advs or []:
                if a.component_type == ct and a.component == name and ver:
                    v, why = match(ver, "exact", a.ranges)
                    if v in (Verdict.AFFECTED, Verdict.POTENTIAL):
                        out.append(_i(f"agent-{a.id}", f"{ct} {name} {ver}: {a.id}", a.severity or "medium", f"{a.title}. {why}. This is an affected-version match, not proof of exploitability.", p, 0, f"{name} {ver}",
                                      "CONFIRMED" if v == Verdict.AFFECTED else "POTENTIAL"))
        pv = inv.get("php_version") or ""
        mm = re.match(r"(\d+)\.(\d+)", pv)
        if mm and (int(mm.group(1)), int(mm.group(2))) < (8, 1):
            out.append(_i("agent-php-eol", f"PHP {pv} is end of life", "medium", "PHP versions below 8.1 no longer receive security fixes (verify against php.net/supported-versions)", p, 0, pv))
        cfg = d.get("config") or {}
        if cfg.get("wp_debug") and cfg.get("wp_debug_display"):
            out.append(_i("agent-debug-display", "WP_DEBUG with display enabled", "medium", "Errors are shown to visitors", p, 0, "WP_DEBUG,WP_DEBUG_DISPLAY"))
        if cfg.get("disallow_file_edit") is False:
            out.append(_i("agent-file-edit", "Dashboard file editor is enabled", "low", "DISALLOW_FILE_EDIT is not set", p, 0, "DISALLOW_FILE_EDIT"))
        if cfg.get("force_ssl_admin") is False:
            out.append(_i("agent-ssl-admin", "FORCE_SSL_ADMIN not set", "low", "", p, 0, "FORCE_SSL_ADMIN"))
        for pl in inv["plugins"]:
            if not pl["active"]:
                out.append(_i("agent-inactive-plugin", f"Inactive plugin installed: {pl['slug']}", "info", "Inactive plugin code is still reachable by direct URL; remove if unused", p, 0, pl["slug"], "INFORMATIONAL"))
    return out
