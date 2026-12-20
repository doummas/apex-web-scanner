"""Configuration reviewers: operating systems, identity, databases, firewalls. Offline, read-only."""
from __future__ import annotations
import json, re
from datetime import date, datetime
from pathlib import Path
from .base import Issue, reviewer, iter_files, read, lines, kv_lines, ini, find_line, truthy, falsy, load_data, walk


def _set(issues: list[Issue], rule, title, sev, detail, p: Path, line=0, snip="", state="CONFIRMED"):
    issues.append(Issue(rule, title, sev, detail, str(p), line, snip[:200], state))


# ====================================================================== OS-LNX-001
@reviewer("OS-LNX-001")
def linux(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths):
        n = p.name.lower()
        if n == "sshd_config" or n.endswith("sshd_config"):
            seen_match = False
            for i, k, v in kv_lines(p, sep=r"\s+"):
                if k == "match":
                    seen_match = True      # settings below a Match block are conditional; not reported as global
                if seen_match:
                    continue
                vl = v.lower()
                if k == "permitrootlogin" and vl in ("yes", "without-password", "prohibit-password") and vl == "yes":
                    _set(out, "ssh-root-login", "SSH permits direct root login", "high", "PermitRootLogin yes", p, i, f"{k} {v}")
                elif k == "permitemptypasswords" and vl == "yes":
                    _set(out, "ssh-empty-passwords", "SSH permits empty passwords", "critical", "PermitEmptyPasswords yes", p, i, f"{k} {v}")
                elif k == "passwordauthentication" and vl == "yes":
                    _set(out, "ssh-password-auth", "SSH password authentication enabled", "low", "Key-based authentication is preferred", p, i, f"{k} {v}")
                elif k == "protocol" and vl.startswith("1"):
                    _set(out, "ssh-protocol-1", "SSH protocol 1 enabled", "high", "Protocol 1 is cryptographically broken", p, i, f"{k} {v}")
                elif k == "x11forwarding" and vl == "yes":
                    _set(out, "ssh-x11", "SSH X11 forwarding enabled", "low", "Increases client exposure", p, i, f"{k} {v}")
                elif k == "maxauthtries" and v.isdigit() and int(v) > 6:
                    _set(out, "ssh-maxauthtries", "SSH MaxAuthTries is high", "low", f"MaxAuthTries {v}", p, i, f"{k} {v}")
                elif k in ("ciphers", "macs", "kexalgorithms") and re.search(r"3des|arcfour|blowfish|cbc|hmac-md5|diffie-hellman-group1-sha1|hmac-sha1\b", vl):
                    _set(out, "ssh-weak-crypto", "SSH weak algorithms enabled", "medium", f"{k} lists weak algorithms", p, i, f"{k} {v}")
        elif n == "login.defs":
            for i, k, v in kv_lines(p, sep=r"\s+"):
                if k == "encrypt_method" and v.upper() in ("MD5", "DES"):
                    _set(out, "pw-hash-weak", "Weak password hashing method", "medium", f"ENCRYPT_METHOD {v}", p, i, f"{k} {v}")
                elif k == "pass_max_days" and v.lstrip("-").isdigit() and (int(v) > 365 or int(v) == -1):
                    _set(out, "pw-aging", "Passwords effectively never expire", "low", f"PASS_MAX_DAYS {v}", p, i, f"{k} {v}")
                elif k == "umask" and v in ("000", "002", "0000", "0002", "0"):
                    _set(out, "umask-permissive", "Permissive default umask", "low", f"UMASK {v}", p, i, f"{k} {v}")
        elif n.endswith(".conf") and ("sysctl" in n or "sysctl" in str(p.parent)) or n in ("sysctl.txt", "sysctl-a.txt"):
            for i, raw in enumerate(lines(p), 1):
                m = re.match(r"^\s*([a-z0-9_.\-]+)\s*=\s*(\S+)\s*$", raw, re.I)
                if not m or raw.lstrip().startswith("#"):
                    continue
                k, v = m.group(1), m.group(2)
                if k == "kernel.randomize_va_space" and v in ("0", "1"):
                    _set(out, "sysctl-aslr", "ASLR not fully enabled", "high" if v == "0" else "medium", f"{k}={v} (2 expected)", p, i, raw.strip())
                elif k.endswith("accept_redirects") and v == "1" and "ipv4" in k:
                    _set(out, "sysctl-redirects", "ICMP redirects accepted", "low", f"{k}={v}", p, i, raw.strip())
                elif k == "net.ipv4.tcp_syncookies" and v == "0":
                    _set(out, "sysctl-syncookies", "SYN cookies disabled", "low", f"{k}={v}", p, i, raw.strip())
                elif k == "kernel.kptr_restrict" and v == "0":
                    _set(out, "sysctl-kptr", "Kernel pointers exposed", "low", f"{k}={v}", p, i, raw.strip())
                elif k == "kernel.yama.ptrace_scope" and v == "0":
                    _set(out, "sysctl-ptrace", "Unrestricted ptrace", "low", f"{k}={v}", p, i, raw.strip())
                elif k == "fs.suid_dumpable" and v in ("1", "2"):
                    _set(out, "sysctl-suid-dump", "SUID programs may dump core", "low", f"{k}={v}", p, i, raw.strip())
        elif "perm" in n or n in ("ls-l.txt", "ls.txt"):
            for i, raw in enumerate(lines(p), 1):
                m = re.match(r"^([\-dlcbps][rwxsStT\-]{9})\.?\s+\d+\s+(\S+)\s+(\S+)\s+\d+.*?\s(/\S+)\s*$", raw)
                if not m:
                    continue
                perms, owner, grp, path = m.groups()
                worldw, worldr, grpw = perms[8] in "wt" and perms[8] == "w", perms[7] == "r", perms[5] == "w"
                if path in ("/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/ssh/sshd_config") and (worldw or (grpw and path != "/etc/shadow")):
                    _set(out, "file-perm-write", f"{path} writable by group/other", "critical", perms, p, i, raw.strip())
                elif path in ("/etc/shadow", "/etc/gshadow") and worldr:
                    _set(out, "file-perm-shadow", f"{path} readable by everyone", "critical", perms, p, i, raw.strip())
                elif re.search(r"id_(rsa|ed25519|ecdsa)$|\.pem$|\.key$", path) and (worldr or perms[4] == "r"):
                    _set(out, "file-perm-key", f"Private key {path} readable by others", "high", perms, p, i, raw.strip())
                elif worldw and perms[0] == "-" and path.startswith(("/etc/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")):
                    _set(out, "file-perm-world-writable", f"World-writable system file {path}", "high", perms, p, i, raw.strip())
    return out


# ====================================================================== OS-WIN-001
@reviewer("OS-WIN-001")
def windows(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".inf", ".reg", ".txt")):
        txt = read(p)
        if p.name.lower().endswith(".inf"):
            for i, raw in enumerate(txt.splitlines(), 1):
                m = re.match(r"^\s*([^=;\[]+?)\s*=\s*(.+?)\s*$", raw.replace("\x00", ""))
                if not m:
                    continue
                k, v = m.group(1).strip(), m.group(2).strip().strip('"')
                kl = k.lower()
                val = v.split(",")[-1].strip() if kl.startswith("machine\\") else v
                num = int(val) if re.fullmatch(r"-?\d+", val) else None
                if kl == "minimumpasswordlength" and num is not None and num < 8:
                    _set(out, "win-pw-length", "Minimum password length below 8", "medium", f"MinimumPasswordLength = {num}", p, i, raw.strip())
                elif kl == "passwordcomplexity" and num == 0:
                    _set(out, "win-pw-complexity", "Password complexity disabled", "medium", "PasswordComplexity = 0", p, i, raw.strip())
                elif kl == "lockoutbadcount" and num == 0:
                    _set(out, "win-lockout", "Account lockout disabled", "medium", "LockoutBadCount = 0", p, i, raw.strip())
                elif kl == "enableguestaccount" and num == 1:
                    _set(out, "win-guest", "Guest account enabled", "medium", "EnableGuestAccount = 1", p, i, raw.strip())
                elif kl.endswith("\\lmcompatibilitylevel") and num is not None and num < 3:
                    _set(out, "win-lm-compat", "LAN Manager authentication level allows LM/NTLMv1", "high", f"LmCompatibilityLevel = {num} (5 recommended)", p, i, raw.strip())
                elif kl.endswith("\\restrictanonymous") and num == 0:
                    _set(out, "win-anon", "Anonymous enumeration not restricted", "medium", "RestrictAnonymous = 0", p, i, raw.strip())
                elif kl.endswith("\\enablelua") and num == 0:
                    _set(out, "win-uac", "User Account Control disabled", "high", "EnableLUA = 0", p, i, raw.strip())
                elif kl.endswith("\\nolmhash") and num == 0:
                    _set(out, "win-lmhash", "LM password hashes stored", "medium", "NoLMHash = 0", p, i, raw.strip())
        else:
            for i, raw in enumerate(txt.splitlines(), 1):
                s = raw.strip()
                if re.search(r'"SMB1"\s*=\s*dword:0*1\b', s, re.I):
                    _set(out, "win-smb1", "SMB1 server enabled", "high", "SMB1 = 1", p, i, s)
                elif re.search(r'"EnableFirewall"\s*=\s*dword:0*0\b', s, re.I):
                    _set(out, "win-firewall", "Windows Firewall profile disabled", "high", "EnableFirewall = 0", p, i, s)
                elif re.search(r'"LmCompatibilityLevel"\s*=\s*dword:0*[0-2]\b', s, re.I):
                    _set(out, "win-lm-compat", "LAN Manager authentication level allows LM/NTLMv1", "high", s, p, i, s)
                elif re.search(r'"EnableLUA"\s*=\s*dword:0*0\b', s, re.I):
                    _set(out, "win-uac", "User Account Control disabled", "high", "EnableLUA = 0", p, i, s)
                elif re.search(r'"fDenyTSConnections"\s*=\s*dword:0*0\b', s, re.I):
                    _set(out, "win-rdp", "Remote Desktop enabled", "info", "fDenyTSConnections = 0 (verify NLA and exposure)", p, i, s, "INFORMATIONAL")
                elif re.search(r'"UserAuthentication"\s*=\s*dword:0*0\b', s, re.I):
                    _set(out, "win-rdp-nla", "RDP Network Level Authentication disabled", "high", "UserAuthentication = 0", p, i, s)
    return out


# ====================================================================== OS-MAC-001
@reviewer("OS-MAC-001")
def macos(paths, opts=None):
    out: list[Issue] = []
    rules = [
        (r"System Integrity Protection status:\s*disabled", "mac-sip", "System Integrity Protection disabled", "high"),
        (r"FileVault is Off", "mac-filevault", "FileVault disk encryption is off", "high"),
        (r"Firewall is disabled|State\s*=\s*0\b", "mac-firewall", "Application firewall disabled", "medium"),
        (r"assessments disabled", "mac-gatekeeper", "Gatekeeper assessments disabled", "high"),
        (r"Remote Login:\s*On", "mac-ssh", "Remote Login (SSH) enabled", "low"),
        (r"Automatic Login:\s*(on|enabled)|autoLoginUser", "mac-autologin", "Automatic login enabled", "medium"),
    ]
    for p in iter_files(paths, suffixes=(".txt", ".log", ".out")):
        for i, raw in enumerate(lines(p), 1):
            for rx, rule, title, sev in rules:
                if re.search(rx, raw, re.I):
                    _set(out, rule, title, sev, raw.strip(), p, i, raw.strip())
    return out


# ====================================================================== OS-PATCH-001
EOL = {  # (id, version_id): (label, end of standard support). Snapshot table; verify against vendor lifecycle pages.
    ("ubuntu", "16.04"): ("Ubuntu 16.04 LTS", "2021-04-30"), ("ubuntu", "18.04"): ("Ubuntu 18.04 LTS", "2023-05-31"),
    ("debian", "9"): ("Debian 9", "2022-06-30"), ("debian", "10"): ("Debian 10", "2024-06-30"),
    ("centos", "7"): ("CentOS 7", "2024-06-30"), ("centos", "8"): ("CentOS 8", "2021-12-31"),
}


def _packages(p: Path) -> list[tuple[str, str]]:
    pk = []
    for raw in lines(p):
        s = raw.strip()
        m = re.match(r"^ii\s+(\S+?)(?::\w+)?\s+(\S+)\s", s)            # dpkg -l
        if m:
            pk.append((m.group(1), m.group(2))); continue
        m = re.match(r"^([A-Za-z0-9_.+\-]+?)-(\d[\w.+~]*)-[\w.+~]+\.[\w_]+$", s)   # rpm -qa
        if m:
            pk.append((m.group(1), m.group(2))); continue
        m = re.match(r"^([A-Za-z0-9_.+\-]+)\s*[= ]\s*(\d[\w.+~\-]*)$", s)            # name=version
        if m:
            pk.append((m.group(1), m.group(2)))
    return pk


@reviewer("OS-PATCH-001")
def patch_status(paths, opts=None):
    from ..intel.providers import LocalAdvisoryProvider
    from ..intel.versions import Range, match, Verdict
    opts = opts or {}
    out: list[Issue] = []
    adv_file = opts.get("advisory_file")
    prov = LocalAdvisoryProvider(adv_file) if adv_file else None
    items = None
    if prov:
        try:
            items = prov._load()
        except (OSError, ValueError, KeyError) as e:
            out.append(Issue("advisory-unavailable", "Advisory file unreadable; patch status incomplete", "info", str(e), "", 0, "", "INFORMATIONAL"))
    elif True:
        out.append(Issue("no-advisory-source", "No advisory source supplied; package vulnerability matching not performed", "info",
                         "Absence of findings here does not mean the packages are patched", "", 0, "", "INFORMATIONAL"))
    for p in iter_files(paths):
        n = p.name.lower()
        if n == "os-release":
            kv = {k.upper(): v for _, k, v in kv_lines(p, sep="=")}
            osid, ver = kv.get("ID", "").lower(), kv.get("VERSION_ID", "")
            hit = EOL.get((osid, ver)) or EOL.get((osid, ver.split(".")[0]))
            if hit:
                _set(out, "os-eol", f"{hit[0]} is past end of standard support", "high",
                     f"standard support ended {hit[1]} per the bundled snapshot table; verify against the vendor lifecycle page (extended support may exist)", p, 0, f"ID={osid} VERSION_ID={ver}")
            continue
        if items is None:
            continue
        for name, version in _packages(p):
            for a in items:
                if a.component_type != "package" or a.component != name:
                    continue
                v, why = match(version, "exact", a.ranges)
                if v in (Verdict.AFFECTED, Verdict.POTENTIAL):
                    _set(out, f"pkg-{a.id}", f"{name} {version}: advisory {a.id}", (a.severity or "medium"),
                         f"{a.title}. {why}. Distribution back-ports can fix an issue without changing the upstream version number; verify with the vendor tracker.", p, 0,
                         f"{name} {version}", "CONFIRMED" if v == Verdict.AFFECTED else "POTENTIAL")
    return out


# ====================================================================== ID-AD-001
UAC = {"PASSWD_NOTREQD": 0x20, "DONT_EXPIRE_PASSWORD": 0x10000, "DONT_REQ_PREAUTH": 0x400000, "TRUSTED_FOR_DELEGATION": 0x80000, "ACCOUNTDISABLE": 0x2, "USE_DES_KEY_ONLY": 0x200000}


def _d(s):
    try:
        return datetime.fromisoformat(str(s)[:10]).date()
    except ValueError:
        return None


@reviewer("ID-AD-001")
def active_directory(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".json",)):
        try:
            doc = json.loads(read(p))
        except ValueError:
            continue
        if not isinstance(doc, dict) or ("users" not in doc and "domain" not in doc):
            continue
        exp = _d(doc.get("exported")) or date.today()
        dom = doc.get("domain") or {}
        ml = dom.get("min_pwd_length")
        if isinstance(ml, int) and ml < 12:
            _set(out, "ad-pwd-length", "Domain minimum password length is short", "medium" if ml < 8 else "low", f"min_pwd_length={ml}", p, 0, f"min_pwd_length={ml}")
        if dom.get("lockout_threshold") == 0:
            _set(out, "ad-lockout", "Account lockout threshold disabled", "medium", "lockout_threshold=0", p, 0, "lockout_threshold=0")
        if dom.get("pwd_complexity") is False:
            _set(out, "ad-complexity", "Password complexity disabled", "medium", "pwd_complexity=false", p, 0, "pwd_complexity=false")
        k = _d(dom.get("krbtgt_pwd_last_set"))
        if k and (exp - k).days > 180:
            _set(out, "ad-krbtgt-age", "krbtgt password not rotated in over 180 days", "high", f"{(exp - k).days} days old at export", p, 0, f"krbtgt_pwd_last_set={k}")
        for u in (doc.get("users") or []) + (doc.get("computers") or []):
            name = u.get("sam") or u.get("name") or "?"
            uac = int(u.get("userAccountControl") or 0)
            if uac & UAC["ACCOUNTDISABLE"]:
                continue
            priv = bool(u.get("adminCount"))
            if uac & UAC["DONT_REQ_PREAUTH"]:
                _set(out, "ad-no-preauth", f"{name}: Kerberos pre-authentication not required", "high", "DONT_REQ_PREAUTH set (AS-REP roastable)", p, 0, f"{name} uac={uac}")
            if uac & UAC["PASSWD_NOTREQD"]:
                _set(out, "ad-pwd-notreq", f"{name}: password not required", "high", "PASSWD_NOTREQD set", p, 0, f"{name} uac={uac}")
            if uac & UAC["DONT_EXPIRE_PASSWORD"] and priv:
                _set(out, "ad-priv-noexpire", f"{name}: privileged account with non-expiring password", "medium", "DONT_EXPIRE_PASSWORD on adminCount=1", p, 0, f"{name} uac={uac}")
            if uac & UAC["TRUSTED_FOR_DELEGATION"] and not u.get("is_domain_controller"):
                _set(out, "ad-unconstrained", f"{name}: unconstrained delegation", "high", "TRUSTED_FOR_DELEGATION on a non-DC object", p, 0, f"{name} uac={uac}")
            if uac & UAC["USE_DES_KEY_ONLY"]:
                _set(out, "ad-des", f"{name}: DES-only Kerberos keys", "high", "USE_DES_KEY_ONLY set", p, 0, f"{name} uac={uac}")
            if priv and u.get("servicePrincipalNames"):
                _set(out, "ad-priv-spn", f"{name}: privileged account with SPN (Kerberoastable)", "high", "adminCount=1 and servicePrincipalNames present", p, 0, f"{name} spn={len(u['servicePrincipalNames'])}")
            et = u.get("msDS-SupportedEncryptionTypes")
            if isinstance(et, int) and et and not (et & 0x18):
                _set(out, "ad-no-aes", f"{name}: no AES Kerberos encryption types", "medium", f"msDS-SupportedEncryptionTypes={et}", p, 0, f"{name} et={et}")
    return out


# ====================================================================== ID-ENTRA-001
@reviewer("ID-ENTRA-001")
def entra(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".json",)):
        try:
            d = json.loads(read(p))
        except ValueError:
            continue
        if not isinstance(d, dict) or not ({"conditionalAccessPolicies", "appRegistrations", "securityDefaultsEnabled"} & set(d)):
            continue
        exp = _d(d.get("exported")) or date.today()
        pols = [x for x in d.get("conditionalAccessPolicies", []) if x.get("state") == "enabled"]
        def mfa(x): return "mfa" in ((x.get("grantControls") or {}).get("builtInControls") or [])
        def users(x): return (x.get("conditions") or {}).get("users") or {}
        all_mfa = any(mfa(x) and "All" in (users(x).get("includeUsers") or []) for x in pols)
        admin_mfa = any(mfa(x) and (users(x).get("includeRoles")) for x in pols)
        if not d.get("securityDefaultsEnabled") and not (all_mfa or admin_mfa):
            _set(out, "entra-no-admin-mfa", "No enforced MFA for administrators", "high", "No enabled conditional access policy requires MFA for admin roles or all users, and security defaults are off", p, 0, "conditionalAccessPolicies")
        legacy_blocked = any("block" in ((x.get("grantControls") or {}).get("builtInControls") or []) and
                             set((x.get("conditions") or {}).get("clientAppTypes") or []) & {"exchangeActiveSync", "other"} for x in pols)
        if not legacy_blocked and not d.get("securityDefaultsEnabled"):
            _set(out, "entra-legacy-auth", "Legacy authentication is not blocked", "medium", "No enabled policy blocks legacy client app types", p, 0, "clientAppTypes")
        for x in d.get("conditionalAccessPolicies", []):
            if x.get("state") == "enabledForReportingButNotEnforced" and mfa(x):
                _set(out, "entra-report-only", f"Policy '{x.get('displayName')}' is report-only", "info", "A policy requiring MFA is not enforced", p, 0, x.get("displayName", ""), "INFORMATIONAL")
        for a in d.get("appRegistrations", []):
            nm = a.get("displayName", "?")
            for c in a.get("passwordCredentials", []):
                end = _d(c.get("endDateTime")); st = _d(c.get("startDateTime"))
                if end and end < exp:
                    _set(out, "entra-secret-expired", f"{nm}: expired client secret still registered", "low", f"expired {end}", p, 0, nm)
                elif end and st and (end - st).days > 730:
                    _set(out, "entra-secret-long", f"{nm}: client secret valid for over 2 years", "low", f"{(end - st).days} days", p, 0, nm)
            for u in (a.get("web") or {}).get("redirectUris", []):
                if "*" in u or (u.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)", u)):
                    _set(out, "entra-redirect", f"{nm}: unsafe redirect URI", "medium", u, p, 0, u)
    return out


# ====================================================================== ID-KRB-001
def _secs(v: str) -> int | None:
    m = re.fullmatch(r"(\d+)\s*([smhdw]?)", v.strip().lower())
    if not m:
        return None
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]


@reviewer("ID-KRB-001")
def kerberos(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, names=("krb5.conf",), suffixes=("krb5.conf",)):
        have_realm = False
        for i, raw in enumerate(lines(p), 1):
            m = re.match(r"^\s*([A-Za-z_]+)\s*=\s*(.+?)\s*$", raw)
            if not m or raw.lstrip().startswith(("#", ";")):
                continue
            k, v = m.group(1).lower(), m.group(2)
            if k == "default_realm":
                have_realm = True
            if k == "allow_weak_crypto" and truthy(v):
                _set(out, "krb-weak-crypto", "allow_weak_crypto enabled", "high", "allow_weak_crypto = true", p, i, raw.strip())
            if k in ("default_tkt_enctypes", "default_tgs_enctypes", "permitted_enctypes"):
                vl = v.lower()
                if re.search(r"\bdes\b|des-cbc|des3|des-hmac", vl):
                    _set(out, "krb-des", "DES/3DES Kerberos encryption types permitted", "high", f"{k} = {v}", p, i, raw.strip())
                elif re.search(r"rc4|arcfour", vl):
                    _set(out, "krb-rc4", "RC4 Kerberos encryption types permitted", "medium", f"{k} = {v}", p, i, raw.strip())
            if k == "ticket_lifetime" and (s := _secs(v)) is not None and s > 86400:
                _set(out, "krb-ticket-life", "Ticket lifetime above 24 hours", "low", f"ticket_lifetime = {v}", p, i, raw.strip())
            if k == "renew_lifetime" and (s := _secs(v)) is not None and s > 7 * 86400:
                _set(out, "krb-renew-life", "Renewable lifetime above 7 days", "low", f"renew_lifetime = {v}", p, i, raw.strip())
            if k == "preauth" and falsy(v):
                _set(out, "krb-preauth", "Pre-authentication disabled in configuration", "high", raw.strip(), p, i, raw.strip())
        if not have_realm:
            _set(out, "krb-no-realm", "No default_realm set", "info", "Clients must name a realm explicitly", p, 0, "", "INFORMATIONAL")
    return out


# ====================================================================== ID-MFA-001
@reviewer("ID-MFA-001")
def mfa_sso(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".json",)):
        try:
            d = json.loads(read(p))
        except ValueError:
            continue
        if not isinstance(d, dict) or not ({"mfa", "federation", "legacyProtocols"} & set(d)):
            continue
        mf = d.get("mfa") or {}
        if mf.get("excludedGroups"):
            _set(out, "mfa-exclusions", "Groups excluded from MFA", "medium", ", ".join(map(str, mf["excludedGroups"]))[:150], p, 0, "excludedGroups")
        for b in mf.get("breakGlassAccounts") or []:
            if isinstance(b, dict) and b.get("monitored") is False:
                _set(out, "mfa-breakglass", f"Break-glass account {b.get('name', '?')} is not monitored", "medium", "excluded from MFA without alerting", p, 0, b.get("name", ""))
        for f in d.get("federation") or []:
            dom = f.get("domain", "?")
            if "sha1" in str(f.get("signingAlgorithm", "")).lower():
                _set(out, "fed-sha1", f"{dom}: federation signs with SHA-1", "medium", f"signingAlgorithm={f['signingAlgorithm']}", p, 0, dom)
            if f.get("signedRequests") is False:
                _set(out, "fed-unsigned", f"{dom}: authentication requests are not signed", "medium", "signedRequests=false", p, 0, dom)
            if str(f.get("endpoint", "")).startswith("http://"):
                _set(out, "fed-http", f"{dom}: federation endpoint uses HTTP", "high", f.get("endpoint", ""), p, 0, dom)
        lp = d.get("legacyProtocols") or {}
        on = sorted(k for k, v in lp.items() if v is True)
        if on:
            _set(out, "legacy-protocols", "Legacy authentication protocols enabled", "medium", ", ".join(on), p, 0, "legacyProtocols")
    return out


# ====================================================================== DB-PG-001
@reviewer("DB-PG-001")
def postgres(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, names=("postgresql.conf", "pg_hba.conf")):
        if p.name.lower() == "postgresql.conf":
            for i, k, v in kv_lines(p, sep=r"[\s=]+"):
                v = v.split("#")[0].strip().strip("'\"")
                if k == "listen_addresses" and ("*" in v or "0.0.0.0" in v):
                    _set(out, "pg-listen-all", "PostgreSQL listens on all interfaces", "medium", f"listen_addresses = {v}", p, i, f"{k} = {v}")
                elif k == "ssl" and falsy(v):
                    _set(out, "pg-ssl-off", "PostgreSQL TLS disabled", "medium", "ssl = off", p, i, f"{k} = {v}")
                elif k == "password_encryption" and v.lower() == "md5":
                    _set(out, "pg-md5", "PostgreSQL stores passwords with MD5", "medium", "password_encryption = md5 (scram-sha-256 recommended)", p, i, f"{k} = {v}")
                elif k == "log_connections" and falsy(v):
                    _set(out, "pg-log-conn", "Connection logging disabled", "low", "log_connections = off", p, i, f"{k} = {v}")
                elif k == "fsync" and falsy(v):
                    _set(out, "pg-fsync", "fsync disabled", "medium", "Data loss on crash", p, i, f"{k} = {v}")
        else:
            for i, raw in enumerate(lines(p), 1):
                s = raw.split("#")[0].strip()
                parts = s.split()
                if len(parts) < 4 or parts[0] not in ("host", "hostssl", "hostnossl", "local", "hostgssenc"):
                    continue
                typ = parts[0]
                addr = parts[3] if typ != "local" else ""
                method = parts[-1] if typ == "local" else (parts[5] if len(parts) > 5 and "/" not in parts[4] and not parts[4][0].isdigit() else parts[-1])
                method = method.split("=")[0].lower()
                remote = addr in ("0.0.0.0/0", "::/0", "all") or (addr and not addr.startswith(("127.", "::1")) and typ != "local")
                if method == "trust" and (typ != "local") and remote:
                    _set(out, "pg-trust-remote", "pg_hba.conf trusts remote clients without a password", "critical", s, p, i, s)
                elif method == "trust":
                    _set(out, "pg-trust-local", "pg_hba.conf uses trust authentication", "medium", s, p, i, s)
                elif method == "md5":
                    _set(out, "pg-hba-md5", "pg_hba.conf uses md5 authentication", "low", s, p, i, s)
                if addr in ("0.0.0.0/0", "::/0"):
                    _set(out, "pg-hba-any", "pg_hba.conf allows any address", "medium", s, p, i, s)
                if typ == "hostnossl" and remote:
                    _set(out, "pg-hba-nossl", "pg_hba.conf permits unencrypted remote connections", "medium", s, p, i, s)
    return out


# ====================================================================== DB-MYSQL-001
@reviewer("DB-MYSQL-001")
def mysql(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".cnf",), names=("my.cnf",)):
        for i, raw in enumerate(lines(p), 1):
            s = raw.split("#")[0].strip()
            if not s or s.startswith(("[", ";")):
                continue
            k, _, v = s.partition("=")
            k, v = k.strip().lower().replace("_", "-"), v.strip().strip('"').strip("'")
            if k == "bind-address" and v in ("0.0.0.0", "*", "::"):
                _set(out, "mysql-bind-all", "MySQL binds to all interfaces", "high", f"bind-address = {v}", p, i, s)
            elif k == "skip-grant-tables":
                _set(out, "mysql-skip-grant", "skip-grant-tables enabled", "critical", "Authentication is disabled", p, i, s)
            elif k == "local-infile" and v in ("1", "on", "true", ""):
                _set(out, "mysql-local-infile", "local_infile enabled", "medium", "LOAD DATA LOCAL can read client files", p, i, s)
            elif k == "secure-file-priv" and v == "":
                _set(out, "mysql-secure-file-priv", "secure_file_priv is empty", "medium", "File import/export unrestricted", p, i, s)
            elif k in ("skip-ssl", "ssl") and (k == "skip-ssl" or v in ("0", "off", "false")):
                _set(out, "mysql-no-ssl", "TLS disabled", "medium", s, p, i, s)
            elif k == "old-passwords" and v in ("1", "on"):
                _set(out, "mysql-old-pw", "Legacy password hashing enabled", "high", s, p, i, s)
            elif k == "default-authentication-plugin" and "old" in v:
                _set(out, "mysql-old-auth", "Legacy authentication plugin", "high", s, p, i, s)
            elif k == "symbolic-links" and v in ("1", "on", "yes"):
                _set(out, "mysql-symlinks", "Symbolic links enabled", "low", s, p, i, s)
    return out


# ====================================================================== DB-MONGO / REDIS / ES (config half)
@reviewer("DB-MONGO-001")
def mongo_conf(paths, opts=None):
    import yaml
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=("mongod.conf",), names=("mongod.conf",)):
        try:
            d = yaml.safe_load(read(p)) or {}
        except yaml.YAMLError:
            continue
        net = d.get("net") or {}
        bind = str(net.get("bindIp", "127.0.0.1"))
        ln, snip = find_line(p, r"bindIp")
        if "0.0.0.0" in bind or "::" in bind.replace("::1", ""):
            _set(out, "mongo-bind-all", "MongoDB binds to all interfaces", "high", f"bindIp: {bind}", p, ln, snip)
        sec = d.get("security") or {}
        auth = str(sec.get("authorization", "")).lower()
        if auth == "disabled":
            ln, snip = find_line(p, r"authorization")
            _set(out, "mongo-auth-off", "MongoDB authorization disabled", "high", "security.authorization: disabled", p, ln, snip)
        elif auth != "enabled":
            _set(out, "mongo-auth-absent", "MongoDB authorization not enabled in this file", "high", "security.authorization is absent (default is no access control); it may be set on the command line", p, 0, "", "POTENTIAL")
        if str((net.get("tls") or net.get("ssl") or {}).get("mode", "")).lower() == "disabled":
            _set(out, "mongo-tls-off", "MongoDB TLS disabled", "medium", "net.tls.mode: disabled", p, 0, "")
    return out


def redis_conf(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=("redis.conf",), names=("redis.conf",)):
        has_pass = False
        for i, k, v in kv_lines(p, sep=r"\s+"):
            if k == "protected-mode" and v.lower() == "no":
                _set(out, "redis-protected-off", "Redis protected-mode disabled", "high", "protected-mode no", p, i, f"{k} {v}")
            elif k == "bind" and re.search(r"(^|\s)(0\.0\.0\.0|\*|::)(\s|$)", v):
                _set(out, "redis-bind-all", "Redis binds to all interfaces", "high", f"bind {v}", p, i, f"{k} {v}")
            elif k == "requirepass" and v:
                has_pass = True
            elif k == "enable-debug-command" and v.lower() in ("yes", "local"):
                _set(out, "redis-debug", "Redis DEBUG command enabled", "medium", f"{k} {v}", p, i, f"{k} {v}")
            elif k == "user" and re.match(r"default\b.*\bon\b.*\bnopass\b", v):
                _set(out, "redis-acl-nopass", "Default user has no password", "critical", "user default on nopass", p, i, f"{k} {v}")
        if not has_pass and not any(i.rule == "redis-acl-nopass" for i in out):
            _set(out, "redis-no-requirepass", "No requirepass set in this file", "medium", "Unless an ACL file or external layer enforces auth, clients are unauthenticated", p, 0, "", "POTENTIAL")
    return out


def es_conf(paths, opts=None):
    import yaml
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=("elasticsearch.yml", "opensearch.yml"), names=("elasticsearch.yml", "opensearch.yml")):
        txt = read(p)
        try:
            d = yaml.safe_load(txt) or {}
        except yaml.YAMLError:
            continue
        flat = {}
        def fl(o, pre=""):
            for k, v in (o or {}).items():
                if isinstance(v, dict):
                    fl(v, f"{pre}{k}.")
                else:
                    flat[f"{pre}{k}"] = v
        fl(d)
        def ln(k): return find_line(p, re.escape(k.split(".")[-1]))[0]
        if str(flat.get("xpack.security.enabled", "")).lower() == "false":
            _set(out, "es-security-off", "Elasticsearch security disabled", "high", "xpack.security.enabled: false", p, ln("xpack.security.enabled"), "xpack.security.enabled: false")
        if str(flat.get("plugins.security.disabled", "")).lower() == "true":
            _set(out, "os-security-off", "OpenSearch security plugin disabled", "high", "plugins.security.disabled: true", p, ln("disabled"), "")
        if str(flat.get("network.host", "")) in ("0.0.0.0", "_site_", "::"):
            _set(out, "es-bind-all", "Elasticsearch binds to all interfaces", "medium", f"network.host: {flat['network.host']}", p, ln("network.host"), "")
        if str(flat.get("xpack.security.http.ssl.enabled", "")).lower() == "false":
            _set(out, "es-http-tls-off", "Elasticsearch HTTP TLS disabled", "medium", "xpack.security.http.ssl.enabled: false", p, ln("enabled"), "")
        if str(flat.get("http.cors.allow-origin", "")).strip("'\"") == "*":
            _set(out, "es-cors-any", "Elasticsearch CORS allows any origin", "medium", "http.cors.allow-origin: '*'", p, ln("allow-origin"), "")
    return out


def _combine(*fns):
    def f(paths, opts=None):
        r: list[Issue] = []
        for fn in fns:
            r += fn(paths, opts)
        return r
    return f


REVIEWERS_EXTRA = {}
from .base import REVIEWERS
REVIEWERS["DB-MONGO-001"] = mongo_conf
REVIEWERS["DB-REDIS-001"] = redis_conf
REVIEWERS["DB-ES-001"] = es_conf


# ====================================================================== DB-MSORA-001
@reviewer("DB-MSORA-001")
def mssql_oracle(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths):
        n = p.name.lower()
        if n.endswith(".json"):
            try:
                d = json.loads(read(p))
            except ValueError:
                continue
            if not isinstance(d, dict) or "sp_configure" not in d:
                continue
            sc = {k.lower(): v for k, v in (d.get("sp_configure") or {}).items()}
            for key, rule, title, sev in (("xp_cmdshell", "mssql-xp-cmdshell", "xp_cmdshell enabled", "high"),
                                          ("ole automation procedures", "mssql-ole", "OLE Automation Procedures enabled", "medium"),
                                          ("ad hoc distributed queries", "mssql-adhoc", "Ad Hoc Distributed Queries enabled", "medium"),
                                          ("clr strict security", None, None, None), ("cross db ownership chaining", "mssql-cross-db", "Cross-database ownership chaining enabled", "medium")):
                if rule and sc.get(key) in (1, True):
                    _set(out, rule, title, sev, f"{key} = 1", p, 0, key)
            if sc.get("clr strict security") in (0, False):
                _set(out, "mssql-clr-strict", "CLR strict security disabled", "medium", "clr strict security = 0", p, 0, "")
            for lg in d.get("logins") or []:
                if str(lg.get("name", "")).lower() == "sa" and lg.get("is_disabled") is False:
                    _set(out, "mssql-sa-enabled", "The 'sa' login is enabled", "medium", "Rename or disable sa", p, 0, "sa")
            if str(d.get("authentication_mode", "")).lower() == "mixed":
                _set(out, "mssql-mixed-mode", "Mixed-mode authentication enabled", "low", "SQL logins are permitted alongside Windows auth", p, 0, "")
            if d.get("tls_force_encryption") is False:
                _set(out, "mssql-no-force-encryption", "Force Encryption is off", "medium", "tls_force_encryption=false", p, 0, "")
        elif n in ("listener.ora", "sqlnet.ora"):
            for i, raw in enumerate(lines(p), 1):
                s = raw.strip()
                m = re.match(r"^([A-Za-z_.]+)\s*=\s*\(?\s*([\w,\s]+?)\s*\)?\s*$", s)
                if m:
                    k, v = m.group(1).upper(), m.group(2).upper()
                    if k.startswith("ADMIN_RESTRICTIONS_") and v == "OFF":
                        _set(out, "ora-admin-restrictions", "Listener admin restrictions off", "high", s, p, i, s)
                    elif k == "SQLNET.ENCRYPTION_SERVER" and v == "REJECTED":
                        _set(out, "ora-no-encryption", "Network encryption rejected", "medium", s, p, i, s)
                    elif k == "SQLNET.CRYPTO_CHECKSUM_SERVER" and v == "REJECTED":
                        _set(out, "ora-no-checksum", "Crypto checksum rejected", "low", s, p, i, s)
                    elif k.startswith("SQLNET.ENCRYPTION_TYPES") and re.search(r"\bDES\b|RC4|3DES", v):
                        _set(out, "ora-weak-cipher", "Weak network encryption types", "medium", s, p, i, s)
                    elif k.startswith("SQLNET.ALLOWED_LOGON_VERSION") and v.isdigit() and int(v) < 12:
                        _set(out, "ora-logon-version", "Legacy password versions allowed", "high", s, p, i, s)
                    elif k == "SEC_CASE_SENSITIVE_LOGON" and v == "FALSE":
                        _set(out, "ora-case-insensitive", "Case-insensitive logon", "medium", s, p, i, s)
                if re.search(r"HOST\s*=\s*0\.0\.0\.0", s, re.I):
                    _set(out, "ora-listener-all", "Listener bound to all interfaces", "low", s, p, i, s)
    return out


# ====================================================================== NET-FW-001
ADMIN_PORTS = {"22", "23", "3389", "5900", "3306", "5432", "6379", "27017", "9200", "445", "1433", "1521", "2375"}


@reviewer("NET-FW-001")
def firewall(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths):
        txt = read(p)
        if not re.search(r"^\*filter|^:INPUT|nftables|table (inet|ip) |Status: (active|inactive)|^-A INPUT", txt, re.M):
            continue
        L = txt.splitlines()
        uncond: dict[str, int] = {}
        for i, raw in enumerate(L, 1):
            s = raw.strip()
            m = re.match(r"^:(INPUT|FORWARD)\s+ACCEPT\b", s)
            if m:
                _set(out, "fw-default-accept", f"Default {m.group(1)} policy is ACCEPT", "medium", s, p, i, s)
            m = re.match(r"^-A (\w+)\s+(.*)$", s)
            if m:
                chain, rest = m.groups()
                if chain in uncond:
                    _set(out, "fw-shadowed", f"Rule after an unconditional rule in {chain} is never evaluated", "low", s, p, i, s)
                    continue
                if re.fullmatch(r"-j (ACCEPT|DROP|REJECT)", rest):
                    uncond[chain] = i
                    if chain == "INPUT" and rest.endswith("ACCEPT"):
                        _set(out, "fw-accept-all", "Unconditional INPUT ACCEPT", "high", s, p, i, s)
                    continue
                dp = re.search(r"--dports? (\d+)", rest)
                if chain == "INPUT" and dp and dp.group(1) in ADMIN_PORTS and rest.endswith("-j ACCEPT") and not re.search(r"(^|\s)-s \S+", rest) and "-i lo" not in rest:
                    _set(out, "fw-admin-open", f"Port {dp.group(1)} accepted from any source", "high" if dp.group(1) != "22" else "medium", s, p, i, s)
            if re.search(r"hook input.*policy accept", s):
                _set(out, "fw-default-accept", "nftables input chain policy is accept", "medium", s, p, i, s)
            m = re.search(r"tcp dport (\d+) accept", s)
            if m and m.group(1) in ADMIN_PORTS and "saddr" not in s:
                _set(out, "fw-admin-open", f"Port {m.group(1)} accepted from any source", "high" if m.group(1) != "22" else "medium", s, p, i, s)
            if re.search(r"Default:\s*allow \(incoming\)", s):
                _set(out, "fw-default-accept", "ufw default incoming policy is allow", "high", s, p, i, s)
            m = re.match(r"^(\d+)(/tcp)?\s+ALLOW(?: IN)?\s+Anywhere\b", s)
            if m and m.group(1) in ADMIN_PORTS:
                _set(out, "fw-admin-open", f"Port {m.group(1)} allowed from anywhere (ufw)", "high" if m.group(1) != "22" else "medium", s, p, i, s)
    return out
