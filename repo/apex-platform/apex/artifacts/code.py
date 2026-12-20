"""Static pattern reviewers: mobile, desktop, AI applications, smart contracts. Nothing is executed or decompiled;
all findings from these reviewers are indicators (the registry marks the rules STATIC/HEUR so they never reach CONFIRMED)."""
from __future__ import annotations
import ast, json, plistlib, re, zipfile
from pathlib import Path
from .base import Issue, reviewer, iter_files, read, lines, strip_comments, load_data, walk, truthy, falsy
from . import axml

SRC_EXT = (".java", ".kt", ".smali", ".swift", ".m", ".mm", ".js", ".ts", ".jsx", ".tsx", ".py", ".sol", ".xml", ".plist")


def _i(rule, title, sev, detail, p="", line=0, snip="", state="POTENTIAL"):
    return Issue(rule, title, sev, detail, str(p), line, str(snip)[:200], state)


def _ln(src: str, idx: int) -> int:
    return src.count("\n", 0, idx) + 1


def _body(src: str, open_idx: int) -> str:
    depth = 0
    for j in range(open_idx, len(src)):
        c = src[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return src[open_idx:j + 1]
    return src[open_idx:]


# ====================================================================== Android helpers
def manifests(paths) -> list[tuple[Path, axml.El, dict[str, axml.El]]]:
    """Yield (source path, manifest root, {res/xml name: root})."""
    out = []
    for p in iter_files(paths, suffixes=(".apk", ".xml")):
        try:
            if p.suffix.lower() == ".apk":
                with zipfile.ZipFile(p) as z:
                    names = z.namelist()
                    if "AndroidManifest.xml" not in names:
                        continue
                    root = axml.parse(z.read("AndroidManifest.xml"))
                    res = {}
                    for n in names:
                        if n.startswith("res/xml/") and n.endswith(".xml"):
                            try:
                                res[n] = axml.parse(z.read(n))
                            except (ValueError, struct_error):
                                pass
                    out.append((p, root, res))
            elif p.name == "AndroidManifest.xml":
                root = axml.parse(p.read_bytes())
                res = {}
                for q in p.parent.rglob("network_security_config*.xml"):
                    try:
                        res[str(q)] = axml.parse(q.read_bytes())
                    except (ValueError, ET_error):
                        pass
                out.append((p, root, res))
        except (zipfile.BadZipFile, ValueError, struct_error, ET_error):
            continue
    return out


import struct as _s, xml.etree.ElementTree as _ET
struct_error, ET_error = _s.error, _ET.ParseError


def _b(v) -> bool | None:
    if v is None:
        return None
    return str(v).lower() == "true"


@reviewer("MOB-APK-001")
def apk(paths, opts=None):
    out: list[Issue] = []
    for p, root, res in manifests(paths):
        app = next(iter(root.find_all("application")), None)
        uses = next(iter(root.find_all("uses-sdk")), None)
        tsdk = int(uses.attrs.get("targetSdkVersion", 0)) if uses and str(uses.attrs.get("targetSdkVersion", "")).isdigit() else None
        msdk = int(uses.attrs.get("minSdkVersion", 0)) if uses and str(uses.attrs.get("minSdkVersion", "")).isdigit() else None
        if app is not None:
            if _b(app.attrs.get("debuggable")):
                out.append(_i("apk-debuggable", "Application is debuggable", "high", "android:debuggable=true", p, 0, "debuggable=true", "CONFIRMED"))
            ab = _b(app.attrs.get("allowBackup"))
            if ab is True:
                out.append(_i("apk-allow-backup", "Application data can be backed up via adb", "medium", "android:allowBackup=true", p, 0, "allowBackup=true", "CONFIRMED"))
            elif ab is None and (tsdk is None or tsdk < 31):
                out.append(_i("apk-allow-backup-default", "allowBackup not set (defaults to true)", "low", f"targetSdk={tsdk}", p, 0, "allowBackup absent", "POTENTIAL"))
            ct = _b(app.attrs.get("usesCleartextTraffic"))
            if ct is True:
                out.append(_i("apk-cleartext", "Cleartext HTTP traffic permitted", "medium", "android:usesCleartextTraffic=true", p, 0, "usesCleartextTraffic=true", "CONFIRMED"))
            elif ct is None and tsdk is not None and tsdk < 28 and "networkSecurityConfig" not in app.attrs:
                out.append(_i("apk-cleartext-default", "Cleartext traffic allowed by default for this targetSdk", "medium", f"targetSdk={tsdk} (<28)", p, 0, f"targetSdk={tsdk}", "POTENTIAL"))
            if _b(app.attrs.get("testOnly")):
                out.append(_i("apk-testonly", "Package is marked testOnly", "medium", "", p, 0, "testOnly=true", "CONFIRMED"))
        if msdk is not None and msdk < 24:
            out.append(_i("apk-min-sdk", f"minSdkVersion {msdk} supports unsupported Android versions", "low", "", p, 0, f"minSdk={msdk}", "CONFIRMED"))
        for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
            for c in root.find_all(kind):
                nm = c.attrs.get("name", "?")
                exported = _b(c.attrs.get("exported"))
                filters = c.find_all("intent-filter")
                launcher = any("android.intent.action.MAIN" in str(a.attrs.get("name")) for f in filters for a in f.children) and \
                    any("LAUNCHER" in str(a.attrs.get("name")) for f in filters for a in f.children)
                implicit = exported is None and bool(filters) and (tsdk is None or tsdk < 31)
                if (exported or implicit) and not launcher and not c.attrs.get("permission"):
                    sev = "high" if kind == "provider" and _b(c.attrs.get("grantUriPermissions")) else "medium"
                    out.append(_i("apk-exported", f"Exported {kind} without permission: {nm}", sev, "exported explicitly" if exported else "exported implicitly through an intent filter", p, 0, nm,
                                  "CONFIRMED" if exported else "POTENTIAL"))
        for name, nsc in res.items():
            for e in nsc.iter():
                if e.tag in ("base-config", "domain-config") and _b(e.attrs.get("cleartextTrafficPermitted")):
                    out.append(_i("apk-nsc-cleartext", "Network security config permits cleartext", "medium", name, p, 0, "cleartextTrafficPermitted=true", "CONFIRMED"))
                if e.tag == "certificates" and e.attrs.get("src") == "user":
                    out.append(_i("apk-nsc-user-ca", "Network security config trusts user-installed CAs", "medium", name, p, 0, "certificates src=user", "CONFIRMED"))
    return out


# ====================================================================== iOS
@reviewer("MOB-IPA-001")
def ipa(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".ipa", ".plist", ".xcent")):
        plists: list[tuple[str, dict]] = []
        try:
            if p.suffix.lower() == ".ipa":
                with zipfile.ZipFile(p) as z:
                    for n in z.namelist():
                        if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n) or n.endswith((".xcent", "archived-expanded-entitlements.xcent")):
                            plists.append((n, plistlib.loads(z.read(n))))
            else:
                plists.append((p.name, plistlib.loads(p.read_bytes())))
        except (zipfile.BadZipFile, plistlib.InvalidFileException, ValueError, Exception):
            continue
        for name, d in plists:
            ats = d.get("NSAppTransportSecurity") or {}
            if ats.get("NSAllowsArbitraryLoads") is True:
                out.append(_i("ipa-ats-off", "App Transport Security allows arbitrary loads", "high", "NSAllowsArbitraryLoads=true", p, 0, name, "CONFIRMED"))
            if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
                out.append(_i("ipa-ats-webcontent", "ATS exception for web content", "medium", "NSAllowsArbitraryLoadsInWebContent=true", p, 0, name, "CONFIRMED"))
            for dom, ex in (ats.get("NSExceptionDomains") or {}).items():
                if ex.get("NSExceptionAllowsInsecureHTTPLoads") or ex.get("NSTemporaryExceptionAllowsInsecureHTTPLoads"):
                    out.append(_i("ipa-ats-domain", f"ATS permits HTTP to {dom}", "medium", "", p, 0, dom, "CONFIRMED"))
            for t in d.get("CFBundleURLTypes") or []:
                for sc in t.get("CFBundleURLSchemes") or []:
                    out.append(_i("ipa-url-scheme", f"Custom URL scheme '{sc}'", "low", "Custom schemes can be claimed by other apps; prefer universal links", p, 0, sc, "INFORMATIONAL"))
            if d.get("UIFileSharingEnabled") is True:
                out.append(_i("ipa-file-sharing", "File sharing enabled", "low", "Documents are exposed through iTunes/Finder", p, 0, name, "CONFIRMED"))
            if d.get("get-task-allow") is True:
                out.append(_i("ipa-get-task-allow", "get-task-allow entitlement is true", "high", "Debugger can attach; expected only in development builds", p, 0, name, "CONFIRMED"))
            for g in d.get("keychain-access-groups") or []:
                if str(g).endswith(".*"):
                    out.append(_i("ipa-keychain-wildcard", "Wildcard keychain access group", "low", str(g), p, 0, str(g), "CONFIRMED"))
    return out


# ====================================================================== WebView / deep links / storage
def _code_files(paths, exts):
    for p in iter_files(paths, suffixes=exts):
        yield p, p.suffix.lower()


@reviewer("MOB-WEBVIEW-001")
def webview(paths, opts=None):
    out: list[Issue] = []
    for p, root, _ in manifests(paths):
        for act in root.find_all("activity") + root.find_all("activity-alias"):
            for f in act.find_all("intent-filter"):
                cats = {str(c.attrs.get("name")) for c in f.find_all("category")}
                if "android.intent.category.BROWSABLE" not in cats:
                    continue
                for d in f.find_all("data"):
                    sch = d.attrs.get("scheme")
                    if sch in ("http", "https") and not _b(f.attrs.get("autoVerify")):
                        out.append(_i("deeplink-unverified", f"Browsable {sch} link in {act.attrs.get('name')} is not auto-verified", "medium", "Without assetlinks verification another app can claim the link", p, 0, str(act.attrs.get("name")), "POTENTIAL"))
                    elif sch and sch not in ("http", "https"):
                        out.append(_i("deeplink-custom", f"Browsable custom scheme '{sch}' in {act.attrs.get('name')}", "low", "Validate all deep-link input", p, 0, str(act.attrs.get("name")), "POTENTIAL"))
    rules_java = [
        (r"setAllowUniversalAccessFromFileURLs\s*\(\s*true", "webview-universal-file", "WebView allows universal access from file URLs", "high"),
        (r"setAllowFileAccessFromFileURLs\s*\(\s*true", "webview-file-from-file", "WebView allows file access from file URLs", "high"),
        (r"setAllowFileAccess\s*\(\s*true", "webview-file-access", "WebView file access enabled", "medium"),
        (r"setWebContentsDebuggingEnabled\s*\(\s*true", "webview-debug", "WebView remote debugging enabled", "low"),
        (r"loadUrl\s*\([^;]*(getIntent\s*\(\)|getData\s*\(\)|getStringExtra)", "webview-intent-url", "WebView loads a URL taken from an intent", "medium"),
    ]
    for p, ext in _code_files(paths, (".java", ".kt", ".smali", ".swift", ".m", ".mm")):
        src = strip_comments(read(p), ("//",) if ext != ".smali" else ("#",))
        if ext in (".java", ".kt", ".smali"):
            js = re.search(r"setJavaScriptEnabled\s*\(\s*true|setJavaScriptEnabled.*0x1", src)
            iface = re.search(r"addJavascriptInterface\s*\(", src)
            if js and iface:
                out.append(_i("webview-js-interface", "WebView enables JavaScript and exposes a native interface", "high", "addJavascriptInterface with JavaScript enabled; any injected script reaches the bridge", p, _ln(src, iface.start()), src[iface.start():iface.start() + 80]))
            for rx, rule, title, sev in rules_java:
                m = re.search(rx, src)
                if m:
                    out.append(_i(rule, title, sev, "", p, _ln(src, m.start()), src[m.start():m.start() + 80]))
            m = re.search(r"onReceivedSslError\s*\([^)]*\)\s*\{[^}]*\.proceed\s*\(", src, re.S)
            if m:
                out.append(_i("webview-ssl-proceed", "WebView ignores TLS errors", "high", "onReceivedSslError calls proceed()", p, _ln(src, m.start()), "onReceivedSslError -> proceed()"))
        else:
            m = re.search(r"\bUIWebView\b", src)
            if m:
                out.append(_i("webview-uiwebview", "Deprecated UIWebView in use", "medium", "", p, _ln(src, m.start()), "UIWebView"))
            m = re.search(r"evaluateJavaScript\s*\(\s*(?:\"[^\"]*\"\s*\+|\"[^\"]*\\\()", src)
            if m:
                out.append(_i("webview-eval-concat", "evaluateJavaScript with concatenated input", "medium", "", p, _ln(src, m.start()), src[m.start():m.start() + 80]))
    return out


@reviewer("MOB-STORE-001")
def storage(paths, opts=None):
    out: list[Issue] = []
    for p, root, _ in manifests(paths):
        app = next(iter(root.find_all("application")), None)
        if app is not None and _b(app.attrs.get("allowBackup")):
            out.append(_i("store-allow-backup", "Backups enabled for application data", "medium", "android:allowBackup=true", p, 0, "allowBackup=true", "CONFIRMED"))
    sens = r"(password|passwd|pin|token|secret|api[_-]?key|credential)"
    for p, ext in _code_files(paths, (".java", ".kt", ".smali", ".swift", ".m", ".mm")):
        src = strip_comments(read(p), ("//",) if ext != ".smali" else ("#",))
        pats = [
            (r"MODE_WORLD_(READABLE|WRITEABLE)", "store-world", "World-accessible file mode", "high"),
            (r"getSharedPreferences\([^)]*\)[\s\S]{0,300}?put(String)?\s*\(\s*[\"'][^\"']*" + sens, "store-prefs-secret", "Sensitive value written to SharedPreferences", "medium"),
            (r"(getExternalStorageDirectory|getExternalFilesDir|Environment\.DIRECTORY_)", "store-external", "Data written to external storage", "medium"),
            (r"Log\.[dviwe]\s*\([^;]*" + sens, "store-log-secret", "Sensitive value written to the system log", "medium"),
            (r"UserDefaults\.standard\.set\([^)]*forKey:\s*\"[^\"]*" + sens, "store-userdefaults-secret", "Sensitive value stored in UserDefaults", "high"),
            (r"kSecAttrAccessibleAlways", "store-keychain-always", "Keychain item accessible while device is locked", "high"),
            (r"NSFileProtectionNone", "store-fileprotection-none", "File protection disabled", "medium"),
            (r"NSLog\s*\([^;]*" + sens, "store-nslog-secret", "Sensitive value written to the log", "medium"),
        ]
        for rx, rule, title, sev in pats:
            m = re.search(rx, src, re.I)
            if m:
                out.append(_i(rule, title, sev, "", p, _ln(src, m.start()), src[m.start():m.start() + 100].replace("\n", " ")))
        if re.search(r"SQLiteOpenHelper|openOrCreateDatabase", src) and not re.search(r"sqlcipher|SupportFactory", src, re.I) and re.search(sens, src, re.I):
            out.append(_i("store-sqlite-plain", "Unencrypted SQLite database in a file that handles sensitive names", "low", "No SQLCipher use seen in this file", p, 0, "SQLiteOpenHelper"))
    return out


# ====================================================================== Electron
@reviewer("DESK-ELEC-001")
def electron(paths, opts=None):
    out: list[Issue] = []
    rules = [
        (r"nodeIntegration\s*:\s*true", "elec-node-integration", "nodeIntegration enabled", "high"),
        (r"contextIsolation\s*:\s*false", "elec-no-context-isolation", "contextIsolation disabled", "high"),
        (r"webSecurity\s*:\s*false", "elec-no-websecurity", "webSecurity disabled", "high"),
        (r"allowRunningInsecureContent\s*:\s*true", "elec-insecure-content", "Insecure content allowed", "high"),
        (r"sandbox\s*:\s*false", "elec-no-sandbox", "Renderer sandbox disabled", "medium"),
        (r"enableRemoteModule\s*:\s*true", "elec-remote-module", "remote module enabled", "medium"),
        (r"nodeIntegrationInSubFrames\s*:\s*true", "elec-node-subframes", "Node integration in sub-frames", "medium"),
        (r"webviewTag\s*:\s*true", "elec-webview-tag", "webview tag enabled", "medium"),
        (r"appendSwitch\s*\(\s*['\"](disable-web-security|ignore-certificate-errors)['\"]", "elec-switch", "Dangerous Chromium switch", "high"),
        (r"setCertificateVerifyProc\s*\([^)]*=>\s*\{?\s*[a-z]+\s*\(\s*0\s*\)", "elec-cert-bypass", "Certificate verification bypassed", "high"),
        (r"loadURL\s*\(\s*['\"]http://(?!localhost|127\.0\.0\.1)", "elec-http-load", "Remote content loaded over HTTP", "medium"),
    ]
    for p, ext in _code_files(paths, (".js", ".ts", ".mjs", ".cjs")):
        src = strip_comments(read(p))
        for rx, rule, title, sev in rules:
            for m in re.finditer(rx, src):
                out.append(_i(rule, title, sev, "Explicit option literal", p, _ln(src, m.start()), src[m.start():m.start() + 80]))
        for m in re.finditer(r"shell\.openExternal\s*\(([^)]*)\)", src):
            arg = m.group(1).strip()
            if re.match(r"['\"]https://", arg):
                continue
            ctx = src[max(0, m.start() - 300):m.start()]
            if not re.search(r"startsWith\(['\"]https?:|new URL\(|protocol\s*[=!]==|allowlist|isSafe", ctx):
                out.append(_i("elec-open-external", "shell.openExternal on a value without visible validation", "medium", "Can launch arbitrary protocol handlers", p, _ln(src, m.start()), m.group(0)))
    return out


@reviewer("DESK-UPD-001")
def updates(paths, opts=None):
    out: list[Issue] = []
    local = r"(localhost|127\.0\.0\.1)"
    for p in iter_files(paths):
        n = p.name.lower()
        try:
            if n in ("app-update.yml", "dev-app-update.yml", "electron-builder.yml", "electron-builder.yaml", "electron-builder.json", "package.json"):
                d = load_data(p) if n != "package.json" else json.loads(read(p))
                for path, k, v in walk(d):
                    if k in ("url", "feedurl", "feed") and isinstance(v, str) and v.startswith("http://") and not re.match(r"http://" + local, v):
                        out.append(_i("upd-http-feed", "Update feed uses HTTP", "high", v, p, 0, f"{k}: {v}", "CONFIRMED"))
                    if k == "verifyUpdateCodeSignature" and v is False:
                        out.append(_i("upd-no-verify", "Update code-signature verification disabled", "high", path, p, 0, f"{k}: false", "CONFIRMED"))
                    if k == "allowDowngrade" and v is True:
                        out.append(_i("upd-downgrade", "Update downgrade allowed", "medium", path, p, 0, f"{k}: true", "CONFIRMED"))
            elif n.endswith(".plist"):
                d = plistlib.loads(p.read_bytes())
                feed = d.get("SUFeedURL")
                if feed:
                    if str(feed).startswith("http://"):
                        out.append(_i("upd-sparkle-http", "Sparkle feed uses HTTP", "high", str(feed), p, 0, "SUFeedURL", "CONFIRMED"))
                    if not d.get("SUPublicEDKey") and not d.get("SUPublicDSAKeyFile"):
                        out.append(_i("upd-sparkle-nokey", "Sparkle update signing key missing", "high", "No SUPublicEDKey or SUPublicDSAKeyFile", p, 0, "SUFeedURL", "CONFIRMED"))
            elif n.endswith((".js", ".ts")):
                src = strip_comments(read(p))
                for m in re.finditer(r"setFeedURL\s*\(\s*(?:\{[^}]*url\s*:\s*)?['\"](http://(?!" + local + r")[^'\"]+)", src):
                    out.append(_i("upd-http-feed", "Update feed uses HTTP", "high", m.group(1), p, _ln(src, m.start()), m.group(0)[:100], "CONFIRMED"))
        except Exception:
            continue
    return out


@reviewer("DESK-IPC-001")
def ipc(paths, opts=None):
    out: list[Issue] = []
    dangerous = r"child_process|\bexec(?:Sync)?\s*\(|\bspawn(?:Sync)?\s*\(|fs\.(?:writeFile|unlink|rm|rmdir|appendFile)|shell\.openExternal|\beval\s*\("
    for p, ext in _code_files(paths, (".js", ".ts", ".mjs", ".cjs")):
        src = strip_comments(read(p))
        for m in re.finditer(r"exposeInMainWorld\s*\(\s*['\"][^'\"]+['\"]\s*,\s*(\{[^}]*\bipcRenderer\s*[,}]|ipcRenderer\b)", src):
            out.append(_i("ipc-expose-raw", "Preload exposes ipcRenderer to the page", "high", "Any script in the page can send any IPC message", p, _ln(src, m.start()), m.group(0)[:100]))
        for m in re.finditer(r"\(\s*(channel|ch|name)\s*,[^)]*\)\s*=>\s*ipcRenderer\.(invoke|send)\s*\(\s*\1\b", src):
            out.append(_i("ipc-open-channel", "Preload forwards arbitrary channels", "high", "Channel name is caller-controlled", p, _ln(src, m.start()), m.group(0)[:100]))
        for m in re.finditer(r"ipcMain\.(handle|on)\s*\(\s*['\"]([^'\"]+)['\"][^{]*\{", src):
            body = _body(src, m.end() - 1)
            if re.search(dangerous, body) and not re.search(r"senderFrame|sender\.getURL|validateSender|isTrusted|new URL\(", body):
                out.append(_i("ipc-handler-sink", f"IPC handler '{m.group(2)}' reaches a dangerous API without sender validation", "medium", "", p, _ln(src, m.start()), m.group(0)[:100]))
    return out


# ====================================================================== AI applications
UNTRUSTED = r"(user|input|query|question|message|request|prompt|text|doc|document|context|retriev|tool_?output|result|page|email|body)"


@reviewer("AI-PI-001")
def prompt_injection(paths, opts=None):
    out: list[Issue] = []
    for p, ext in _code_files(paths, (".py", ".js", ".ts")):
        src = read(p)
        if ext == ".py":
            pat = [
                r"""["']role["']\s*:\s*["']system["']\s*,\s*["']content["']\s*:\s*f(?:\"\"\"|'''|"|')(?:(?!\"\"\"|'''|").)*?\{[^}]*""" + UNTRUSTED + r"""[^}]*\}""",
                r"""(?:SystemMessage\s*\(\s*content\s*=|system\s*=)\s*f(?:\"\"\"|'''|"|')(?:(?!\"\"\"|'''|").)*?\{[^}]*""" + UNTRUSTED + r"""[^}]*\}""",
                r"""["']role["']\s*:\s*["']system["']\s*,\s*["']content["']\s*:\s*[^,}\n]*(?:\+\s*\w*""" + UNTRUSTED + r"""|\.format\()""",
            ]
        else:
            pat = [r"""role\s*:\s*['"]system['"]\s*,\s*content\s*:\s*`[^`]*\$\{[^}]*""" + UNTRUSTED + r"""[^}]*\}"""]
        hit = False
        for rx in pat:
            m = re.search(rx, src, re.S | re.I)
            if m:
                out.append(_i("pi-system-interp", "Untrusted-looking value interpolated into the system prompt", "high", "Data and instructions share one channel", p, _ln(src, m.start()), m.group(0)[:120].replace("\n", " ")))
                hit = True
                break
        for m in re.finditer(r"""f(?:\"\"\"|'''|"|')(?:(?!\"\"\"|'''|").)*?(?:context|documents?|retrieved)[^\n]{0,40}\{(context|docs?|documents|retrieved\w*)\}(?:(?!\"\"\"|'''|").)*?(?:\"\"\"|'''|"|')""", src, re.S | re.I):
            if not re.search(r"<(context|documents?)>|^-{3}|###|\"\"\"\s*\n", m.group(0)) and not hit:
                out.append(_i("pi-retrieved-undelimited", "Retrieved text placed in the prompt without delimiters", "low", "Retrieved documents can carry instructions; wrap and label them", p, _ln(src, m.start()), m.group(0)[:120].replace("\n", " ")))
                break
    return out


@reviewer("AI-AGENT-001")
def agent_perms(paths, opts=None):
    out: list[Issue] = []
    risky_hi = {"shell", "exec", "bash", "code_exec", "python", "eval", "delete", "payment", "transfer", "file_delete", "run_command", "terminal"}
    risky_md = {"file_write", "write_file", "http", "fetch", "network", "email", "send_email", "sql", "database", "browser", "upload"}
    for p, d in _docs(paths):
        tools = d.get("tools") if isinstance(d, dict) else None
        if not isinstance(tools, list):
            continue
        creds: dict[str, list[str]] = {}
        for t in tools:
            if not isinstance(t, dict):
                continue
            nm = str(t.get("name", "?"))
            caps = {str(x).lower() for x in (t.get("capabilities") or [])} | {nm.lower()}
            approval = t.get("requires_approval")
            if caps & risky_hi and approval is not True:
                out.append(_i("agent-hi-no-approval", f"Tool '{nm}' can act destructively without human approval", "high", f"capabilities={sorted(caps & risky_hi)}", p, 0, nm, "CONFIRMED"))
            elif caps & risky_md and approval is not True:
                out.append(_i("agent-md-no-approval", f"Tool '{nm}' has side effects without human approval", "medium", f"capabilities={sorted(caps & risky_md)}", p, 0, nm, "CONFIRMED"))
            if "*" in [str(s) for s in (t.get("scopes") or [])]:
                out.append(_i("agent-wildcard-scope", f"Tool '{nm}' has wildcard scopes", "high", "", p, 0, nm, "CONFIRMED"))
            if caps & risky_hi and t.get("sandbox") is False:
                out.append(_i("agent-no-sandbox", f"Tool '{nm}' executes code outside a sandbox", "high", "", p, 0, nm, "CONFIRMED"))
            if t.get("allow_network") is True and not t.get("allowed_domains"):
                out.append(_i("agent-open-network", f"Tool '{nm}' can reach any network destination", "medium", "", p, 0, nm, "CONFIRMED"))
            if t.get("credentials"):
                creds.setdefault(str(t["credentials"]), []).append(nm)
        for c, ts in creds.items():
            if len(ts) > 1 and (c.lower() in ("shared", "default") or "shared" in c.lower()):
                out.append(_i("agent-shared-creds", f"{len(ts)} tools share one credential", "medium", ", ".join(ts), p, 0, c, "CONFIRMED"))
    return out


def _docs(paths):
    for p in iter_files(paths, suffixes=(".json", ".yaml", ".yml")):
        try:
            yield p, load_data(p)
        except Exception:
            continue


def _call_spans(src: str, name_rx: str):
    for m in re.finditer(name_rx, src):
        i, depth = m.end() - 1, 0
        for j in range(i, min(len(src), i + 2000)):
            if src[j] == "(":
                depth += 1
            elif src[j] == ")":
                depth -= 1
                if depth == 0:
                    yield m, src[i:j + 1]
                    break


@reviewer("AI-RAG-001")
def rag(paths, opts=None):
    out: list[Issue] = []
    for p, ext in _code_files(paths, (".py", ".js", ".ts")):
        src = strip_comments(read(p), ("#",) if ext == ".py" else ("//",), block=ext != ".py")
        for m, args in _call_spans(src, r"\b(?:vector_?store|vectorstore|index|collection|retriever|chroma\w*|pinecone\w*|qdrant\w*|weaviate\w*|store|db)\w*\.(?:similarity_search\w*|query|search|get_relevant_documents|invoke)\s*\("):
            if not re.search(r"filter|where|namespace|tenant|user_id|metadata|must=", args, re.I):
                out.append(_i("rag-no-filter", "Vector store query without tenant/user filter", "medium", "Every caller searches the same corpus", p, _ln(src, m.start()), (m.group(0) + args)[:120].replace("\n", " ")))
    for p, d in _docs(paths):
        if isinstance(d, dict):
            for path, k, v in walk(d):
                if re.sub(r"[^a-z]", "", k.lower()) in ("tenantisolation", "peruserfilter", "enforcefilters", "aclfiltering") and (falsy(v) or str(v).lower() == "none"):
                    out.append(_i("rag-isolation-off", "Retrieval isolation disabled in configuration", "medium", path, p, 0, f"{k}: {v}", "CONFIRMED"))
    return out


LLM_CALL = re.compile(r"(?:chat\.completions\.create|completions\.create|messages\.create|\.generate_content|\.invoke|\.predict|\bllm\(|\bchat\(|\.complete\()")


def _py_sinks(tree: ast.AST):
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        tainted: set[str] = set()
        for st in ast.walk(fn):
            if isinstance(st, ast.Assign):
                try:
                    rhs = ast.unparse(st.value)
                except Exception:
                    continue
                names = {n.id for n in ast.walk(st.value) if isinstance(n, ast.Name)}
                if LLM_CALL.search(rhs) or (names & tainted):
                    for t in st.targets:
                        for n in ast.walk(t):
                            if isinstance(n, ast.Name):
                                tainted.add(n.id)
        if not tainted:
            continue
        for c in ast.walk(fn):
            if isinstance(c, ast.Call):
                try:
                    fname = ast.unparse(c.func)
                except Exception:
                    continue
                if fname in ("eval", "exec", "os.system", "render_template_string", "Markup", "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output") or fname.endswith((".execute", ".executescript")):
                    used = {n.id for a in c.args for n in ast.walk(a) if isinstance(n, ast.Name)} | {n.id for k in c.keywords for n in ast.walk(k.value) if isinstance(n, ast.Name)}
                    if used & tainted:
                        yield c.lineno, fname, fn.name


@reviewer("AI-OUT-001")
def llm_output(paths, opts=None):
    out: list[Issue] = []
    for p, ext in _code_files(paths, (".py", ".js", ".ts")):
        src = read(p)
        if ext == ".py":
            try:
                tree = ast.parse(src)
            except SyntaxError:
                continue
            for ln, fname, fn in _py_sinks(tree):
                out.append(_i("out-sink", f"Model output reaches {fname}() in {fn}()", "high", "Treat model output as untrusted input", p, ln, f"{fname}(...)"))
        else:
            for m in re.finditer(r"(?:const|let|var)\s+(\w+)\s*=\s*await\s+[^;]*(?:completions\.create|messages\.create|\.invoke|generate)[^;]*;", src):
                v = m.group(1)
                tail = src[m.end():m.end() + 1200]
                s = re.search(rf"(eval\s*\([^)]*\b{v}\b|\.innerHTML\s*=[^;]*\b{v}\b|child_process[^;]*\b{v}\b|exec\w*\s*\([^)]*\b{v}\b|dangerouslySetInnerHTML[^}}]*\b{v}\b)", tail)
                if s:
                    out.append(_i("out-sink", "Model output reaches a code or HTML sink", "high", "", p, _ln(src, m.end() + s.start()), s.group(0)[:100]))
    return out


# ====================================================================== Solidity
def _contracts(src: str):
    for m in re.finditer(r"\b(?:abstract\s+)?contract\s+(\w+)([^{]*)\{", src):
        yield m.group(1), m.group(2), _body(src, m.end() - 1), m.start()


def _functions(body: str):
    for m in re.finditer(r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)(\{)", body):
        yield m.group(1), m.group(2), m.group(3), _body(body, m.end() - 1), m.start()


@reviewer("BC-REENT-001")
def reentrancy(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".sol",)):
        src = strip_comments(read(p))
        pr = re.search(r"pragma\s+solidity\s*[\^>=<~ ]*0\.([4-7])\.", src)
        if pr and "SafeMath" not in src:
            out.append(_i("sol-old-arith", "Solidity <0.8 without SafeMath (unchecked arithmetic)", "medium", f"pragma 0.{pr.group(1)}.x", p, _ln(src, pr.start()), pr.group(0)))
        for cname, _, cbody, cstart in _contracts(src):
            state = set(re.findall(r"^\s*(?:mapping\s*\([^;]*\)|[\w\[\]\.]+)\s+(?:public\s+|private\s+|internal\s+)*(\w+)\s*(?:=[^;]*)?;", cbody, re.M))
            for fname, params, mods, fbody, fstart in _functions(cbody):
                base = _ln(src, cstart) + cbody[:fstart].count("\n")
                if re.search(r"\b(view|pure)\b", mods):
                    continue
                call = re.search(r"\.call\s*\{\s*value\s*:|\.call\.value\s*\(", fbody)
                if call and "nonReentrant" not in mods:
                    after = fbody[call.end():]
                    for w in re.finditer(r"\b(\w+)(?:\[[^\]]*\])*\s*(?:=(?!=)|\+=|-=|\*=|/=)", after):
                        if w.group(1) in state:
                            out.append(_i("sol-reentrancy", f"{cname}.{fname}: state '{w.group(1)}' updated after an external value call", "high", "Checks-effects-interactions violated", p, base + fbody[:call.start()].count("\n"), fbody[call.start():call.start() + 60]))
                            break
                if re.search(r"\b(?:require|if)\s*\(\s*tx\.origin\b", fbody):
                    out.append(_i("sol-tx-origin", f"{cname}.{fname}: tx.origin used for authorization", "high", "Phishable through a malicious intermediary contract", p, base, "tx.origin"))
                for d in re.finditer(r"(\w+)\.delegatecall\s*\(", fbody):
                    if re.search(rf"\b{re.escape(d.group(1))}\b", params):
                        out.append(_i("sol-delegatecall-param", f"{cname}.{fname}: delegatecall to a caller-supplied address", "high", "", p, base + fbody[:d.start()].count("\n"), d.group(0)))
                for u in re.finditer(r"^\s*[\w\.\[\]]+\.(?:call|send|delegatecall)\s*(?:\{[^}]*\})?\s*\(", fbody, re.M):
                    out.append(_i("sol-unchecked-call", f"{cname}.{fname}: return value of low-level call ignored", "medium", "A failed call is silently ignored", p, base + fbody[:u.start()].count("\n"), u.group(0).strip()))
                if re.search(r"\bselfdestruct\s*\(|\bsuicide\s*\(", fbody):
                    out.append(_i("sol-selfdestruct", f"{cname}.{fname}: selfdestruct present", "medium", "Deprecated and dangerous in upgradeable or shared contexts", p, base, "selfdestruct"))
    return out


@reviewer("BC-UPG-001")
def upgradeable(paths, opts=None):
    out: list[Issue] = []
    for p in iter_files(paths, suffixes=(".sol",)):
        src = strip_comments(read(p))
        for cname, inh, cbody, cstart in _contracts(src):
            if not re.search(r"Initializable|UUPSUpgradeable|Upgradeable|Proxy", inh) and "initialize(" not in cbody:
                continue
            base = _ln(src, cstart)
            for fname, params, mods, fbody, fstart in _functions(cbody):
                ln = base + cbody[:fstart].count("\n")
                if fname in ("initialize", "init") and not re.search(r"initializer|reinitializer|onlyInitializing|onlyOwner|onlyRole", mods) and not re.search(r"require\s*\(\s*!\s*initialized|initialized\s*==\s*false|_initialized", fbody):
                    out.append(_i("upg-open-initialize", f"{cname}.{fname}: no initializer guard", "high", "Anyone can call it first and take ownership", p, ln, f"function {fname}({params.strip()}){mods.strip()[:40]}"))
                if fname == "_authorizeUpgrade" and not re.search(r"only\w+|require\s*\(", mods + fbody):
                    out.append(_i("upg-open-authorize", f"{cname}: _authorizeUpgrade has no access control", "critical", "Anyone can upgrade the implementation", p, ln, "_authorizeUpgrade"))
                if re.search(r"\bselfdestruct\s*\(|\bdelegatecall\s*\(", fbody) and fname != "_delegate" and "Proxy" not in inh:
                    out.append(_i("upg-impl-destruct", f"{cname}.{fname}: selfdestruct/delegatecall in an upgradeable implementation", "high", "Can brick or take over the proxy", p, ln, "selfdestruct/delegatecall"))
            cons = re.search(r"\bconstructor\s*\([^)]*\)[^{]*\{", cbody)
            if cons:
                cb = _body(cbody, cons.end() - 1)
                if "_disableInitializers" not in cb and cb.strip("{} \n\t"):
                    out.append(_i("upg-constructor", f"{cname}: constructor sets state in an upgradeable contract", "medium", "Constructor state is not part of proxy storage", p, base + cbody[:cons.start()].count("\n"), "constructor(...)"))
            if "Initializable" in inh and re.search(r"^\s*(?:uint\d*|address|bool|bytes\d*|mapping)[^;(]*;", cbody, re.M) and "__gap" not in cbody:
                out.append(_i("upg-no-gap", f"{cname}: no storage gap", "low", "Adding variables in a later version can corrupt storage of derived contracts", p, base, "__gap absent"))
    return out
