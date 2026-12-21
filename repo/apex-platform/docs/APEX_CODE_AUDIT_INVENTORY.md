# APEX code audit inventory

Generated from `git ls-files --cached --others --exclude-standard` on 2026-12-21. Excludes `.venv/`, caches and git-ignored build output. Each row records the file, kind, line count, a short content hash (first 12 hex of SHA-256), the audit status and (for Python) top-level symbols truncated to 160 characters.

Audit status values:
- `REVIEWED_THIS_SESSION`: file was read and/or edited during this session (reading was focused on changed areas; a full line-by-line review of every line is only claimed in `APEX_LINE_BY_LINE_CODE_AUDIT.md` for the files listed there).
- `NOT_STARTED`: no line-by-line audit was performed in this session. Existing automated tests may still cover the file (see test suite), but that is not an audit.
- `GENERATED_OR_UPDATED_THIS_SESSION`: documentation created/updated in this session.

## Totals

| Kind | Files | Lines |
|---|---:|---:|
| (none) | 13 | 39 |
| .apk | 2 | 16 |
| .clean | 1 | 4 |
| .cnf | 2 | 9 |
| .conf | 14 | 48 |
| .csv | 1 | 20 |
| .defs | 2 | 4 |
| .docx | 1 | 170 |
| .inf | 2 | 10 |
| .ipa | 2 | 55 |
| .java | 4 | 29 |
| .log | 2 | 9 |
| .mjs | 2 | 237 |
| .ora | 2 | 2 |
| .pcap | 2 | 6 |
| .pdf | 25 | 10976 |
| .php | 7 | 312 |
| .plist | 2 | 18 |
| .png | 1 | 742 |
| .sarif | 4 | 2044 |
| .sol | 4 | 37 |
| .svg | 1 | 61 |
| .tf | 2 | 20 |
| .ttf | 6 | 10097 |
| .vuln | 1 | 5 |
| .xml | 4 | 28 |
| CSS | 1 | 811 |
| HTML | 26 | 13792 |
| JS | 13 | 1950 |
| JSON | 43 | 71525 |
| Markdown | 55 | 14631 |
| Python | 221 | 40715 |
| SQL | 10 | 518 |
| Shell | 1 | 19 |
| TOML | 1 | 29 |
| Text | 15 | 142 |
| YAML | 22 | 209 |
| **Total** | **517** | **169339** |

Status counts: GENERATED_OR_UPDATED_THIS_SESSION=14, NOT_STARTED=471, REVIEWED_THIS_SESSION=32.

**Audit completeness: INCOMPLETE.** Only the files marked `REVIEWED_THIS_SESSION` were inspected in this session. All `NOT_STARTED` files still require line-by-line review under the section 22 audit requirement.

## (root)

| File | Kind | Lines | SHA-256/12 | Audit status | Top-level symbols |
|---|---|---:|---|---|---|
| `Dockerfile` | (none) | 13 | `4a2001880c6d` | NOT_STARTED |  |
| `README.md` | Markdown | 117 | `6d5398c7b368` | NOT_STARTED |  |
| `conftest.py` | Python | 1 | `abc3cca58837` | NOT_STARTED |  |
| `docker-compose.yml` | YAML | 14 | `a50d11c788cb` | NOT_STARTED |  |
| `pyproject.toml` | TOML | 29 | `12577328492f` | NOT_STARTED |  |

## apex

| File | Kind | Lines | SHA-256/12 | Audit status | Top-level symbols |
|---|---|---:|---|---|---|
| `apex/__init__.py` | Python | 2 | `48deb9c88506` | NOT_STARTED |  |
| `apex/api/__init__.py` | Python | 0 | `e3b0c44298fc` | NOT_STARTED |  |
| `apex/api/app.py` | Python | 661 | `1b225f8796d9` | NOT_STARTED | class ScanRequest; class ProjectRequest; class LookupRequest; class ReviewRequest; class ReportProfileRequest; def create_app; |
| `apex/api/sac_routes.py` | Python | 219 | `473cdf3f4fa9` | NOT_STARTED | class ConfigDoc; class LaunchReq; class ThrottleReq; def _problems; def _guard_document; def register; |
| `apex/api/static/app.css` | CSS | 811 | `61f39d9bf74e` | NOT_STARTED |  |
| `apex/api/static/app.js` | JS | 919 | `61fbaea7662f` | NOT_STARTED |  |
| `apex/api/static/appmap.js` | JS | 291 | `2099b1c7bffa` | NOT_STARTED |  |
| `apex/api/static/fonts/mono-400.ttf` | .ttf | 599 | `44ce4a84f20d` | NOT_STARTED |  |
| `apex/api/static/fonts/mono-500.ttf` | .ttf | 698 | `3386a05f6ece` | NOT_STARTED |  |
| `apex/api/static/fonts/plex-400.ttf` | .ttf | 2718 | `6dbe082463cf` | NOT_STARTED |  |
| `apex/api/static/fonts/plex-500.ttf` | .ttf | 1669 | `6f7a8c4219e0` | NOT_STARTED |  |
| `apex/api/static/fonts/plex-600.ttf` | .ttf | 1785 | `5311c66fd6d0` | NOT_STARTED |  |
| `apex/api/static/fonts/plex-700.ttf` | .ttf | 2628 | `e129a20e8ff7` | NOT_STARTED |  |
| `apex/api/static/index.html` | HTML | 75 | `7dbf9974ad05` | NOT_STARTED |  |
| `apex/api/static/scanascode.js` | JS | 168 | `292806facf5f` | NOT_STARTED |  |
| `apex/api/static/sourceintel.js` | JS | 131 | `8075331154dd` | NOT_STARTED |  |
| `apex/api/static/vpi.js` | JS | 400 | `b0faaf3eddab` | NOT_STARTED |  |
| `apex/appmap.py` | Python | 888 | `26f64b7509a5` | NOT_STARTED | def _norm; def _host; def _path; def _origin; def _nid; def _loopback; def _evidence; def _finding_summary; class _Builder; def _pages; def _resources; def _for |
| `apex/appmap_export.py` | Python | 171 | `1f1750857e61` | NOT_STARTED | def _esc; def _mermaid_id; def mermaid; def svg; def _sitemap_svg; def _graph_svg; |
| `apex/artifacts/__init__.py` | Python | 26 | `839f68b245a0` | NOT_STARTED | def run_reviewer; def notes; def available; |
| `apex/artifacts/axml.py` | Python | 96 | `09a8d8e034e8` | NOT_STARTED | class El; def _strings; def parse; |
| `apex/artifacts/base.py` | Python | 153 | `e0cfd52db4e6` | NOT_STARTED | class Issue; def reviewer; def iter_files; def read; def lines; def mask; def load_data; def kv_lines; def ini; def find_line; def truthy; def falsy; def walk; |
| `apex/artifacts/code.py` | Python | 550 | `b0d2df8caa05` | NOT_STARTED | def _i; def _ln; def _body; def manifests; def _b; def apk; def ipa; def _code_files; def webview; def storage; def electron; def updates; def ipc; def prompt_i |
| `apex/artifacts/platform.py` | Python | 797 | `6d79597fea09` | NOT_STARTED | def _i; def _date; def _docs; def provenance; def _k8s_items; def rbac; def netpol; def aws; def azure; def gcp; def _luhn; def pii_logs; def backups; def wifi; |
| `apex/artifacts/sysconf.py` | Python | 647 | `c5a6a2e146c0` | NOT_STARTED | def _set; def linux; def windows; def macos; def _packages; def patch_status; def _d; def active_directory; def entra; def _secs; def kerberos; def mfa_sso; def |
| `apex/catalogue.py` | Python | 353 | `c83f330f909a` | NOT_STARTED | def _impl; def _plan; def load; def _load_all; def _mark_tested; def _enrich; |
| `apex/catalogue_ext.py` | Python | 279 | `2006d7a5bd23` | REVIEWED_THIS_SESSION | def load_ext; |
| `apex/cli.py` | Python | 842 | `626091306408` | NOT_STARTED | def _scope; def _build_scope; def _print_scan; def _run; def scan; def wp_scan; def sast; def source_projects; def source_history; def source_show; def source_d |
| `apex/cli_config.py` | Python | 316 | `e6520bf0e83d` | NOT_STARTED | def _engine; def _load; def _fail; def _prepare_doc; def _prepare; def init; def config_validate; def config_explain; def config_schema; def config_presets; def |
| `apex/cli_rules.py` | Python | 53 | `43e2bfe7427f` | NOT_STARTED | def _load; def rule_lint; def rule_test; def register; |
| `apex/config.py` | Python | 73 | `46d253b537ca` | NOT_STARTED | class Settings; def get_settings; def reset_settings; |
| `apex/core/__init__.py` | Python | 0 | `e3b0c44298fc` | NOT_STARTED |  |
| `apex/core/baseline.py` | Python | 165 | `897e6a0cafe9` | NOT_STARTED | def normalize_dynamic; def similarity; def content_family; def interference_label; class Baseline; def capture; def differs_from; def is_auth_redirect; def same |
| `apex/core/budget.py` | Python | 53 | `cb6ebf24ee72` | NOT_STARTED | class ResourceBudget; |
| `apex/core/client.py` | Python | 292 | `aeb5d381a9a2` | REVIEWED_THIS_SESSION | class TargetThrottled; def parse_retry_after; class Resp; class ScopedClient; |
| `apex/core/context.py` | Python | 76 | `5315e33a0d7f` | REVIEWED_THIS_SESSION | class ScanContext; |
| `apex/core/findings.py` | Python | 397 | `ca638dfce6c5` | NOT_STARTED | class State; class Severity; class Confidence; class ReviewDisposition; def redact; class Evidence; class DetectionQuality; class Finding; class VerificationPol |
| `apex/core/graph.py` | Python | 98 | `5a8f8993bec9` | NOT_STARTED | class Asset; class Relation; def asset_id; class AssetGraph; |
| `apex/core/network_policy.py` | Python | 203 | `b7710e1ab0b0` | REVIEWED_THIS_SESSION | class DestinationRefused; class ResolvedDestination; def default_resolver; def default_cname_chain; class NetworkPolicy; |
| `apex/core/orchestrator.py` | Python | 150 | `cb751d0dfa5a` | NOT_STARTED | class Module; class Orchestrator; |
| `apex/core/registry.py` | Python | 193 | `cb3385a9277b` | REVIEWED_THIS_SESSION | class TestDef; class Registry; def T; class TestStatus; class TestOutcome; def outcome_for_status; class TestRun; def coverage; |
| `apex/core/risk.py` | Python | 56 | `c22d5e007a46` | NOT_STARTED | class RiskContext; class Priority; def prioritize; |
| `apex/core/scope.py` | Python | 169 | `8a3bee3c2b90` | NOT_STARTED | class Mode; class OutOfScope; class EmergencyStop; class ScopeViolation; def trigger_emergency_stop; def clear_emergency_stop; class AuthorizationProfile; class |
| `apex/db.py` | Python | 68 | `298de18b1b18` | NOT_STARTED | def make_engine; def _migration_files; def migrate; def audit; def purge_older_than; |
| `apex/discovery/__init__.py` | Python | 1 | `91b45d4c4f13` | NOT_STARTED |  |
| `apex/discovery/inventory.py` | Python | 212 | `15ce31c23e51` | NOT_STARTED | def split_url; def classify; def is_sensitive; def body_read_allowed; class Resource; def rid; class Inventory; def diff_snapshots; |
| `apex/discovery/pathdisc.py` | Python | 183 | `412e65cba868` | NOT_STARTED | class Dictionary; def validate_dictionary; def normalise_candidate; class Plan; def plan; class Baseline; def classify_response; |
| `apex/discovery/tree.py` | Python | 164 | `823cc0b3e709` | NOT_STARTED | class Tree; class _Index; def parse_directory_listing; |
| `apex/domains/__init__.py` | Python | 0 | `e3b0c44298fc` | NOT_STARTED |  |
| `apex/domains/iac.py` | Python | 174 | `2882b5e3688f` | NOT_STARTED | def _f; def analyze_dockerfile; def analyze_k8s; def analyze_terraform; def analyze_gha; def analyze_iam; def analyze_path; |
| `apex/domains/sca.py` | Python | 62 | `817ad9f47bcb` | NOT_STARTED | def parse_requirements; def parse_package_lock; def parse_composer_lock; def collect; def query; |
| `apex/edgecases/__init__.py` | Python | 1 | `7684be2a65db` | NOT_STARTED |  |
| `apex/edgecases/engine.py` | Python | 252 | `ba5416fe361b` | NOT_STARTED | def _loopback; def _evidence; def _short; def _finding; def run; |
| `apex/edgecases/lab.py` | Python | 138 | `cbf9c4665f0b` | NOT_STARTED | class _State; class EdgeHandler; class EdgeLabServer; |
| `apex/intel/__init__.py` | Python | 0 | `e3b0c44298fc` | NOT_STARTED |  |
| `apex/intel/correlate.py` | Python | 46 | `94396d969250` | NOT_STARTED | class Correlation; class CorrelationReport; def correlate; |
| `apex/intel/providers.py` | Python | 280 | `c104ad0ca13e` | NOT_STARTED | class Advisory; class IntelResult; def _http; def _classify; class LocalAdvisoryProvider; class WPScanProvider; class NVDProvider; class OSVProvider; class KEVP |
| `apex/intel/versions.py` | Python | 80 | `cb40eb129c93` | NOT_STARTED | class Verdict; def parse_version; def cmp; class Range; def match; |
| `apex/lab/__init__.py` | Python | 0 | `e3b0c44298fc` | NOT_STARTED |  |
| `apex/lab/apps.py` | Python | 546 | `87608e88eb5a` | REVIEWED_THIS_SESSION | def _map_page; def _wp_index; class Handler; class LabServer; |
| `apex/lab/axml_build.py` | Python | 44 | `e5620f42a635` | NOT_STARTED | def build; |
| `apex/lab/fixtures/advisories.json` | JSON | 13 | `47c97acb44ab` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/AI-AGENT-001/bad/agent.json` | JSON | 20 | `f047de374e4a` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/AI-AGENT-001/good/agent.json` | JSON | 25 | `cde6a6573e56` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/AI-OUT-001/bad/gen.py` | Python | 4 | `c4febfc2dcc3` | NOT_STARTED | def run; |
| `apex/lab/fixtures/artifacts/AI-OUT-001/good/gen.py` | Python | 3 | `87d85a9a3b9e` | NOT_STARTED | def run; |
| `apex/lab/fixtures/artifacts/AI-PI-001/bad/bot.py` | Python | 2 | `38a7d3b959cb` | NOT_STARTED | def build; |
| `apex/lab/fixtures/artifacts/AI-PI-001/good/bot.py` | Python | 2 | `309ce75129a6` | NOT_STARTED | def build; |
| `apex/lab/fixtures/artifacts/AI-RAG-001/bad/cfg.yaml` | YAML | 2 | `85523f5a1f8a` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/AI-RAG-001/bad/rag.py` | Python | 2 | `a257736ef73d` | NOT_STARTED | def ask; |
| `apex/lab/fixtures/artifacts/AI-RAG-001/good/cfg.yaml` | YAML | 2 | `c540aba03a1f` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/AI-RAG-001/good/rag.py` | Python | 2 | `35050ab58c6e` | NOT_STARTED | def ask; |
| `apex/lab/fixtures/artifacts/BC-REENT-001/bad/Vault.sol` | .sol | 14 | `bc4c0293f81c` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/BC-REENT-001/good/Vault.sol` | .sol | 10 | `cd9bacb3decf` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/BC-UPG-001/bad/Impl.sol` | .sol | 6 | `b3dad7539e17` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/BC-UPG-001/good/Impl.sol` | .sol | 7 | `f85bc7475afb` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CLOUD-AWS-001/bad/aws.json` | JSON | 40 | `a6e3c810bbfc` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CLOUD-AWS-001/good/aws.json` | JSON | 47 | `2e266b12e000` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CLOUD-AZ-001/bad/az.json` | JSON | 31 | `780dfc12505b` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CLOUD-AZ-001/good/az.json` | JSON | 31 | `7900f902c10c` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CLOUD-GCP-001/bad/gcp.json` | JSON | 47 | `746de8c49f8e` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CLOUD-GCP-001/good/gcp.json` | JSON | 40 | `b9102429c8bc` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CNT-NETPOL-001/bad/ns.yaml` | YAML | 3 | `a67dd2e9de13` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CNT-NETPOL-001/good/ns.yaml` | YAML | 10 | `dd4a7723ec0f` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CNT-PROV-001/bad/Dockerfile` | (none) | 3 | `a44acc4590cf` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CNT-PROV-001/good/Dockerfile` | (none) | 2 | `c9dd372800c2` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CNT-RBAC-001/bad/rbac.yaml` | YAML | 19 | `170548267b24` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/CNT-RBAC-001/good/rbac.yaml` | YAML | 5 | `1ba07b6c5cd7` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-ES-001/bad/elasticsearch.yml` | YAML | 2 | `66970063ece3` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-ES-001/good/elasticsearch.yml` | YAML | 3 | `8f527b1aa55b` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-MONGO-001/bad/mongod.conf` | .conf | 4 | `1c7c48986ef3` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-MONGO-001/good/mongod.conf` | .conf | 6 | `1376b1d8d4b2` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-MSORA-001/bad/listener.ora` | .ora | 1 | `1f27ede48e03` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-MSORA-001/bad/mssql.json` | JSON | 13 | `8e7a56d9a7a2` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-MSORA-001/good/listener.ora` | .ora | 1 | `caa395d72db7` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-MSORA-001/good/mssql.json` | JSON | 14 | `d9aa114f60e6` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-MYSQL-001/bad/my.cnf` | .cnf | 4 | `a2956798f0f1` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-MYSQL-001/good/my.cnf` | .cnf | 5 | `5c4e646f1fce` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-PG-001/bad/pg_hba.conf` | .conf | 1 | `91d652d044ce` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-PG-001/bad/postgresql.conf` | .conf | 3 | `486ab099ee78` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-PG-001/good/pg_hba.conf` | .conf | 1 | `1d85adf4d540` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-PG-001/good/postgresql.conf` | .conf | 4 | `72e8ed507d25` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-REDIS-001/bad/redis.conf` | .conf | 2 | `056ac984a1b0` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DB-REDIS-001/good/redis.conf` | .conf | 3 | `9efdbc4e9998` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DESK-ELEC-001/bad/main.js` | JS | 3 | `72a4d4481d39` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DESK-ELEC-001/good/main.js` | JS | 3 | `3f9395c391ef` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DESK-IPC-001/bad/main.js` | JS | 3 | `7a0d59510ae0` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DESK-IPC-001/bad/preload.js` | JS | 2 | `41337a78a166` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DESK-IPC-001/good/main.js` | JS | 4 | `3ad5fab37ff6` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DESK-IPC-001/good/preload.js` | JS | 1 | `0edade72914e` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DESK-UPD-001/bad/Info.plist` | .plist | 8 | `d5a552fe6c10` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DESK-UPD-001/bad/app-update.yml` | YAML | 3 | `50dfcdbe4eca` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DESK-UPD-001/good/Info.plist` | .plist | 10 | `4a36fb63904b` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/DESK-UPD-001/good/app-update.yml` | YAML | 2 | `7b9535015346` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/EXPECT.json` | JSON | 257 | `607813895454` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ICS-NET-001/bad/cap.pcap` | .pcap | 3 | `8c204f5b2dda` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ICS-NET-001/good/cap.pcap` | .pcap | 3 | `2db7a572fa33` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ICS-PLC-001/bad/plc.json` | JSON | 8 | `571841d3205e` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ICS-PLC-001/good/plc.json` | JSON | 8 | `302996027420` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ID-AD-001/bad/ad.json` | JSON | 24 | `9a7103de1418` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ID-AD-001/good/ad.json` | JSON | 22 | `399ae75d57ff` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ID-ENTRA-001/bad/entra.json` | JSON | 22 | `13618ec1713a` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ID-ENTRA-001/good/entra.json` | JSON | 56 | `9bdc29eddb9a` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ID-KRB-001/bad/krb5.conf` | .conf | 6 | `ce04c6cbcc02` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ID-KRB-001/good/krb5.conf` | .conf | 5 | `96434182a6cc` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ID-MFA-001/bad/mfa.json` | JSON | 25 | `9473aca6956f` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/ID-MFA-001/good/mfa.json` | JSON | 22 | `e9b8fd6634de` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/IOT-FW-001/bad/squashfs-root/etc/init.d/rcS` | (none) | 1 | `eef1a85bcdbb` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/IOT-FW-001/bad/squashfs-root/etc/passwd` | (none) | 2 | `21205ee19c3a` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/IOT-FW-001/bad/squashfs-root/etc/shadow` | (none) | 2 | `6fa72cbe7e50` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/IOT-FW-001/good/squashfs-root/etc/init.d/rcS` | (none) | 2 | `849807be5683` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/IOT-FW-001/good/squashfs-root/etc/passwd` | (none) | 1 | `79492b90d473` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/IOT-FW-001/good/squashfs-root/etc/shadow` | (none) | 1 | `1e9c2072f680` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/IOT-WIFI-001/bad/hostapd.conf` | .conf | 5 | `354a044799f9` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/IOT-WIFI-001/good/hostapd.conf` | .conf | 6 | `f5910acd3e7d` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-APK-001/bad/bad.apk` | .apk | 9 | `140c4792d7d1` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-APK-001/good/good.apk` | .apk | 7 | `a8dfccd4b50c` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-IPA-001/bad/bad.ipa` | .ipa | 33 | `6c1633da3695` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-IPA-001/good/good.ipa` | .ipa | 22 | `0ed979bbd4af` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-STORE-001/bad/AndroidManifest.xml` | .xml | 8 | `41230e529ef3` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-STORE-001/bad/Store.java` | .java | 8 | `8f34ab8b49a3` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-STORE-001/good/AndroidManifest.xml` | .xml | 6 | `6655406659f3` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-STORE-001/good/Store.java` | .java | 5 | `c75e49f77af1` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-WEBVIEW-001/bad/AndroidManifest.xml` | .xml | 8 | `41230e529ef3` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-WEBVIEW-001/bad/Main.java` | .java | 9 | `28b3db25ecf5` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-WEBVIEW-001/good/AndroidManifest.xml` | .xml | 6 | `6655406659f3` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/MOB-WEBVIEW-001/good/Main.java` | .java | 7 | `75d0b07ed6b7` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/NET-FW-001/bad/iptables-save.txt` | Text | 5 | `acad1c4d72eb` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/NET-FW-001/good/iptables-save.txt` | Text | 5 | `00121543764f` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-LNX-001/bad/etc/login.defs` | .defs | 2 | `4c65174ebd58` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-LNX-001/bad/etc/ssh/sshd_config` | (none) | 4 | `c55f3117d1fa` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-LNX-001/bad/etc/sysctl.conf` | .conf | 1 | `f1db9797c5a1` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-LNX-001/bad/perms.txt` | Text | 1 | `056b713c96d0` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-LNX-001/good/etc/login.defs` | .defs | 2 | `57cfa825f18a` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-LNX-001/good/etc/ssh/sshd_config` | (none) | 4 | `4eb0f7c8cf55` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-LNX-001/good/etc/sysctl.conf` | .conf | 1 | `047c30b9ac5c` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-LNX-001/good/perms.txt` | Text | 1 | `5a6fa746154f` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-MAC-001/bad/sec.txt` | Text | 3 | `99411c5f6d45` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-MAC-001/good/sec.txt` | Text | 3 | `e388a2c311c2` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-PATCH-001/bad/os-release` | (none) | 2 | `59b8c706fcf4` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-PATCH-001/bad/packages.txt` | Text | 1 | `5f51ff70443b` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-PATCH-001/good/os-release` | (none) | 2 | `1c2b79b5ce78` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-PATCH-001/good/packages.txt` | Text | 1 | `36338c50a9eb` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-WIN-001/bad/reg.txt` | Text | 2 | `8f8902a2c89e` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-WIN-001/bad/secpol.inf` | .inf | 6 | `2a5b88792182` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-WIN-001/good/reg.txt` | Text | 2 | `487cfdda8632` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/OS-WIN-001/good/secpol.inf` | .inf | 4 | `732436b1f91d` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/PRIV-BKP-001/bad/backup-listing.txt` | Text | 2 | `f8014603d560` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/PRIV-BKP-001/bad/backups.json` | JSON | 12 | `e5e72545a714` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/PRIV-BKP-001/good/backup-listing.txt` | Text | 1 | `f2e6cfb39af3` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/PRIV-BKP-001/good/backups.json` | JSON | 12 | `e53345a2e551` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/PRIV-LOG-001/bad/app.log` | .log | 5 | `d98efc9c85eb` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/PRIV-LOG-001/good/app.log` | .log | 4 | `174aca8eeaee` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/WP-AGENT-001/bad/inv.json` | JSON | 23 | `547e4f544760` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/WP-AGENT-001/good/inv.json` | JSON | 24 | `20c351e85aea` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/WP-APPPW-001/bad/inv.json` | JSON | 17 | `716221b1e32b` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/WP-APPPW-001/good/inv.json` | JSON | 17 | `aaaa09467c23` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/WP-MS-002/bad/inv.json` | JSON | 18 | `741b19ef12d8` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/WP-MS-002/good/inv.json` | JSON | 18 | `31af353b60b5` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/WP-ROLE-001/bad/inv.json` | JSON | 23 | `1fb8e605e3a9` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/WP-ROLE-001/good/inv.json` | JSON | 22 | `ac68b9548ace` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/WP-WOO-002/bad/shop.php` | .php | 7 | `f3b10d0e3539` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/WP-WOO-002/good/shop.php` | .php | 6 | `522c28176a4d` | NOT_STARTED |  |
| `apex/lab/fixtures/artifacts/advisories_artifacts.json` | JSON | 30 | `f6b12e693e48` | NOT_STARTED |  |
| `apex/lab/fixtures/iac/Dockerfile.clean` | .clean | 4 | `69d01b7d1991` | NOT_STARTED |  |
| `apex/lab/fixtures/iac/Dockerfile.vuln` | .vuln | 5 | `d060428966c8` | NOT_STARTED |  |
| `apex/lab/fixtures/iac/gha_clean/.github/workflows/ci.yml` | YAML | 9 | `298d3dd8b13d` | NOT_STARTED |  |
| `apex/lab/fixtures/iac/gha_vuln/.github/workflows/ci.yml` | YAML | 11 | `93f89b96240e` | NOT_STARTED |  |
| `apex/lab/fixtures/iac/iam_clean.json` | JSON | 1 | `1c62c149a8b2` | NOT_STARTED |  |
| `apex/lab/fixtures/iac/iam_vuln.json` | JSON | 1 | `c18112653534` | NOT_STARTED |  |
| `apex/lab/fixtures/iac/k8s_clean.yaml` | YAML | 11 | `8d29a2b0de15` | NOT_STARTED |  |
| `apex/lab/fixtures/iac/k8s_vuln.yaml` | YAML | 11 | `e4c2aeae8888` | NOT_STARTED |  |
| `apex/lab/fixtures/iac/main_clean.tf` | .tf | 10 | `1d5217bb2f83` | NOT_STARTED |  |
| `apex/lab/fixtures/iac/main_vuln.tf` | .tf | 10 | `7b193ba4c8dd` | NOT_STARTED |  |
| `apex/lab/fixtures/php/clean/apex-demo-gallery.php` | .php | 64 | `b596b324646c` | NOT_STARTED |  |
| `apex/lab/fixtures/php/vuln/.apex-fuzz/report.json` | JSON | 29 | `84b8779f19e8` | NOT_STARTED |  |
| `apex/lab/fixtures/php/vuln/apex-demo-gallery.php` | .php | 71 | `c5148ffd8547` | NOT_STARTED |  |
| `apex/lab/fixtures/py/clean_app.py` | Python | 10 | `0943a91c198a` | NOT_STARTED | def run; |
| `apex/lab/fixtures/py/vuln_app.py` | Python | 13 | `b054add715f8` | NOT_STARTED | def run; |
| `apex/lab/fixtures/research/clean/app.js` | JS | 12 | `a6fe2ac91cbe` | NOT_STARTED |  |
| `apex/lab/fixtures/research/clean/app.py` | Python | 18 | `c5a3e37fa338` | NOT_STARTED | def lookup; def run_command; |
| `apex/lab/fixtures/research/clean/search.php` | .php | 9 | `71bcbe0a5cc0` | NOT_STARTED |  |
| `apex/lab/fixtures/research/vuln/app.js` | JS | 13 | `b5ee7bdbfc45` | NOT_STARTED |  |
| `apex/lab/fixtures/research/vuln/app.py` | Python | 19 | `dc39640b3ab4` | NOT_STARTED | def lookup; def run_command; |
| `apex/lab/fixtures/research/vuln/search.php` | .php | 9 | `bcff82cc2a26` | NOT_STARTED |  |
| `apex/lab/fixtures/vpi/intel_sample.json` | JSON | 63 | `469e8d4b0221` | NOT_STARTED |  |
| `apex/lab/nuclei-templates/custom/apex-exposed-git.yaml` | YAML | 20 | `3ece0aa55067` | NOT_STARTED |  |
| `apex/lab/nuclei-templates/custom/apex-server-header.yaml` | YAML | 16 | `100e31091fc1` | NOT_STARTED |  |
| `apex/lab/nuclei-templates/custom/apex-sourcemap.yaml` | YAML | 20 | `aa601ec8ba51` | NOT_STARTED |  |
| `apex/lab/nuclei-templates/custom/apex-wp-readme.yaml` | YAML | 20 | `aae920cb7208` | NOT_STARTED |  |
| `apex/lab/nuclei-templates/rejected/bad-code.yaml` | YAML | 8 | `7a94a8ce27d5` | NOT_STARTED |  |
| `apex/lab/nuclei-templates/rejected/bad-foreign.yaml` | YAML | 9 | `c92162fb336a` | NOT_STARTED |  |
| `apex/lab/nuclei-templates/rejected/bad-oast.yaml` | YAML | 9 | `d128ca520bde` | NOT_STARTED |  |
| `apex/lab/services.py` | Python | 119 | `2ab5eff05f0b` | NOT_STARTED | def _bson_doc; class _Srv; class FakeService; |
| `apex/lab/source/clean/app.py` | Python | 10 | `b019050db6cf` | NOT_STARTED | def user; |
| `apex/lab/source/clean/requirements.txt` | Text | 1 | `2fb5f25b9caf` | NOT_STARTED |  |
| `apex/lab/source/clean/service.py` | Python | 33 | `a8bc7b7a01fb` | NOT_STARTED | def lookup_user; def run_query; def remember; def live_branch; def safe_temp; def is_admin; |
| `apex/lab/source/vuln/app.py` | Python | 10 | `b019050db6cf` | NOT_STARTED | def user; |
| `apex/lab/source/vuln/requirements.txt` | Text | 1 | `2fb5f25b9caf` | NOT_STARTED |  |
| `apex/lab/source/vuln/service.py` | Python | 38 | `c46060049fdf` | NOT_STARTED | def lookup_user; def run_query; def remember; def dead_branch; def unsafe_temp; def force_admin; def best_effort; |
| `apex/logging_setup.py` | Python | 27 | `9d1a74b8e245` | NOT_STARTED | class JsonFormatter; def setup_logging; |
| `apex/migrations/0001_initial.sql` | SQL | 22 | `780809cadb30` | NOT_STARTED |  |
| `apex/migrations/0002_cve_and_rules.sql` | SQL | 6 | `dcf3ceadab48` | NOT_STARTED |  |
| `apex/migrations/0003_scan_state.sql` | SQL | 2 | `bd4c679c5e47` | NOT_STARTED |  |
| `apex/migrations/0004_research.sql` | SQL | 94 | `9d184cbfe33c` | NOT_STARTED |  |
| `apex/migrations/0005_review_dispositions.sql` | SQL | 14 | `d9d04b0af668` | NOT_STARTED |  |
| `apex/migrations/0006_source_intelligence.sql` | SQL | 35 | `bc4139042b06` | NOT_STARTED |  |
| `apex/migrations/0007_report_profiles.sql` | SQL | 14 | `50c17e4486fb` | NOT_STARTED |  |
| `apex/migrations/0008_scan_as_code.sql` | SQL | 28 | `cf1c5428e4d3` | NOT_STARTED |  |
| `apex/migrations/0009_identity_plugins.sql` | SQL | 86 | `aeb49555aa56` | NOT_STARTED |  |
| `apex/migrations/0010_vpi.sql` | SQL | 217 | `aa0c9fdf5312` | NOT_STARTED |  |
| `apex/nuclei_adapter.py` | Python | 268 | `a6a7dd8d4a3c` | NOT_STARTED | def nuclei_bin; def templates_dir; def lint_template; def collect_templates; def _redact; def _run_nuclei; def _base_args; def _verify; def _to_findings; def ru |
| `apex/oast/__init__.py` | Python | 17 | `6e7e77e2106a` | REVIEWED_THIS_SESSION |  |
| `apex/oast/callback_server.py` | Python | 180 | `b1e1165bbe4d` | REVIEWED_THIS_SESSION | class _HTTPHandler; class LocalCallbackServer; |
| `apex/oast/correlation.py` | Python | 86 | `17f8a233692b` | REVIEWED_THIS_SESSION | class CorrelationResult; def correlate; def wait_for_interaction; |
| `apex/oast/event_store.py` | Python | 159 | `414e8d9fd4ec` | REVIEWED_THIS_SESSION | class AllocationCapacityError; class OASTEventStore; |
| `apex/oast/models.py` | Python | 58 | `1cebfddedeb9` | REVIEWED_THIS_SESSION | class Allocation; class Interaction; class EventRecord; |
| `apex/oast/provider.py` | Python | 60 | `22e1d8335395` | REVIEWED_THIS_SESSION | class LocalOASTProvider; |
| `apex/planning.py` | Python | 192 | `0e017c5fe88d` | NOT_STARTED | def _observed_types; def _live_types; def enforcement_decision; def _cost; def build; |
| `apex/plugins/__init__.py` | Python | 1 | `ae4bca21b91e` | NOT_STARTED |  |
| `apex/plugins/builtin/__init__.py` | Python | 0 | `e3b0c44298fc` | NOT_STARTED |  |
| `apex/plugins/builtin/security_headers.py` | Python | 57 | `f90b5ff1f660` | NOT_STARTED | def _hdr; class Plugin; |
| `apex/plugins/manifest.py` | Python | 214 | `bc21c914bc77` | NOT_STARTED | class ManifestError; def vtuple; class Manifest; def _only; def parse_manifest; def _check_value; def validate_options; def compatibility; |
| `apex/plugins/runtime.py` | Python | 309 | `0616c6e19c34` | NOT_STARTED | class CapabilityDenied; class PluginStopped; class LifecycleError; def lint_source; class Facade; class PluginRegistry; def _vt; def _uid; |
| `apex/quality.py` | Python | 264 | `c8d1b36f73dc` | NOT_STARTED | def _scope; def observe; def evaluate; def mark_registry; def format_table; def rules_with_pos_neg; def _finding_component; def evaluate_instances; def state_su |
| `apex/recon/__init__.py` | Python | 0 | `e3b0c44298fc` | NOT_STARTED |  |
| `apex/recon/dns_intel.py` | Python | 137 | `35f962538af7` | NOT_STARTED | class Resolver; class DnsPythonResolver; def analyze_spf; def analyze_dmarc; def run; |
| `apex/recon/fingerprint.py` | Python | 124 | `0612efe0411e` | NOT_STARTED | class TechHit; def fingerprint; |
| `apex/recon/ports.py` | Python | 74 | `fc2b4171678f` | NOT_STARTED | def identify; def probe; def run; |
| `apex/recon/services.py` | Python | 248 | `b48564002dbd` | NOT_STARTED | def _host; def _ports; def _tcp; def check_redis; def _bson; def _bson_scalars; def _op_msg; def parse_mongo_reply; def check_mongo; def check_es; def _udp; def |
| `apex/recon/tls_intel.py` | Python | 102 | `38aa7a2e9f0a` | NOT_STARTED | def _handshake; def _parse_not_after; def run; |
| `apex/reporting/__init__.py` | Python | 7 | `a2e66770c019` | NOT_STARTED |  |
| `apex/reporting/compare.py` | Python | 108 | `343cc300a17b` | NOT_STARTED | def _by_id; def _assets; def _endpoints; def _tech; def compare_scans; def _brief; |
| `apex/reporting/docx.py` | Python | 206 | `07ea59303c3e` | NOT_STARTED | def _shade; def _code_paragraph; def _table; def to_docx; |
| `apex/reporting/model.py` | Python | 851 | `2cd1577dc390` | NOT_STARTED | def has_source_context; def _iso; def _text; def _list; def _evidence; def _run_for; def _module_for; def _asset_node; def _provenance; def _tag_value; def _hos |
| `apex/reporting/narrative.py` | Python | 150 | `30cd701402af` | NOT_STARTED | def _item; def build_narrative; |
| `apex/reporting/pdf.py` | Python | 307 | `75e859329a5f` | NOT_STARTED | def _register_fonts; def _p; def to_pdf; def _table; |
| `apex/reporting/quality.py` | Python | 112 | `cbb2be2eaad0` | NOT_STARTED | def _issue; def validate_report; |
| `apex/reporting/render.py` | Python | 1038 | `90938fc233f1` | NOT_STARTED | def _sorted; def summary; def _sections_for; def _available_sections; def build; def _limitations; def _md_scope; def _md_summary; def _md_narrative; def _md_se |
| `apex/research/disclosure.py` | Python | 211 | `4734bee06bb3` | NOT_STARTED | class DisclosureState; class TimelineEntry; class DisclosureRecord; class DisclosureError; def build_disclosure; def transition; def approve_contact; def approv |
| `apex/research/fuzzing/__init__.py` | Python | 12 | `87776ccded42` | NOT_STARTED |  |
| `apex/research/fuzzing/adapters.py` | Python | 246 | `8a37d6a6dd46` | NOT_STARTED | def _sha_file; def _discover; def _stats; def _crash_stack; class _Base; class LibFuzzerAdapter; class AFLPlusPlusAdapter; class AtherisAdapter; class JazzerAda |
| `apex/research/fuzzing/base.py` | Python | 194 | `80d684dfa96c` | NOT_STARTED | class FuzzSafetyError; class FuzzTarget; class FuzzRunConfig; class ProcResult; class CrashArtifact; class FuzzResult; def _limits; def _network_namespace_prefi |
| `apex/research/fuzzing/crash.py` | Python | 155 | `5fec67b6f7ff` | NOT_STARTED | class Triage; def _frames; def triage; def dedupe; def minimize_bytes; def regression_test; def write_regression; |
| `apex/research/fuzzing/discovery.py` | Python | 154 | `d825b3cbd456` | NOT_STARTED | class DiscoveredTarget; def _looks_like_harness; def discover_targets; def _lang; def seed_corpus; def scaffold_harness; |
| `apex/research/fuzzing/orchestrator.py` | Python | 130 | `15118944f7df` | NOT_STARTED | def _reproduce_command; def _reproducer; def run_fuzz; def fuzz_plan; |
| `apex/research/hypotheses.py` | Python | 192 | `229ea6b20114` | NOT_STARTED | class Hypothesis; def _hid; def _read_lines; def _snippet; def _severity; def _confidence; def build_hypothesis; |
| `apex/research/models.py` | Python | 228 | `0193ec229cb9` | NOT_STARTED | class Outcome; class Novelty; class Reproduction; class ResearchCandidate; def candidate_id; def _norm; def advisory_matches_for; def classify; def mark_reprodu |
| `apex/research/persistence.py` | Python | 196 | `719051fc4185` | NOT_STARTED | def _upsert; def persist_candidates; def save_candidates; def load_candidates; def save_fuzz_result; def list_fuzz_runs; def fuzz_run_detail; def save_property_ |
| `apex/research/property.py` | Python | 226 | `fb59c04ddbb8` | NOT_STARTED | class PropertySpec; class PropertyResult; def generate_cases; def _enc; def _run_case; def run_property; def run_properties; |
| `apex/research/runner.py` | Python | 162 | `415349d06d4e` | NOT_STARTED | class ResearchRun; def run_research; def report_research; def emit_research_run; |
| `apex/research/semantic/adapters.py` | Python | 77 | `c4cbf6c31ac3` | NOT_STARTED | def register_adapter; def supported_languages; def adapter_for; def detect_languages; def analyze_path; |
| `apex/research/semantic/brace_adapter.py` | Python | 388 | `b53aeaf8e100` | NOT_STARTED | def _match_close; def _strip_comments; def _split_args; def _statements; class LanguageProfile; def _generic_functions; class JavaProfile; class GoProfile; clas |
| `apex/research/semantic/engine.py` | Python | 315 | `83a89c12832e` | NOT_STARTED | class Taint; class Summary; def _mask_literals; def _vars_in; def _short; def _expr_taint; def _call_point; class _Sim; def _summarise; def _reachable_from_entr |
| `apex/research/semantic/ir.py` | Python | 100 | `399a4a5db80a` | NOT_STARTED | class Step; class FunctionIR; class SanitizerSpec; class AnalysisUnit; class FlowPoint; class Flow; |
| `apex/research/semantic/js_adapter.py` | Python | 298 | `7b8a9455f6de` | NOT_STARTED | def strip_comments; def _match_close; def _split_args; def _functions; def _entry_map; def _inline_callbacks; def _sanitizers_in; def _steps; def _sink_expr; de |
| `apex/research/semantic/php_adapter.py` | Python | 198 | `7d6010b2e914` | NOT_STARTED | def _split_args; def _call_after; def _user_calls; def _sanitizers_in; def _steps_for_body; def _rest_callbacks; def _handler_map; def analyze_file; def analyze |
| `apex/research/semantic/py_adapter.py` | Python | 329 | `da117a7d779b` | NOT_STARTED | def _name; def _src; def _lit; def _is_source_call; def _is_source_expr; def _contains_source; def _sanitizers_in; def _has_shell_true; def _sink_expr; def _cal |
| `apex/research/wp_research.py` | Python | 159 | `05608600902b` | NOT_STARTED | def _hid; def _hypothesis; def _wp_extra_checks; def analyze_component; |
| `apex/review.py` | Python | 67 | `8fe7809dff3f` | NOT_STARTED | class ReviewError; def add_review; def list_reviews; |
| `apex/rules/__init__.py` | Python | 3 | `bc8e6ea5e8d2` | NOT_STARTED |  |
| `apex/rules/dsl.py` | Python | 344 | `c66b3f0f731e` | NOT_STARTED | class RuleError; def _unbounded; def _walk; def check_regex; def _search; def _lint_cond; def lint_rule; def load_rule; def policy_gate; def _json_get; def _eva |
| `apex/sast/__init__.py` | Python | 0 | `e3b0c44298fc` | NOT_STARTED |  |
| `apex/sast/python_ast.py` | Python | 104 | `79deb3ea558a` | NOT_STARTED | class SrcFinding; class _V; def analyze_python; def analyze_dir; |
| `apex/sast/secrets.py` | Python | 35 | `ba5947bb8bd4` | NOT_STARTED | def scan_text; def scan_dir; |
| `apex/scanascode/__init__.py` | Python | 2 | `a720bdab7a9a` | NOT_STARTED |  |
| `apex/scanascode/launch.py` | Python | 38 | `c7f854cb7a3c` | NOT_STARTED | def prepare; def check_launchable; def launch; |
| `apex/scanascode/loader.py` | Python | 106 | `0bad1ab0c726` | NOT_STARTED | class ConfigError; class _Loader; def _no_alias; def _construct_mapping; def _compose; def _check_shape; def loads; def load_file; |
| `apex/scanascode/manifest.py` | Python | 86 | `afd13c436e72` | NOT_STARTED | def rule_fingerprint; def _versions; def build; def save; def load; def verify; |
| `apex/scanascode/migrate.py` | Python | 99 | `602dd335d8e9` | NOT_STARTED | def register; class MigrationResult; def _chain; def migrate; def available; |
| `apex/scanascode/modmap.py` | Python | 76 | `60cff2e8fca9` | NOT_STARTED | def _ids_in_file; def module_rules; def rule_modules; |
| `apex/scanascode/modules.py` | Python | 216 | `0dee7f0609bb` | NOT_STARTED | class Setting; def _crawl_setting; class ModuleInfo; def get; def setting_index; def describe; |
| `apex/scanascode/plan.py` | Python | 138 | `59a332b02e47` | NOT_STARTED | def _module_requests; def build; |
| `apex/scanascode/presets.py` | Python | 131 | `edb8b2c66792` | NOT_STARTED | class Preset; def _legacy; def _new; def derive_required_mode; def all_presets; def get; def as_dict; |
| `apex/scanascode/resolve.py` | Python | 539 | `a8b4dc940fc4` | NOT_STARTED | class Resolved; def canonical; def sha256; def _norm; def domain_covered; def cidr_covered; def _union; def load_layers; def parse; class _State; def _apply; de |
| `apex/scanascode/rules_select.py` | Python | 73 | `981cfd0652ae` | NOT_STARTED | def cost; def tags; def _eq; def _dims; def matches; def excluded_by; def unknown_ids; |
| `apex/scanascode/schema.py` | Python | 308 | `942c6e0c9194` | NOT_STARTED | class _Strict; def parse_mode; class Metadata; class AuthorizationCfg; class ScopeCfg; class ModulesCfg; class RuleSelector; class RulesCfg; class BudgetsCfg; c |
| `apex/scanascode/store.py` | Python | 79 | `a3530bd720a5` | NOT_STARTED | def save_config; def list_configs; def _vkey; def get_config; def saved_ref_loader; def set_control; def get_control; |
| `apex/scanascode/timewin.py` | Python | 29 | `c1035b42fca2` | NOT_STARTED | def window_open; def evaluate; |
| `apex/scanconfig.py` | Python | 104 | `06bb960399bb` | NOT_STARTED | def _as_int; def _as_float; def resolve_options; def crawl_kwargs; |
| `apex/scanner.py` | Python | 562 | `269e4b369d5c` | REVIEWED_THIS_SESSION | def _is_ip_or_local; def build_providers; def _ensure_root; def m_dns; def m_edge_research; def m_http; def m_tls; def m_ports; def m_crawl; def m_web_checks; d |
| `apex/security/__init__.py` | Python | 1 | `e8c4d1c646db` | NOT_STARTED |  |
| `apex/security/rbac.py` | Python | 47 | `642ee63d5fda` | NOT_STARTED | class Forbidden; class Principal; |
| `apex/security/redact.py` | Python | 51 | `8c3a36aa1381` | NOT_STARTED | def redact_text; def redact_headers; def redact; |
| `apex/security/service.py` | Python | 261 | `183d624154e8` | NOT_STARTED | class AuthError; def hash_password; def verify_password; def _h; class SecurityService; |
| `apex/source_intel/__init__.py` | Python | 10 | `1487f5f3437c` | NOT_STARTED |  |
| `apex/source_intel/engine.py` | Python | 304 | `6a9752064d8d` | NOT_STARTED | def project_key; def _public_defect; def candidate_finding; def _source_record; def _belongs; def build_genealogy; def refresh_findings; def analyze_source; def |
| `apex/source_intel/graph.py` | Python | 106 | `9b925b3ef347` | NOT_STARTED | def build_call_graph; def build_data_flow; def source_metadata_from_flow; |
| `apex/source_intel/inventory.py` | Python | 293 | `8b4b7c69da22` | NOT_STARTED | class FileRecord; def _rel; def _safe_files; def _read; def _imports_from_python; def detect_frameworks; def detect_dependencies; def inventory; def mark_depend |
| `apex/source_intel/persistence.py` | Python | 203 | `19ca0fe2be1a` | NOT_STARTED | def load_previous; def _file_metadata; def persist_source_map; def attach_roots; def list_projects; def project_snapshots; def load_snapshot; def load_scan_sour |
| `apex/source_intel/python_analysis.py` | Python | 229 | `c7af958c3ca8` | NOT_STARTED | class PyFacts; def _name; def _snippet; def _is_test_path; class _V; def parse_python; def enrich_python; |
| `apex/store.py` | Python | 139 | `b17d9a9931df` | REVIEWED_THIS_SESSION | def create_scan; def finish_scan; def checkpoint; def load_scan; def list_scans; |
| `apex/vpi/__init__.py` | Python | 9 | `70f80cc4d826` | NOT_STARTED |  |
| `apex/vpi/catalog.py` | Python | 395 | `2b7bb9b95da6` | NOT_STARTED | def pattern_for_cwe; def _a; def _b; class _D; def _c; def _d; def _e; def _f; def fixture_pair; |
| `apex/vpi/connectors.py` | Python | 524 | `1e4132fa1f2e` | NOT_STARTED | class ConnectorError; class ConnectorUnavailable; class ConnectorContext; def _text; def _cpe_product; class SourceConnector; class NvdConnector; class CisaKevC |
| `apex/vpi/engines.py` | Python | 818 | `7767d492a264` | NOT_STARTED | def _txt; def _ev; def _result; class AuthorizationEngine; class ResourceComplexityEngine; class ContentTrustBoundaryEngine; def classify_address; class Protoco |
| `apex/vpi/models.py` | Python | 19 | `34eaf92f2e8a` | NOT_STARTED |  |
| `apex/vpi/normalize.py` | Python | 238 | `34375431b1ac` | NOT_STARTED | def _key; def _cwes; def _choose_pattern; def root_cause_signature; def pattern_id_for_family; def normalize_record; def extract_external_id; |
| `apex/vpi/pipeline.py` | Python | 361 | `8fcdb7cf232a` | NOT_STARTED | class PipelineError; def ingest_source; def normalize_pending; def ingest_records; def _active_rule_ids; def _open_proposals_for_rule; def gap_analysis; def val |
| `apex/vpi/prioritization.py` | Python | 91 | `96b57546e34e` | NOT_STARTED | def _age_days; def prioritize; |
| `apex/vpi/routes.py` | Python | 235 | `3b4ccceb2806` | NOT_STARTED | class IngestRequest; class AnalyzeRequest; class ReviewBody; class RunBody; def register; |
| `apex/vpi/rules.py` | Python | 151 | `4243ff1c1231` | NOT_STARTED | class RuleValidationError; def validate_rule_spec; def make_builtin_rule; def builtin_rules; def builtin_rule; def rule_id_for_pattern; def next_version; |
| `apex/vpi/scanner.py` | Python | 175 | `e505cf1cc717` | NOT_STARTED | def _authz_cases; def _clean_cases; def _findings_for; def run; |
| `apex/vpi/store.py` | Python | 746 | `38012cd83d02` | NOT_STARTED | def _loads; def _report_id; def event; def event_standalone; def seed_sources; def list_sources; def get_source; def save_source; def _report_row; def insert_di |
| `apex/web/__init__.py` | Python | 0 | `e3b0c44298fc` | NOT_STARTED |  |
| `apex/web/active.py` | Python | 616 | `90daf18fe65b` | REVIEWED_THIS_SESSION | def _rand; def _get_eps; def _probe_targets; def _f; def _safe_get; def _key_variant; def check_error_differential; def check_ssti; def check_crlf; def check_ho |
| `apex/web/api.py` | Python | 135 | `55726435dd0a` | NOT_STARTED | def _schema_fields; def parse_openapi; def run; def analyze_jwt; |
| `apex/web/api_authz.py` | Python | 432 | `0916efd9b6cd` | REVIEWED_THIS_SESSION | def _ids; def _ensure_sessions; def _as; def _abs; def _role; def _record_authz; def check_bola; def check_bfla; def _walk; def check_data; def check_mass; def |
| `apex/web/browser.py` | Python | 201 | `a105b969c81c` | REVIEWED_THIS_SESSION | def availability; def _dom_links; def run; |
| `apex/web/checks.py` | Python | 509 | `ccf5f7a7c0d5` | REVIEWED_THIS_SESSION | def _ev; def _origin; def check_headers; def _hdr; def check_csp; def check_cookies; def check_info_disclosure; def check_https_redirect; def check_methods; def |
| `apex/web/crawler.py` | Python | 640 | `26e95081c30d` | NOT_STARTED | class _Page; def parse_robots_full; def parse_robots; def _robots_blocked; def _security_facts; def _cookie_facts; def _resource_kind; def _sitemap_entries; def |
| `apex/web/identity.py` | Python | 363 | `36e526a8b00b` | REVIEWED_THIS_SESSION | def _attrs; def extract_login_form; def has_password_form; def find_csrf_field; class IdentityConfig; class IdentitySession; class IdentityManager; |
| `apex/web/insertions.py` | Python | 473 | `40213895d5a3` | REVIEWED_THIS_SESSION | class InsertionPoint; class RequestTemplate; def _uid; def _json_key_paths; def _json_path_parts; def _read_json_path; def _set_json_path; def discover_points; |
| `apex/web/js.py` | Python | 91 | `18d1dfeba416` | NOT_STARTED | def analyze_js; def run; |
| `apex/web/sqli.py` | Python | 296 | `6e89d93a1752` | REVIEWED_THIS_SESSION | def fingerprint_sql_error; def _origin; def _with_param; def _ev; def _get; def candidate_points; def _test_point; def run; |
| `apex/web/urlutil.py` | Python | 122 | `285440bf2ed5` | NOT_STARTED | def is_tracking; def _normalise_path; def canonicalize; def path_parent; |
| `apex/web/xss.py` | Python | 113 | `de1bdf80a5ae` | REVIEWED_THIS_SESSION | class ReflectionContext; def _inside; def _attribute_at; def classify_occurrence; def classify_reflection; def summarize_contexts; |
| `apex/wordpress/__init__.py` | Python | 0 | `e3b0c44298fc` | NOT_STARTED |  |
| `apex/wordpress/agent.py` | Python | 52 | `e5903df65d44` | NOT_STARTED | def run_wpcli; def inventory_from_wpcli; def import_agent_inventory; |
| `apex/wordpress/detect.py` | Python | 182 | `12ac164c70f5` | NOT_STARTED | class Signal; class Detection; class VersionEvidence; class VersionResult; def detect_wordpress; def core_version_evidence; class Component; def extract_compone |
| `apex/wordpress/engine.py` | Python | 279 | `92eb015a0602` | NOT_STARTED | def _get; def latest_core_version; def _ev_http; def assess; def _emit_correlations; |
| `apex/wordpress/phpscan.py` | Python | 370 | `dfaa93375e8b` | NOT_STARTED | class PhpFinding; class FileAnalysis; def strip_comments; def _match_close; def extract_functions; def _split_statements; def _expr_taint; def _snippet; def ana |

## docs

| File | Kind | Lines | SHA-256/12 | Audit status | Top-level symbols |
|---|---|---:|---|---|---|
| `docs/ADVISORY_FILE_SCHEMA.md` | Markdown | 16 | `ad18e4430e89` | NOT_STARTED |  |
| `docs/APEX_2_ARCHITECTURE.md` | Markdown | 90 | `afd2f9ffc035` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_2_INITIAL_AUDIT.md` | Markdown | 101 | `560b404df383` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_APPLICATION_INTELLIGENCE.md` | Markdown | 44 | `516c00a934f8` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_ATTACK_PATHS.md` | Markdown | 29 | `e3916116cde7` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_AUTHENTICATION.md` | Markdown | 92 | `43753475bc7e` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_AUTHORIZATION_INTELLIGENCE.md` | Markdown | 44 | `4889cb46bfa4` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_BENCHMARKS.md` | Markdown | 39 | `34f2c911bce3` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_BROWSER_EXPLORATION.md` | Markdown | 34 | `3923503cf7aa` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_DETECTION_METHODS.md` | Markdown | 60 | `583c1095cb2c` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_INSERTION_POINT_ENGINE.md` | Markdown | 56 | `80648ca0072c` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_NETWORK_SECURITY.md` | Markdown | 73 | `c8ea6ad2a7f4` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_OAST.md` | Markdown | 64 | `5949e89cad7e` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APEX_SECURITY_MODEL.md` | Markdown | 58 | `232e69abf172` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/APPLICATION_INTELLIGENCE.md` | Markdown | 108 | `b250bdd1cd3c` | NOT_STARTED |  |
| `docs/ARCHITECTURE.md` | Markdown | 55 | `ef1b779c18cc` | NOT_STARTED |  |
| `docs/BENCHMARK_REPORT.md` | Markdown | 150 | `366ad83f3dd2` | NOT_STARTED |  |
| `docs/COMPETITIVE_GAP_ANALYSIS.md` | Markdown | 68 | `29eed691928b` | NOT_STARTED |  |
| `docs/DEEP_SCANNING.md` | Markdown | 129 | `10a349331e94` | NOT_STARTED |  |
| `docs/DETECTION_QUALITY.md` | Markdown | 127 | `1719bd3b76ae` | NOT_STARTED |  |
| `docs/DETECTION_RULES.md` | Markdown | 2190 | `64f619b28436` | NOT_STARTED |  |
| `docs/DEV_COMPLETION_REPORT.md` | Markdown | 21 | `b80d0698ca43` | NOT_STARTED |  |
| `docs/EDGE_CASE_RESEARCH.md` | Markdown | 62 | `b0e2405dbae5` | NOT_STARTED |  |
| `docs/ENGINEERING_ASSESSMENT.md` | Markdown | 46 | `036b31d8a1b1` | NOT_STARTED |  |
| `docs/FEATURE_AUDIT.md` | Markdown | 63 | `23217dd90bed` | NOT_STARTED |  |
| `docs/FEATURE_COVERAGE_MATRIX.md` | Markdown | 222 | `0428a38f38e5` | NOT_STARTED |  |
| `docs/KNOWN_LIMITATIONS.md` | Markdown | 147 | `deb0bc99f633` | NOT_STARTED |  |
| `docs/LIMITATIONS_AND_COVERAGE.md` | Markdown | 44 | `c83ec0068671` | NOT_STARTED |  |
| `docs/METHODOLOGY.md` | Markdown | 48 | `6f23d3fc9fc9` | NOT_STARTED |  |
| `docs/MODULE_CONTROL.md` | Markdown | 48 | `2ec91d55a755` | NOT_STARTED |  |
| `docs/NUCLEI.md` | Markdown | 37 | `b918b39bd234` | NOT_STARTED |  |
| `docs/PHASE0_INVENTORY.md` | Markdown | 52 | `0b88a099e564` | NOT_STARTED |  |
| `docs/PHASE1_PROGRESS.md` | Markdown | 45 | `83fe932cfe58` | NOT_STARTED |  |
| `docs/PRE_RELEASE_QUALITY_REPORT.md` | Markdown | 60 | `4c80e85d95ee` | GENERATED_OR_UPDATED_THIS_SESSION |  |
| `docs/RELEASE_NOTES.md` | Markdown | 367 | `64ce63406d66` | NOT_STARTED |  |
| `docs/REPORTING_ENGINE.md` | Markdown | 199 | `717d5c0600b0` | NOT_STARTED |  |
| `docs/RESEARCH_ENGINE.md` | Markdown | 253 | `1b8c706a780c` | NOT_STARTED |  |
| `docs/SCAN_AS_CODE.md` | Markdown | 85 | `ccde0d3d4739` | NOT_STARTED |  |
| `docs/SECURITY_AUDIT_REPORT.md` | Markdown | 130 | `63250acccc34` | NOT_STARTED |  |
| `docs/SOURCE_CODE_INTELLIGENCE.md` | Markdown | 78 | `ee991ab8a6ff` | NOT_STARTED |  |
| `docs/UPGRADE_0.12.md` | Markdown | 7 | `3c5e0cb86d16` | NOT_STARTED |  |
| `docs/VPI_ARCHITECTURE.md` | Markdown | 190 | `df04f27ac2ba` | NOT_STARTED |  |
| `docs/VPI_DATA_MODEL.md` | Markdown | 209 | `145fd8864534` | NOT_STARTED |  |
| `docs/VPI_DETECTION_RULE_SPEC.md` | Markdown | 206 | `aabd02d2c58f` | NOT_STARTED |  |
| `docs/VPI_IMPLEMENTATION_REPORT.md` | Markdown | 177 | `7ee95d10ae8f` | NOT_STARTED |  |
| `docs/VPI_SECURITY_REVIEW.md` | Markdown | 184 | `a7346afb25b4` | NOT_STARTED |  |
| `docs/VPI_SOURCE_CONNECTORS.md` | Markdown | 165 | `71ef749f2712` | NOT_STARTED |  |
| `docs/VPI_TEST_RESULTS.md` | Markdown | 197 | `9ea04113800b` | NOT_STARTED |  |
| `docs/diagrams/research-engine.svg` | .svg | 61 | `7ea085bbceda` | NOT_STARTED |  |
| `docs/frontend-redesign.md` | Markdown | 101 | `3ffc84b01717` | NOT_STARTED |  |
| `docs/schemas/apex-scan-v1.json` | JSON | 851 | `ecdf27574979` | NOT_STARTED |  |
| `docs/vpi-workspace.png` | .png | 742 | `cac24abf7050` | NOT_STARTED |  |

## examples

| File | Kind | Lines | SHA-256/12 | Audit status | Top-level symbols |
|---|---|---:|---|---|---|
| `examples/lab-clean-web.html` | HTML | 57 | `8057290ce3bb` | NOT_STARTED |  |
| `examples/lab-clean-web.json` | JSON | 12981 | `4008c39f83a2` | NOT_STARTED |  |
| `examples/lab-clean-web.md` | Markdown | 399 | `22de11031365` | NOT_STARTED |  |
| `examples/lab-clean-web.pdf` | .pdf | 391 | `9079890aa262` | NOT_STARTED |  |
| `examples/lab-clean-web.sarif` | .sarif | 22 | `4034aa813448` | NOT_STARTED |  |
| `examples/lab-quality-evaluation.json` | JSON | 1223 | `d174d4dda036` | NOT_STARTED |  |
| `examples/lab-quality-evaluation.txt` | Text | 113 | `b7c129c6a9e8` | NOT_STARTED |  |
| `examples/lab-vulnerable-web.csv` | .csv | 20 | `234b8c864a77` | NOT_STARTED |  |
| `examples/lab-vulnerable-web.docx` | .docx | 170 | `6914768dfff4` | NOT_STARTED |  |
| `examples/lab-vulnerable-web.html` | HTML | 1588 | `e0887975cc1c` | NOT_STARTED |  |
| `examples/lab-vulnerable-web.json` | JSON | 23547 | `fca1b8f1dc9c` | NOT_STARTED |  |
| `examples/lab-vulnerable-web.md` | Markdown | 3288 | `0149053a9d54` | NOT_STARTED |  |
| `examples/lab-vulnerable-web.pdf` | .pdf | 709 | `472fac343a96` | NOT_STARTED |  |
| `examples/lab-vulnerable-web.sarif` | .sarif | 949 | `fab61583306a` | NOT_STARTED |  |
| `examples/lab-wordpress-clean.html` | HTML | 211 | `47d7f27a00c7` | NOT_STARTED |  |
| `examples/lab-wordpress-clean.json` | JSON | 10398 | `62eea09981fb` | NOT_STARTED |  |
| `examples/lab-wordpress-clean.md` | Markdown | 594 | `a974e154b8db` | NOT_STARTED |  |
| `examples/lab-wordpress-clean.pdf` | .pdf | 402 | `ecb3461e1859` | NOT_STARTED |  |
| `examples/lab-wordpress-clean.sarif` | .sarif | 130 | `b9acdd525983` | NOT_STARTED |  |
| `examples/lab-wordpress-vulnerable.html` | HTML | 1584 | `3e9fe92a243b` | NOT_STARTED |  |
| `examples/lab-wordpress-vulnerable.json` | JSON | 18600 | `08fab8dc683a` | NOT_STARTED |  |
| `examples/lab-wordpress-vulnerable.md` | Markdown | 3143 | `7c16473b4c65` | NOT_STARTED |  |
| `examples/lab-wordpress-vulnerable.pdf` | .pdf | 669 | `0eed9df10d49` | NOT_STARTED |  |
| `examples/lab-wordpress-vulnerable.sarif` | .sarif | 943 | `6f87ce0013fb` | NOT_STARTED |  |
| `examples/templates/ai_llm.html` | HTML | 43 | `3044ae023bd4` | NOT_STARTED |  |
| `examples/templates/ai_llm.pdf` | .pdf | 314 | `7e0e32612fe2` | NOT_STARTED |  |
| `examples/templates/api_security.html` | HTML | 211 | `08dd21e120d4` | NOT_STARTED |  |
| `examples/templates/api_security.pdf` | .pdf | 441 | `76e5a2035da6` | NOT_STARTED |  |
| `examples/templates/bug_bounty.html` | HTML | 1574 | `b28f7df2dfd0` | NOT_STARTED |  |
| `examples/templates/bug_bounty.pdf` | .pdf | 631 | `aea44d33ba90` | NOT_STARTED |  |
| `examples/templates/cloud.html` | HTML | 43 | `a39b913ba6c5` | NOT_STARTED |  |
| `examples/templates/cloud.pdf` | .pdf | 314 | `bd6e1377d097` | NOT_STARTED |  |
| `examples/templates/container.html` | HTML | 43 | `f8ce1fc41818` | NOT_STARTED |  |
| `examples/templates/container.pdf` | .pdf | 314 | `731a72163c7d` | NOT_STARTED |  |
| `examples/templates/coverage.html` | HTML | 43 | `0f8798b94c8b` | NOT_STARTED |  |
| `examples/templates/coverage.pdf` | .pdf | 295 | `725d6c9c9131` | NOT_STARTED |  |
| `examples/templates/dns_email.html` | HTML | 43 | `ce2884fa30b2` | NOT_STARTED |  |
| `examples/templates/dns_email.pdf` | .pdf | 314 | `f289a080c419` | NOT_STARTED |  |
| `examples/templates/edge_research.html` | HTML | 43 | `7d8eee9168ff` | NOT_STARTED |  |
| `examples/templates/edge_research.pdf` | .pdf | 314 | `abfa0c1c0b00` | NOT_STARTED |  |
| `examples/templates/executive.html` | HTML | 1574 | `8c68d70a8217` | NOT_STARTED |  |
| `examples/templates/executive.pdf` | .pdf | 631 | `f5d5767bfe97` | NOT_STARTED |  |
| `examples/templates/finding.html` | HTML | 120 | `44335fd7f24a` | NOT_STARTED |  |
| `examples/templates/finding.pdf` | .pdf | 321 | `1897b2bee7b5` | NOT_STARTED |  |
| `examples/templates/identity.html` | HTML | 43 | `a89835a22ccd` | NOT_STARTED |  |
| `examples/templates/identity.pdf` | .pdf | 314 | `1b5d864ddddc` | NOT_STARTED |  |
| `examples/templates/manifest.json` | JSON | 2837 | `7929f4a44204` | NOT_STARTED |  |
| `examples/templates/mobile.html` | HTML | 43 | `a3d5561af06e` | NOT_STARTED |  |
| `examples/templates/mobile.pdf` | .pdf | 314 | `0417b4f5c626` | NOT_STARTED |  |
| `examples/templates/network.html` | HTML | 43 | `4d2b395b4bca` | NOT_STARTED |  |
| `examples/templates/network.pdf` | .pdf | 314 | `e6b9e1ad62f8` | NOT_STARTED |  |
| `examples/templates/remediation_plan.html` | HTML | 1489 | `c5fe57ef6002` | NOT_STARTED |  |
| `examples/templates/remediation_plan.pdf` | .pdf | 631 | `ec09661d86f2` | NOT_STARTED |  |
| `examples/templates/research.html` | HTML | 43 | `160039a52177` | NOT_STARTED |  |
| `examples/templates/research.pdf` | .pdf | 314 | `f05dd5f4487b` | NOT_STARTED |  |
| `examples/templates/retest_comparison.html` | HTML | 1574 | `b897c85b82e4` | NOT_STARTED |  |
| `examples/templates/retest_comparison.pdf` | .pdf | 650 | `fe434f688f1f` | NOT_STARTED |  |
| `examples/templates/source_audit.html` | HTML | 43 | `35c639aba856` | NOT_STARTED |  |
| `examples/templates/source_audit.pdf` | .pdf | 314 | `4b3a6d755640` | NOT_STARTED |  |
| `examples/templates/supply_chain.html` | HTML | 43 | `8037fb168f36` | NOT_STARTED |  |
| `examples/templates/supply_chain.pdf` | .pdf | 333 | `1a13b989271f` | NOT_STARTED |  |
| `examples/templates/technical.html` | HTML | 1588 | `32b3440c41bb` | NOT_STARTED |  |
| `examples/templates/technical.pdf` | .pdf | 709 | `e6c47106cc23` | NOT_STARTED |  |
| `examples/templates/web_application.html` | HTML | 1588 | `38a1d48a2720` | NOT_STARTED |  |
| `examples/templates/web_application.pdf` | .pdf | 709 | `0b4f8a5f8037` | NOT_STARTED |  |
| `examples/templates/wordpress.html` | HTML | 43 | `0180f8d3e075` | NOT_STARTED |  |
| `examples/templates/wordpress.pdf` | .pdf | 314 | `9173f8ce4505` | NOT_STARTED |  |

## scripts

| File | Kind | Lines | SHA-256/12 | Audit status | Top-level symbols |
|---|---|---:|---|---|---|
| `scripts/benchmark_deep_scan.py` | Python | 134 | `47dfe49ee513` | NOT_STARTED | def _snapshot; def main; |
| `scripts/benchmark_reporting.py` | Python | 120 | `f7b73d1620c4` | NOT_STARTED | def _default_scan; def main; |
| `scripts/benchmark_research.py` | Python | 71 | `fabc8e997f47` | NOT_STARTED | def bench; def main; |
| `scripts/gen_artifact_fixtures.py` | Python | 265 | `898af6ae9dfa` | NOT_STARTED | def add; def pcap_bytes; def wp; def apk; def ipa; def main; |
| `scripts/gen_examples.py` | Python | 60 | `ae08861786ce` | NOT_STARTED | def main; |
| `scripts/gen_rule_docs.py` | Python | 37 | `d33cf4100d77` | NOT_STARTED |  |
| `scripts/install_nuclei.sh` | Shell | 19 | `22130dcee84e` | NOT_STARTED |  |

## tests

| File | Kind | Lines | SHA-256/12 | Audit status | Top-level symbols |
|---|---|---:|---|---|---|
| `tests/__init__.py` | Python | 0 | `e3b0c44298fc` | NOT_STARTED |  |
| `tests/conftest.py` | Python | 41 | `4f9c5f8977c9` | NOT_STARTED | def _clean_state; def engine; def lab_scope; def servers; |
| `tests/frontend/README.md` | Markdown | 20 | `5f42e271dc1a` | NOT_STARTED |  |
| `tests/frontend/builder.spec.mjs` | .mjs | 57 | `5508aeee9d2a` | NOT_STARTED |  |
| `tests/frontend/package.json` | JSON | 13 | `7ae1924da1cc` | NOT_STARTED |  |
| `tests/frontend/ui.spec.mjs` | .mjs | 180 | `c763a266d364` | NOT_STARTED |  |
| `tests/test_api_services.py` | Python | 113 | `f5a51c36974c` | NOT_STARTED | def closed_port; def fakes; def opts; def go; def vuln; def clean; def runs; def test_vuln_triggers; def test_clean_quiet; def test_data_and_mass_are_potential; |
| `tests/test_appmap.py` | Python | 139 | `c1b98de2403d` | NOT_STARTED | def _scan; def map_run; def clean_run; def test_inventory_provenance_states_and_scope; def test_graph_nodes_edges_and_provenance_are_recorded; def test_hypothes |
| `tests/test_artifacts.py` | Python | 63 | `26f527ecd944` | NOT_STARTED | def test_bad_fixture_triggers_planted_rules; def test_good_fixture_is_quiet; def test_wp_integrity; def test_not_applicable_marks; def test_no_advisory_means_no |
| `tests/test_budget_config.py` | Python | 52 | `56ab5b94995f` | NOT_STARTED | def mk_scope; def test_scope_rejects_negative_request_budget; def test_resource_budget_rejects_negative; def test_resource_budget_zero_blocks_all_requests; def |
| `tests/test_client_retries.py` | Python | 68 | `c20be82415da` | NOT_STARTED | def mk_scope; def transport; def test_get_retries_transient_errors_and_succeeds; def test_post_is_not_retried; def test_get_retries_are_bounded; |
| `tests/test_client_streaming.py` | Python | 146 | `1ae0fa1c43c2` | NOT_STARTED | def mk_scope; def transport; def test_stream_normal_response; def test_stream_empty_response; def test_stream_large_response_truncated_at_max_body; def test_str |
| `tests/test_core.py` | Python | 336 | `7739de644959` | NOT_STARTED | def mk_scope; def test_scope_exact_and_exclusions; def test_scope_cidr_ports_scheme; def test_scope_requires_allowlist_and_authorization; def test_mode_gating; |
| `tests/test_deep_discovery.py` | Python | 202 | `b5f659b21d2d` | NOT_STARTED | def test_canonicalize_preserves_meaningful_parameters_and_drops_tracking; def test_canonicalize_keeps_duplicate_meaningful_parameters; def test_canonicalize_doe |
| `tests/test_detection_quality.py` | Python | 103 | `dbcdfbd8d2c8` | NOT_STARTED | def _finding; def test_quality_gate_downgrades_reflection_only_confirmation; def test_quality_gate_downgrades_version_only_and_error_signature; def test_quality |
| `tests/test_detection_upgrades.py` | Python | 325 | `d5e464ffd3c1` | REVIEWED_THIS_SESSION | def make_ctx; def serve; def stop; def test_reflection_context_classifier; def test_encoded_reflection_is_ignored_and_raw_reflection_is_context_tagged; class _C |
| `tests/test_discovery_core.py` | Python | 177 | `4d53b0802cd7` | NOT_STARTED | class Classification; class InventoryTests; class TreeTests; class PathDiscovery; |
| `tests/test_dns_scope.py` | Python | 29 | `eec79dbfb871` | NOT_STARTED | def mk_scope; def test_client_refuses_hostname_resolving_out_of_scope_ip; def test_client_allows_hostname_resolving_to_authorized_ip; |
| `tests/test_edgecases.py` | Python | 87 | `5ebd2a65265c` | NOT_STARTED | def edge_lab; def edge_clean; def _scope; def _run; def test_vulnerable_lab_reports_property_violations_and_anomaly; def test_clean_lab_has_no_findings; def tes |
| `tests/test_http_semantics.py` | Python | 79 | `35ed8226a0ed` | REVIEWED_THIS_SESSION | def scope; def run_follow; def test_post_302_redirect_becomes_get_without_body; def test_post_303_redirect_becomes_get_without_body; def test_post_307_redirect_ |
| `tests/test_identity_isolation.py` | Python | 204 | `c33eb67d06b6` | REVIEWED_THIS_SESSION | def scope; def login_cfg; def test_extract_login_form_and_csrf_detection; def test_two_identities_have_isolated_cookies_and_auth_state; def test_wrong_password_ |
| `tests/test_identity_plugins.py` | Python | 481 | `d9659766e9c4` | NOT_STARTED | def db; class Clock; def seed_scan; class Base; class Passwords; class Auth; class Tokens; class Tenancy; class RBAC; class Redaction; def manifest_doc; class M |
| `tests/test_insertion_points.py` | Python | 298 | `26e170a92f25` | REVIEWED_THIS_SESSION | def _json_endpoint; def _json_point; def test_discovers_query_form_header_cookie_path; def test_json_fields_create_json_points_with_paths; def test_discovery_is |
| `tests/test_intel.py` | Python | 95 | `524626974e51` | NOT_STARTED | def run; def test_version_ordering; def test_range_semantics; def test_match_verdicts; def test_local_provider_and_correlation_lab; def test_unavailable_provide |
| `tests/test_network_policy.py` | Python | 132 | `b76a0b7ebd1f` | REVIEWED_THIS_SESSION | def scope; def test_ip_literal_in_allowed_cidr_and_excluded_cidr; def test_hostname_is_pinned_to_validated_ip; def test_ipv6_pinning_uses_brackets_and_sni; def |
| `tests/test_nuclei.py` | Python | 101 | `063cf0fc6a30` | NOT_STARTED | def run; def test_linter_accepts_custom_and_rejects_bad; def test_linter_rejects_bruteforce_and_garbage; def test_missing_binary_blocks_not_executes; def test_o |
| `tests/test_oast.py` | Python | 179 | `cc766336fb82` | REVIEWED_THIS_SESSION | class FakeClock; def test_allocations_are_unique_unguessable_and_correlate_to_test_context; def test_event_is_correlated_only_by_exact_token; def test_dns_and_h |
| `tests/test_oast_integration.py` | Python | 57 | `39a69b67a70b` | REVIEWED_THIS_SESSION | def scan; def runs; def vuln_oast; def clean_oast; def test_ssrf_confirmed_by_correlated_callback_on_vulnerable_lab; def test_clean_lab_has_no_oast_finding_and_ |
| `tests/test_outcomes.py` | Python | 49 | `6d07fde5f6fb` | REVIEWED_THIS_SESSION | def test_outcome_for_status_covers_every_outcome; def test_mark_records_assessment_outcome; def test_coverage_separates_inconclusive_from_executed; |
| `tests/test_recon.py` | Python | 165 | `ca14335bb97e` | NOT_STARTED | def resp; def ctx_for; def test_fingerprint_exact_needs_two_indicator_kinds; def test_fingerprint_conflict_is_uncertain; def test_fingerprint_no_version_unknown |
| `tests/test_report_engine.py` | Python | 292 | `7152ba886125` | NOT_STARTED | def _evidence; def _finding; def _scan; def test_full_model_uses_actual_records_and_labels_provenance; def test_missing_data_is_not_invented; def test_quality_c |
| `tests/test_research.py` | Python | 265 | `f6c79877e030` | NOT_STARTED | def _py_unit; def test_interprocedural_flow_found; def test_sanitizer_suppresses_flow; def test_php_prepare_is_not_a_sink; def test_research_candidates_are_not_ |
| `tests/test_research_lab.py` | Python | 118 | `e2320a224639` | NOT_STARTED | def _candidates; def test_vulnerable_lab_fixtures_are_detected; def test_clean_lab_fixtures_produce_no_candidates; def test_parameterized_python_query_is_not_a_ |
| `tests/test_root_discovery.py` | Python | 49 | `e2dc18071154` | NOT_STARTED | def mk_scope; def test_ensure_root_recovers_from_transient_error_then_succeeds; def test_ensure_root_records_error_when_all_attempts_fail; |
| `tests/test_rule_dsl_and_migrate.py` | Python | 140 | `538cfd8bfe9e` | NOT_STARTED | def base_rule; class RuleLint; class Migration; |
| `tests/test_scan_as_code.py` | Python | 392 | `292b2f421228` | NOT_STARTED | def child; def eng_org; def no_network; def test_loader_rejects_unsafe_yaml; def test_loader_size_limit; def test_unknown_keys_rejected; def test_child_narrows; |
| `tests/test_source_db_api.py` | Python | 430 | `42197ea75ee2` | NOT_STARTED | def test_python_ast_positive_and_negative; def test_python_ast_edge_cases; def test_secret_scanner_detects_and_ignores; def test_iac_positive_negative; def test |
| `tests/test_source_intel.py` | Python | 102 | `ab86a132655e` | NOT_STARTED | def _scope; def _scan; def test_vulnerable_source_findings_are_static_and_located; def test_clean_source_has_no_defect_findings; def test_source_map_contains_in |
| `tests/test_sqli.py` | Python | 177 | `31b470583b49` | REVIEWED_THIS_SESSION | def endpoints; def make_ctx; def run_engine; def test_sql_error_fingerprints; def test_candidate_points_come_from_insertion_engine_and_skip_non_get; def test_vu |
| `tests/test_throttle_handling.py` | Python | 140 | `6747b227c6f1` | REVIEWED_THIS_SESSION | def scope; def make_client; def test_parse_retry_after_seconds_date_and_invalid; def test_get_429_is_retried_and_retry_consumes_budget; def test_get_503_is_retr |
| `tests/test_vpi.py` | Python | 675 | `522450485dd9` | NOT_STARTED | def vpi_engine; def sample_engine; def _scope; def _positive; def _negative; def test_all_six_engines_have_passing_versioned_builtin_rules; def test_required_te |
| `tests/test_web_active.py` | Python | 51 | `58ab977563dd` | NOT_STARTED | def scan; def runs; def vuln_scan; def clean_scan; def test_vuln_lab_triggers; def test_active_states_match_observed_evidence; def test_clean_lab_quiet; |
| `tests/test_web_wp.py` | Python | 216 | `5b0cc0a026bc` | NOT_STARTED | def scan; def rules; def test_vulnerable_lab_expected_findings; def test_clean_lab_has_no_vulnerability_findings; def test_soft404_lab_does_not_trigger_exposure |

## wp-agent

| File | Kind | Lines | SHA-256/12 | Audit status | Top-level symbols |
|---|---|---:|---|---|---|
| `wp-agent/apex-diagnostic-agent.php` | .php | 146 | `0bec09adae63` | NOT_STARTED |  |

