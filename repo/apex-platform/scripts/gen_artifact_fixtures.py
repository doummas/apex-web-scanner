"""Generate bad/good fixtures for every artifact reviewer under apex/lab/fixtures/artifacts/<TEST-ID>/{bad,good}.
EXPECT.json lists the sub-rules each bad fixture was written to trigger; good fixtures must produce no issues."""
import io, json, plistlib, shutil, struct, zipfile
from pathlib import Path
from apex.lab.axml_build import build as axml

ROOT = Path(__file__).resolve().parents[1] / "apex/lab/fixtures/artifacts"
F: dict[str, dict[str, dict[str, object]]] = {}
EXPECT: dict[str, list[str]] = {}
GOOD_ALLOWED = {"ICS-NET-001": ["ot-proto-modbus"]}


def add(tid, expect, bad, good):
    F[tid] = {"bad": bad, "good": good}
    EXPECT[tid] = expect


J = lambda o: json.dumps(o, indent=1)

# ------------------------------------------------------------------ OS / identity / DB
add("OS-LNX-001", ["ssh-root-login", "ssh-empty-passwords", "ssh-protocol-1", "pw-hash-weak", "sysctl-aslr", "file-perm-shadow"],
    {"etc/ssh/sshd_config": "PermitRootLogin yes\nPermitEmptyPasswords yes\nProtocol 1\nMaxAuthTries 3\n",
     "etc/login.defs": "ENCRYPT_METHOD MD5\nPASS_MAX_DAYS 90\n",
     "etc/sysctl.conf": "kernel.randomize_va_space = 0\n",
     "perms.txt": "-rw-r--r--. 1 root root 1200 Jan  1 10:00 /etc/shadow\n"},
    {"etc/ssh/sshd_config": "PermitRootLogin no\nPermitEmptyPasswords no\nPasswordAuthentication no\nMaxAuthTries 3\n",
     "etc/login.defs": "ENCRYPT_METHOD SHA512\nPASS_MAX_DAYS 90\n",
     "etc/sysctl.conf": "kernel.randomize_va_space = 2\n",
     "perms.txt": "-rw-r-----. 1 root shadow 1200 Jan  1 10:00 /etc/shadow\n"})
add("OS-WIN-001", ["win-pw-length", "win-lockout", "win-uac", "win-smb1", "win-firewall"],
    {"secpol.inf": "[System Access]\nMinimumPasswordLength = 4\nLockoutBadCount = 0\nPasswordComplexity = 0\n[Registry Values]\nMACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA=4,0\n",
     "reg.txt": '"SMB1"=dword:00000001\n"EnableFirewall"=dword:00000000\n'},
    {"secpol.inf": "[System Access]\nMinimumPasswordLength = 14\nLockoutBadCount = 5\nPasswordComplexity = 1\n",
     "reg.txt": '"SMB1"=dword:00000000\n"EnableFirewall"=dword:00000001\n'})
add("OS-MAC-001", ["mac-sip", "mac-filevault", "mac-gatekeeper"],
    {"sec.txt": "System Integrity Protection status: disabled.\nFileVault is Off.\nassessments disabled\n"},
    {"sec.txt": "System Integrity Protection status: enabled.\nFileVault is On.\nassessments enabled\n"})
add("OS-PATCH-001", ["os-eol", "pkg-APEX-PKG-1"],
    {"os-release": 'ID=ubuntu\nVERSION_ID="16.04"\n', "packages.txt": "ii  libfoo1:amd64  1.0.2  amd64  foo library\n"},
    {"os-release": 'ID=ubuntu\nVERSION_ID="24.04"\n', "packages.txt": "ii  libfoo1:amd64  1.2.0  amd64  foo library\n"})
add("ID-AD-001", ["ad-no-preauth", "ad-pwd-notreq", "ad-unconstrained", "ad-priv-spn", "ad-krbtgt-age", "ad-lockout"],
    {"ad.json": J({"exported": "2026-06-01", "domain": {"min_pwd_length": 6, "lockout_threshold": 0, "krbtgt_pwd_last_set": "2022-01-01"},
                   "users": [{"sam": "svc1", "userAccountControl": 0x400000 | 0x20, "adminCount": 1, "servicePrincipalNames": ["MSSQLSvc/db:1433"]}],
                   "computers": [{"name": "APP01$", "userAccountControl": 0x80000}]})},
    {"ad.json": J({"exported": "2026-06-01", "domain": {"min_pwd_length": 14, "lockout_threshold": 5, "pwd_complexity": True, "krbtgt_pwd_last_set": "2026-03-01"},
                   "users": [{"sam": "alice", "userAccountControl": 512}], "computers": [{"name": "DC01$", "userAccountControl": 0x82000, "is_domain_controller": True}]})})
add("ID-ENTRA-001", ["entra-no-admin-mfa", "entra-legacy-auth", "entra-secret-expired", "entra-redirect"],
    {"entra.json": J({"exported": "2026-06-01", "securityDefaultsEnabled": False, "conditionalAccessPolicies": [],
                      "appRegistrations": [{"displayName": "App", "passwordCredentials": [{"startDateTime": "2023-01-01", "endDateTime": "2024-01-01"}], "web": {"redirectUris": ["http://app.example.net/cb", "https://*.example.net/cb"]}}]})},
    {"entra.json": J({"exported": "2026-06-01", "securityDefaultsEnabled": False,
                      "conditionalAccessPolicies": [{"displayName": "mfa", "state": "enabled", "grantControls": {"builtInControls": ["mfa"]}, "conditions": {"users": {"includeUsers": ["All"]}, "clientAppTypes": ["browser"]}},
                                                    {"displayName": "legacy", "state": "enabled", "grantControls": {"builtInControls": ["block"]}, "conditions": {"clientAppTypes": ["exchangeActiveSync", "other"]}}],
                      "appRegistrations": [{"displayName": "App", "passwordCredentials": [{"startDateTime": "2026-01-01", "endDateTime": "2026-12-31"}], "web": {"redirectUris": ["https://app.example.net/cb"]}}]})})
add("ID-KRB-001", ["krb-weak-crypto", "krb-des", "krb-rc4", "krb-ticket-life"],
    {"krb5.conf": "[libdefaults]\n default_realm = EXAMPLE.NET\n allow_weak_crypto = true\n default_tkt_enctypes = des-cbc-crc rc4-hmac\n permitted_enctypes = arcfour-hmac\n ticket_lifetime = 7d\n"},
    {"krb5.conf": "[libdefaults]\n default_realm = EXAMPLE.NET\n allow_weak_crypto = false\n default_tkt_enctypes = aes256-cts aes128-cts\n ticket_lifetime = 10h\n"})
add("ID-MFA-001", ["mfa-exclusions", "mfa-breakglass", "fed-sha1", "fed-unsigned", "fed-http", "legacy-protocols"],
    {"mfa.json": J({"mfa": {"excludedGroups": ["Contractors"], "breakGlassAccounts": [{"name": "bg1", "monitored": False}]},
                    "federation": [{"domain": "a.example.net", "signingAlgorithm": "rsa-sha1", "signedRequests": False, "endpoint": "http://idp.example.net/sso"}],
                    "legacyProtocols": {"imap": True, "smtp_auth": False}})},
    {"mfa.json": J({"mfa": {"excludedGroups": [], "breakGlassAccounts": [{"name": "bg1", "monitored": True}]},
                    "federation": [{"domain": "a.example.net", "signingAlgorithm": "rsa-sha256", "signedRequests": True, "endpoint": "https://idp.example.net/sso"}],
                    "legacyProtocols": {"imap": False}})})
add("DB-PG-001", ["pg-listen-all", "pg-ssl-off", "pg-md5", "pg-trust-remote"],
    {"postgresql.conf": "listen_addresses = '*'\nssl = off\npassword_encryption = md5\n", "pg_hba.conf": "host all all 10.0.0.0/8 trust\n"},
    {"postgresql.conf": "listen_addresses = 'localhost'\nssl = on\npassword_encryption = scram-sha-256\nlog_connections = on\n", "pg_hba.conf": "hostssl all all 10.0.0.0/8 scram-sha-256\n"})
add("DB-MYSQL-001", ["mysql-bind-all", "mysql-skip-grant", "mysql-local-infile"],
    {"my.cnf": "[mysqld]\nbind-address = 0.0.0.0\nskip-grant-tables\nlocal_infile = 1\n"},
    {"my.cnf": "[mysqld]\nbind-address = 127.0.0.1\nlocal_infile = 0\nsecure_file_priv = /var/lib/mysql-files\nrequire_secure_transport = ON\n"})
add("DB-MONGO-001", ["mongo-bind-all", "mongo-auth-off"],
    {"mongod.conf": "net:\n  bindIp: 0.0.0.0\nsecurity:\n  authorization: disabled\n"},
    {"mongod.conf": "net:\n  bindIp: 127.0.0.1\n  tls:\n    mode: requireTLS\nsecurity:\n  authorization: enabled\n"})
add("DB-REDIS-001", ["redis-protected-off", "redis-bind-all", "redis-no-requirepass"],
    {"redis.conf": "bind 0.0.0.0\nprotected-mode no\n"},
    {"redis.conf": "bind 127.0.0.1\nprotected-mode yes\nrequirepass changeme-in-vault\n"})
add("DB-ES-001", ["es-security-off", "es-bind-all"],
    {"elasticsearch.yml": "network.host: 0.0.0.0\nxpack.security.enabled: false\n"},
    {"elasticsearch.yml": "network.host: 127.0.0.1\nxpack.security.enabled: true\nxpack.security.http.ssl.enabled: true\n"})
add("DB-MSORA-001", ["mssql-xp-cmdshell", "mssql-sa-enabled", "mssql-mixed-mode", "ora-admin-restrictions"],
    {"mssql.json": J({"sp_configure": {"xp_cmdshell": 1}, "logins": [{"name": "sa", "is_disabled": False}], "authentication_mode": "mixed", "tls_force_encryption": False}),
     "listener.ora": "ADMIN_RESTRICTIONS_LISTENER = OFF\n"},
    {"mssql.json": J({"sp_configure": {"xp_cmdshell": 0, "clr strict security": 1}, "logins": [{"name": "sa", "is_disabled": True}], "authentication_mode": "windows", "tls_force_encryption": True}),
     "listener.ora": "ADMIN_RESTRICTIONS_LISTENER = ON\n"})
add("NET-FW-001", ["fw-default-accept", "fw-admin-open"],
    {"iptables-save.txt": "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n-A INPUT -p tcp --dport 3389 -j ACCEPT\nCOMMIT\n"},
    {"iptables-save.txt": "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT\nCOMMIT\n"})

# ------------------------------------------------------------------ platform
add("CNT-PROV-001", ["img-mutable-tag", "img-registry", "img-no-digest"],
    {"Dockerfile": "FROM evil.example.org/base:latest\nFROM python:3.12\nRUN true\n"},
    {"Dockerfile": "FROM python:3.12@sha256:" + "a" * 64 + "\nRUN true\n"})
add("CNT-RBAC-001", ["rbac-admin-broad", "rbac-wildcard-all", "rbac-secrets-read", "rbac-escalation-verbs"],
    {"rbac.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: everyone-admin}\nroleRef: {kind: ClusterRole, name: cluster-admin}\nsubjects:\n- {kind: Group, name: 'system:authenticated'}\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: too-much}\nrules:\n- {apiGroups: ['*'], resources: ['*'], verbs: ['*']}\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: reader, namespace: a}\nrules:\n- {apiGroups: [''], resources: ['secrets'], verbs: ['get','list']}\n- {apiGroups: [''], resources: ['roles'], verbs: ['escalate']}\n"},
    {"rbac.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: pods, namespace: a}\nrules:\n- {apiGroups: [''], resources: ['pods'], verbs: ['get','list']}\n"})
add("CNT-NETPOL-001", ["netpol-no-default-deny"],
    {"ns.yaml": "apiVersion: v1\nkind: Namespace\nmetadata: {name: shop}\n"},
    {"ns.yaml": "apiVersion: v1\nkind: Namespace\nmetadata: {name: shop}\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: deny, namespace: shop}\nspec:\n  podSelector: {}\n  policyTypes: [Ingress]\n"})
add("CLOUD-AWS-001", ["aws-sg-admin", "aws-s3-pab", "aws-root-mfa", "aws-ebs-unencrypted"],
    {"aws.json": J({"exported": "2026-06-01", "SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}],
                    "Buckets": [{"Name": "b1", "PublicAccessBlock": {}, "Encryption": None}], "CredentialReport": [{"user": "<root_account>", "mfa_active": "false", "access_key_1_active": "false"}],
                    "Volumes": [{"VolumeId": "vol-1", "Encrypted": False}]})},
    {"aws.json": J({"exported": "2026-06-01", "SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}],
                    "Buckets": [{"Name": "b1", "PublicAccessBlock": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, "Encryption": {"Rule": "AES256"}}],
                    "CredentialReport": [{"user": "<root_account>", "mfa_active": "true", "access_key_1_active": "false"}], "Volumes": [{"VolumeId": "vol-1", "Encrypted": True}]})})
add("CLOUD-AZ-001", ["az-blob-public", "az-nsg-admin", "az-kv-purge"],
    {"az.json": J({"storageAccounts": [{"name": "st1", "allowBlobPublicAccess": True, "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2"}],
                   "networkSecurityGroups": [{"name": "nsg", "securityRules": [{"name": "rdp", "direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "*", "destinationPortRange": "3389"}]}],
                   "keyVaults": [{"name": "kv1", "enablePurgeProtection": False, "enableSoftDelete": True}]})},
    {"az.json": J({"storageAccounts": [{"name": "st1", "allowBlobPublicAccess": False, "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2"}],
                   "networkSecurityGroups": [{"name": "nsg", "securityRules": [{"name": "web", "direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "*", "destinationPortRange": "443"}]}],
                   "keyVaults": [{"name": "kv1", "enablePurgeProtection": True, "enableSoftDelete": True}]})})
add("CLOUD-GCP-001", ["gcp-fw-admin", "gcp-bucket-public", "gcp-sa-key-old", "gcp-primitive-role"],
    {"gcp.json": J({"exported": "2026-06-01", "firewalls": [{"name": "fw1", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}],
                    "buckets": [{"name": "bk", "iamBindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}],
                    "serviceAccountKeys": [{"serviceAccount": "sa@p.iam", "keyType": "USER_MANAGED", "validAfterTime": "2025-01-01T00:00:00Z"}],
                    "projectIamBindings": [{"role": "roles/editor", "members": ["123-compute@developer.gserviceaccount.com"]}]})},
    {"gcp.json": J({"exported": "2026-06-01", "firewalls": [{"name": "fw1", "sourceRanges": ["10.0.0.0/8"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}],
                    "buckets": [{"name": "bk", "iamBindings": [{"role": "roles/storage.objectViewer", "members": ["group:team@example.net"]}]}],
                    "serviceAccountKeys": [{"serviceAccount": "sa@p.iam", "keyType": "SYSTEM_MANAGED", "validAfterTime": "2025-01-01T00:00:00Z"}], "projectIamBindings": []})})
add("PRIV-LOG-001", ["log-email", "log-card", "log-national-id", "log-token", "log-password"],
    {"app.log": "2026-01-01 user jane.doe@corp-mail.net logged in\ncard 4532015112830366 charged\nssn 123-45-6789\nauth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh1234\nlogin password=hunter2x\n"},
    {"app.log": "2026-01-01 user id=1042 logged in\ncard ****0366 charged\ntest card 4111111111111111\nsupport@example.com contacted\n"})
add("PRIV-BKP-001", ["bkp-unencrypted", "bkp-retention", "bkp-public", "bkp-world-readable"],
    {"backups.json": J({"max_retention_days": 90, "backups": [{"name": "db", "encrypted": False, "retention_days": 400, "public": True, "deletion_policy": "none"}]}),
     "backup-listing.txt": "-rw-r--r-- 1 root root 1048576 Jan 1 10:00 /var/backups/db.sql.gz\n-rw-r--r-- 1 root root 1048576 Jan 1 10:00 /var/backups/db.tar.gz\n"},
    {"backups.json": J({"max_retention_days": 90, "backups": [{"name": "db", "encrypted": True, "retention_days": 30, "public": False, "deletion_policy": "expire"}]}),
     "backup-listing.txt": "-rw------- 1 root root 1048576 Jan 1 10:00 /var/backups/db.tar.gz\n"})
add("IOT-WIFI-001", ["wifi-wpa1", "wifi-tkip", "wifi-short-psk", "wifi-wps"],
    {"hostapd.conf": "ssid=lab\nwpa=1\nwpa_pairwise=TKIP\nwpa_passphrase=short\nwps_state=2\n"},
    {"hostapd.conf": "ssid=lab\nwpa=2\nwpa_pairwise=CCMP\nwpa_passphrase=averylongpassphrase-1\nwpa_key_mgmt=WPA-PSK SAE\nieee80211w=2\n"})
add("IOT-FW-001", ["fw-empty-pw", "fw-md5crypt", "fw-uid0", "fw-telnetd"],
    {"squashfs-root/etc/shadow": "root::0:0:::\nadmin:$1$abc$xxxxxxxxxxxxxxxxxxxxxx:0:0:::\n", "squashfs-root/etc/passwd": "root:x:0:0:root:/root:/bin/sh\ntoor:x:0:0::/:/bin/sh\n",
     "squashfs-root/etc/init.d/rcS": "telnetd -l /bin/sh\n"},
    {"squashfs-root/etc/shadow": "root:*:0:0:::\n", "squashfs-root/etc/passwd": "root:x:0:0:root:/root:/bin/sh\n", "squashfs-root/etc/init.d/rcS": "# telnetd disabled\ndropbear -w\n"})


def pcap_bytes(write: bool) -> bytes:
    def pkt(sp, dp, payload):
        tcp = struct.pack(">HHIIBBHHH", sp, dp, 0, 0, 5 << 4, 0x18, 8192, 0, 0) + payload
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, bytes([10, 0, 0, 5]), bytes([10, 0, 0, 9])) + tcp
        return b"\x00" * 12 + b"\x08\x00" + ip
    fn = 6 if write else 3
    mb = struct.pack(">HHHBB", 1, 0, 6, 1, fn) + struct.pack(">HH", 0, 1)
    p = pkt(40000, 502, mb)
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 0, 0, len(p), len(p)) + p
add("ICS-NET-001", ["ot-proto-modbus", "ot-write"], {"cap.pcap": pcap_bytes(True)}, {"cap.pcap": pcap_bytes(False)})
add("ICS-PLC-001", ["plc-default-cred", "plc-remote-prog", "plc-no-auth", "plc-no-fw-sig"],
    {"plc.json": J({"admin": {"password": "admin"}, "remoteProgramming": True, "authentication": False, "firmwareSignatureCheck": False})},
    {"plc.json": J({"admin": {"password": "Zx9-long-unique-value"}, "remoteProgramming": False, "authentication": True, "firmwareSignatureCheck": True})})


def wp(**kw):
    d = {"schema": "apex-wp-diagnostic/1", "core": {"version": "6.5"}, "php": {"version": "8.2.1"}, "plugins": [], "themes": [], "config": {}}
    d.update(kw)
    return J(d)
add("WP-ROLE-001", ["wp-role-cap", "wp-default-role"],
    {"inv.json": wp(roles=[{"slug": "subscriber", "caps": ["read", "unfiltered_html"]}], users_can_register=True, default_role="editor")},
    {"inv.json": wp(roles=[{"slug": "subscriber", "caps": ["read"]}], users_can_register=True, default_role="subscriber")})
add("WP-APPPW-001", ["wp-apppw-http"], {"inv.json": wp(app_credentials={"available": True, "site_https": False, "total": 0})},
    {"inv.json": wp(app_credentials={"available": True, "site_https": True, "total": 0})})
add("WP-MS-002", ["ms-super-admins", "ms-open-registration", "ms-upload-plugins"],
    {"inv.json": wp(multisite_details={"is_multisite": True, "super_admin_count": 5, "registration": "all", "upload_plugins_menu": True})},
    {"inv.json": wp(multisite_details={"is_multisite": True, "super_admin_count": 1, "registration": "none", "upload_plugins_menu": False})})
add("WP-WOO-002", ["woo-route-no-perm", "woo-nopriv-ajax", "woo-order-idor"],
    {"shop.php": "<?php\nregister_rest_route('shop/v1', '/orders', array('methods' => 'GET', 'callback' => 'get_orders'));\nadd_action('wp_ajax_nopriv_get_order_details', 'x');\nfunction show_order() {\n  $o = wc_get_order($_GET['order_id']);\n  echo $o->get_total();\n}\n"},
    {"shop.php": "<?php\nregister_rest_route('shop/v1', '/orders', array('methods' => 'GET', 'callback' => 'get_orders', 'permission_callback' => function() { return current_user_can('manage_woocommerce'); }));\nfunction show_order() {\n  $o = wc_get_order($_GET['order_id']);\n  if ( ! current_user_can('manage_woocommerce') && $o->get_customer_id() !== get_current_user_id() ) { return; }\n}\n"})
add("WP-AGENT-001", ["agent-APEX-WP-1", "agent-php-eol", "agent-debug-display", "agent-file-edit"],
    {"inv.json": wp(php={"version": "7.4.33"}, plugins=[{"slug": "vuln-plugin", "name": "V", "version": "1.0.0", "active": True}],
                    config={"wp_debug": True, "wp_debug_display": True, "disallow_file_edit": False})},
    {"inv.json": wp(plugins=[{"slug": "vuln-plugin", "name": "V", "version": "2.0.0", "active": True}], config={"wp_debug": False, "wp_debug_display": False, "disallow_file_edit": True, "force_ssl_admin": True})})

# ------------------------------------------------------------------ mobile
MAN_BAD = ("manifest", {"package": "net.example.bad"}, [("uses-sdk", {"minSdkVersion": 19, "targetSdkVersion": 26}, []),
          ("application", {"debuggable": True, "allowBackup": True, "usesCleartextTraffic": True}, [
              ("activity", {"name": ".Main", "exported": True}, [("intent-filter", {}, [("action", {"name": "android.intent.action.MAIN"}, []), ("category", {"name": "android.intent.category.LAUNCHER"}, [])])]),
              ("service", {"name": ".Sync", "exported": True}, []),
              ("activity", {"name": ".Deep", "exported": True}, [("intent-filter", {}, [("category", {"name": "android.intent.category.BROWSABLE"}, []), ("data", {"scheme": "https", "host": "app.example.net"}, [])])])])])
MAN_GOOD = ("manifest", {"package": "net.example.good"}, [("uses-sdk", {"minSdkVersion": 26, "targetSdkVersion": 34}, []),
           ("application", {"debuggable": False, "allowBackup": False, "usesCleartextTraffic": False}, [
               ("activity", {"name": ".Main", "exported": True}, [("intent-filter", {}, [("action", {"name": "android.intent.action.MAIN"}, []), ("category", {"name": "android.intent.category.LAUNCHER"}, [])])]),
               ("service", {"name": ".Sync", "exported": False}, [])])])


def apk(tree):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("AndroidManifest.xml", axml(tree))
        z.writestr("classes.dex", b"dex\n035\0")
    return b.getvalue()


def ipa(plist, ents=None):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("Payload/App.app/Info.plist", plistlib.dumps(plist))
        if ents:
            z.writestr("Payload/App.app/archived-expanded-entitlements.xcent", plistlib.dumps(ents))
    return b.getvalue()


add("MOB-APK-001", ["apk-debuggable", "apk-allow-backup", "apk-cleartext", "apk-exported", "apk-min-sdk"], {"bad.apk": apk(MAN_BAD)}, {"good.apk": apk(MAN_GOOD)})
add("MOB-IPA-001", ["ipa-ats-off", "ipa-get-task-allow", "ipa-file-sharing", "ipa-url-scheme"],
    {"bad.ipa": ipa({"CFBundleIdentifier": "net.example.bad", "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}, "UIFileSharingEnabled": True,
                     "CFBundleURLTypes": [{"CFBundleURLSchemes": ["badapp"]}]}, {"get-task-allow": True})},
    {"good.ipa": ipa({"CFBundleIdentifier": "net.example.good", "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False}}, {"get-task-allow": False})})
add("MOB-WEBVIEW-001", ["webview-js-interface", "webview-universal-file", "webview-ssl-proceed", "webview-intent-url", "deeplink-unverified"],
    {"AndroidManifest.xml": axml(MAN_BAD), "Main.java": "class Main {\n void f(WebView w) {\n  w.getSettings().setJavaScriptEnabled(true);\n  w.addJavascriptInterface(new Bridge(), \"b\");\n  w.getSettings().setAllowUniversalAccessFromFileURLs(true);\n  w.loadUrl(getIntent().getDataString());\n }\n void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) { h.proceed(); }\n}\n"},
    {"AndroidManifest.xml": axml(MAN_GOOD), "Main.java": "class Main {\n void f(WebView w) {\n  // w.getSettings().setAllowFileAccess(true);\n  w.getSettings().setJavaScriptEnabled(true);\n  w.loadUrl(\"https://app.example.net/\");\n }\n}\n"})
add("MOB-STORE-001", ["store-world", "store-prefs-secret", "store-log-secret", "store-external", "store-allow-backup"],
    {"AndroidManifest.xml": axml(MAN_BAD), "Store.java": "class S {\n void f(Context c) {\n  c.openFileOutput(\"x\", Context.MODE_WORLD_READABLE);\n  c.getSharedPreferences(\"p\", 0).edit().putString(\"password\", pw).apply();\n  Log.d(\"t\", \"token=\" + token);\n  File d = Environment.getExternalStorageDirectory();\n }\n}\n"},
    {"AndroidManifest.xml": axml(MAN_GOOD), "Store.java": "class S {\n void f(Context c) {\n  EncryptedSharedPreferences.create(c, \"p\", key, a, b).edit().putString(\"k\", v).apply();\n }\n}\n"})
add("DESK-ELEC-001", ["elec-node-integration", "elec-no-context-isolation", "elec-no-websecurity", "elec-open-external", "elec-http-load"],
    {"main.js": "const w = new BrowserWindow({webPreferences: {nodeIntegration: true, contextIsolation: false, webSecurity: false}});\nw.loadURL('http://remote.example.net/');\nfunction open(u){ shell.openExternal(u); }\n"},
    {"main.js": "const w = new BrowserWindow({webPreferences: {nodeIntegration: false, contextIsolation: true, sandbox: true, preload: p}});\nw.loadURL('https://app.example.net/');\nfunction open(u){ if (!u.startsWith('https://')) return; shell.openExternal(u); }\n"})
add("DESK-UPD-001", ["upd-http-feed", "upd-no-verify", "upd-sparkle-nokey"],
    {"app-update.yml": "provider: generic\nurl: http://updates.example.net/app\nverifyUpdateCodeSignature: false\n",
     "Info.plist": plistlib.dumps({"SUFeedURL": "https://updates.example.net/appcast.xml"}).decode()},
    {"app-update.yml": "provider: generic\nurl: https://updates.example.net/app\n",
     "Info.plist": plistlib.dumps({"SUFeedURL": "https://updates.example.net/appcast.xml", "SUPublicEDKey": "abc="}).decode()})
add("DESK-IPC-001", ["ipc-expose-raw", "ipc-open-channel", "ipc-handler-sink"],
    {"preload.js": "contextBridge.exposeInMainWorld('api', { ipcRenderer });\nconst f = (channel, ...a) => ipcRenderer.invoke(channel, ...a);\n",
     "main.js": "ipcMain.handle('run', (event, cmd) => {\n  return child_process.exec(cmd);\n});\n"},
    {"preload.js": "contextBridge.exposeInMainWorld('api', { save: (d) => ipcRenderer.invoke('save-doc', d) });\n",
     "main.js": "ipcMain.handle('save-doc', (event, d) => {\n  if (new URL(event.senderFrame.url).origin !== APP) return;\n  return fs.writeFile(P, d);\n});\n"})
add("AI-PI-001", ["pi-system-interp"],
    {"bot.py": "def build(user_input):\n    return [{\"role\": \"system\", \"content\": f\"You are a helper. The user said: {user_input}\"}]\n"},
    {"bot.py": "def build(user_input):\n    return [{\"role\": \"system\", \"content\": \"You are a helper.\"}, {\"role\": \"user\", \"content\": user_input}]\n"})
add("AI-AGENT-001", ["agent-hi-no-approval", "agent-wildcard-scope", "agent-no-sandbox", "agent-open-network", "agent-shared-creds"],
    {"agent.json": J({"tools": [{"name": "shell", "capabilities": ["exec"], "scopes": ["*"], "sandbox": False, "credentials": "shared"},
                                {"name": "fetch", "allow_network": True, "credentials": "shared"}]})},
    {"agent.json": J({"tools": [{"name": "search", "capabilities": ["read"], "scopes": ["docs:read"], "credentials": "search-ro"},
                                {"name": "shell", "capabilities": ["exec"], "requires_approval": True, "sandbox": True, "scopes": ["tmp"]}]})})
add("AI-RAG-001", ["rag-no-filter", "rag-isolation-off"],
    {"rag.py": "def ask(q):\n    return vectorstore.similarity_search(q, k=5)\n", "cfg.yaml": "retrieval:\n  tenant_isolation: false\n"},
    {"rag.py": "def ask(q, user):\n    return vectorstore.similarity_search(q, k=5, filter={'tenant': user.tenant})\n", "cfg.yaml": "retrieval:\n  tenant_isolation: true\n"})
add("AI-OUT-001", ["out-sink"],
    {"gen.py": "def run(client, p):\n    r = client.chat.completions.create(model='m', messages=p)\n    code = r.choices[0].message.content\n    eval(code)\n"},
    {"gen.py": "def run(client, p):\n    r = client.chat.completions.create(model='m', messages=p)\n    return r.choices[0].message.content\n"})
add("BC-REENT-001", ["sol-reentrancy", "sol-tx-origin", "sol-unchecked-call", "sol-old-arith"],
    {"Vault.sol": "pragma solidity ^0.6.0;\ncontract Vault {\n  mapping(address => uint) public balances;\n  address owner;\n  function withdraw(uint a) public {\n    require(balances[msg.sender] >= a);\n    (bool ok, ) = msg.sender.call{value: a}(\"\");\n    balances[msg.sender] -= a;\n  }\n  function setOwner(address o) public { require(tx.origin == owner); owner = o; }\n  function ping(address t) public {\n    t.call(\"\");\n  }\n}\n"},
    {"Vault.sol": "pragma solidity ^0.8.20;\ncontract Vault is ReentrancyGuard {\n  mapping(address => uint) public balances;\n  function withdraw(uint a) public nonReentrant {\n    require(balances[msg.sender] >= a);\n    balances[msg.sender] -= a;\n    (bool ok, ) = msg.sender.call{value: a}(\"\");\n    require(ok);\n  }\n}\n"})
add("BC-UPG-001", ["upg-open-initialize", "upg-open-authorize", "upg-constructor", "upg-no-gap"],
    {"Impl.sol": "contract Impl is Initializable, UUPSUpgradeable {\n  address owner;\n  constructor() { owner = msg.sender; }\n  function initialize(address o) public { owner = o; }\n  function _authorizeUpgrade(address n) internal override {}\n}\n"},
    {"Impl.sol": "contract Impl is Initializable, UUPSUpgradeable, OwnableUpgradeable {\n  uint256[50] private __gap;\n  address owner;\n  constructor() { _disableInitializers(); }\n  function initialize(address o) public initializer { owner = o; }\n  function _authorizeUpgrade(address n) internal override onlyOwner {}\n}\n"})

ADV = [{"id": "APEX-PKG-1", "component_type": "package", "component": "libfoo1", "title": "Synthetic advisory for tests", "severity": "high", "ranges": [{"introduced": "0", "fixed": "1.1.0"}]},
       {"id": "APEX-WP-1", "component_type": "plugin", "component": "vuln-plugin", "title": "Synthetic plugin advisory for tests", "severity": "high", "ranges": [{"introduced": "0", "fixed": "1.5.0"}]}]


def main():
    if ROOT.exists():
        shutil.rmtree(ROOT)
    for tid, kinds in F.items():
        for kind, files in kinds.items():
            for rel, content in files.items():
                p = ROOT / tid / kind / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content if isinstance(content, bytes) else content.encode())
    (ROOT / "EXPECT.json").write_text(json.dumps({"expect": EXPECT, "good_allowed": GOOD_ALLOWED}, indent=1))
    (ROOT / "advisories_artifacts.json").write_text(json.dumps({"advisories": ADV}, indent=1))
    print(len(F), "reviewers with fixtures")


if __name__ == "__main__":
    main()
