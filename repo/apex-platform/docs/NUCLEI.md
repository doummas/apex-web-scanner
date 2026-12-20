# Nuclei integration

APEX can run [Nuclei](https://github.com/projectdiscovery/nuclei) (MIT) as an optional engine. Two tests exist: NUC-DEFAULT-001 (curated subset of the public default templates) and NUC-CUSTOM-001 (templates you supply). Neither the binary nor the default templates are bundled.

## Install
```bash
bash scripts/install_nuclei.sh          # nuclei release binary to ~/bin and a clone of nuclei-templates to ~/nuclei-templates
export PATH=$HOME/bin:$PATH APEX_NUCLEI_TEMPLATES=$HOME/nuclei-templates
apex nuclei templates                   # shows what APEX detected
```
`APEX_NUCLEI_BIN` points at a specific binary. Without a binary the tests are recorded as blocked, never executed.

## Run
```bash
apex nuclei validate apex/lab/nuclei-templates/custom         # lint only
apex nuclei run http://127.0.0.1:9001 --custom apex/lab/nuclei-templates/custom \
  --allow-cidr 127.0.0.0/8 --mode LAB_ONLY --authorized-by me --reference lab --i-am-authorized
apex scan https://example.org --profile nuclei --options-file opts.json ...   # opts.json: {"nuclei_custom_templates": ["./my-templates"]}
```
Options: `nuclei_templates` (directory), `nuclei_custom_templates` (files or directories), `nuclei_subdirs` (relative paths inside the template directory to use instead of the default four), `nuclei_ids`, `nuclei_timeout` (seconds, default 300), `nuclei_default` (false disables the default run). The API accepts only `nuclei_ids`, `nuclei_subdirs` and `nuclei_timeout`; template paths are CLI-only.

## Default templates
The default run uses `http/technologies`, `http/exposures`, `http/misconfiguration` and `http/exposed-panels`, with protocol types http, dns and ssl. Outside LAB_ONLY mode these tags are excluded: dos, fuzz, intrusive, bruteforce, brute-force, default-login, default-logins, destructive, oast, rce, sqli, lfi, ssrf, xxe, ssti, fileupload. A full run against the lab took about three minutes at 50 requests per second.

## Custom templates and the linter
Before running, every custom template is parsed and rejected when it: is not valid YAML or lacks id or info.name; uses the code, javascript, headless, file, tcp, network, websocket, whois or flow protocols; references interactsh or OAST; uses absolute URLs other than `{{BaseURL}}`, `{{RootURL}}` or `{{Hostname}}`; pins a foreign Host in raw requests; uses payload or attack sections (brute-force style); or carries a denied tag. If nothing passes, the test is recorded as blocked with the reasons. The linter is a conservative filter, not a guarantee; review third-party templates. Lab examples are in `apex/lab/nuclei-templates/custom` and rejected examples in `.../rejected`.

## Scope and safety
- The target is checked against scope before launch. The scope's rate limit and concurrency are passed to Nuclei (`-rl`, `-c`); redirects are limited (`-mhe 20`); retries are 0; update checks and interactsh are off.
- Nuclei makes its own network connections, so APEX cannot audit each request. Every returned result is re-checked against scope and out-of-scope results are dropped.
- The emergency stop and scan cancellation kill the Nuclei process. A run that exceeds its timeout is killed and recorded as failed.

## Findings
Rule ids NUC-DEFAULT-001 and NUC-CUSTOM-001; the component is the template id. Severity comes from the template. A result is CONFIRMED only when the template is tagged as a passive detection (tech, exposure, misconfig, detect, panel, config), has no CVE classification or denied tag, and APEX's own request to the matched URL returns a 2xx or 3xx status; the finding then carries two independent evidence entries. Everything else stays POTENTIAL. Extracted values are redacted and truncated, and withheld for templates with sensitive-looking tags. A match is not exploitation, and the quality of a template is its author's responsibility.

## Tests
`tests/test_nuclei.py` (skips when the binary is missing). Custom templates matched all three planted features on the vulnerable lab (git ref, Apache banner, source map) and nothing on the clean lab; the WordPress readme template matched the vulnerable WordPress lab only.
