# sap-security-scan

A zero-dependency (Python standard library only, 3.8+) static security and clean-code scanner for SAP development repositories:

- **ABAP** in abapGit layout (`*.abap`, DDIC CDS source `*.asddls`)
- **SAP BTP / CAP** projects (CDS models, `package.json` cds config, `xs-security.json`, `xs-app.json`, `mta.yaml`, `manifest.yml`, `default-env.json`, Dockerfiles, Kyma/Kubernetes manifests, `srv/*.js|ts` handlers)

One file (`sapscan.py`), text / Markdown / JSON / SARIF output, `.sapscanignore`, inline suppression, masked secrets, CI-friendly exit codes.

> **Unofficial community tool, not affiliated with or endorsed by SAP SE.** SAP, ABAP, BTP etc. are trademarks of SAP SE.

## Honest scope

sapscan is a **fast, offline pre-filter based on static heuristics** (line/statement patterns, a light variable-origin tracker for dynamic SQL, brace parsing for CDS). It is **not** a replacement for ABAP Test Cockpit (ATC), the Code Vulnerability Analyzer, or a real SAST product, and it does not do full data-flow or type analysis. Every finding is a hint to verify in the code; no findings does not mean secure. Details in [Limitations](#limitations).

### How it complements ATC

| | ATC / Code Vulnerability Analyzer | sapscan |
|---|---|---|
| Runs where | in an ABAP system (needs the code imported) | anywhere, on files, no SAP system, no license |
| Analysis | semantic, with system knowledge (types, call graph, data flow) | syntactic heuristics |
| Typical use | transport release gate, quality gate | pull-request check on the abapGit repo, pre-commit, CAP/BTP config review in the same run |
| Covers BTP / CAP config | no | yes (`xs-security.json`, approuter, CDS auth, MTA, containers) |

Use ATC for authoritative ABAP results. Use sapscan to get quick feedback in Git, before the code reaches the system, and to review the BTP side of a project that ATC never sees.

## Quick start

```bash
python sapscan.py                      # scan the current directory
python sapscan.py path/to/repo         # scan another folder
python sapscan.py . -f md -o report.md # Markdown report with summary table
python sapscan.py . -f sarif -o sapscan.sarif   # for GitHub code scanning
python sapscan.py . --fail-on high --min-severity low --exclude "legacy/**"
python sapscan.py rules                # list all rules
```

| Option | Meaning |
|---|---|
| `-f text\|md\|json\|sarif` | output format (default `text`) |
| `-o FILE` | write the report; format follows the extension (`.md`, `.json`, `.sarif`) |
| `--fail-on {critical,high,medium,low,none}` | exit code 1 at or above this severity (default `high`) |
| `--min-severity {critical,high,medium,low,info}` | hide findings below this severity (default `low`, so `info` is hidden) |
| `--exclude GLOB` | skip files/folders (repeatable) |
| `-q` | no console report (useful together with `-o`) |

Exit codes: `0` nothing at or above `--fail-on`, `1` findings at or above it, `2` usage error (e.g. path is not a directory).

### Ignoring and suppressing

- `.sapscanignore` in the scanned root: one glob or folder per line (`legacy/`, `*.generated.abap`), `#` for comments.
- Inline suppression on the line (or on a comment line directly above), optionally for specific rules:
  - ABAP: `DELETE FROM zlog WHERE ... . " sapscan:ignore ABP-002` or a `* sapscan:ignore` line above
  - JS/TS: `eval(x) // sapscan:ignore BTP-006`
  - YAML: `NODE_ENV: development # sapscan:ignore BTP-004`
- Files in `test`, `tests`, `examples`, `docs`, `fixtures` ... folders are downgraded by one severity level and marked `test file`.
- Secret values are always masked in every output format: first 4 and last 2 characters (`Wint…4!`).

## Example output

Real output of `python sapscan.py examples --min-severity high` (the `examples/` folder contains small, intentionally vulnerable and clearly synthetic samples; the scan path is shortened):

```text
sapscan 0.1.0 - 11 files scanned in ./examples

HIGH     ABP-001  Dynamic SQL built from variables (SQL injection)  (1)
    abap/src/zcl_demo_orders.clas.abap:14   [high] dynamic WHERE clause (lv_where) is built from variables without cl_abap_dyn_prg
        SELECT * FROM zorders INTO TABLE @rt_orders WHERE (lv_where).
    fix: Pass values as host variables (@lv_x). If a dynamic clause is unavoidable, escape every value with cl_abap_dyn_prg=>quote( ) / escape_quotes( ) and check names with check_table_name_str( ), check_column_name( ) or check_whitelist_str( ).

HIGH     ABP-003  Dangerous or dynamic ABAP statements (code generation, kernel calls, file access)  (2)
    abap/src/zdemo_report.prog.abap:7   [high] CALL TRANSACTION with dynamic name (p_tcode)
        CALL TRANSACTION p_tcode USING lt_bdc MODE 'N'.
    abap/src/zdemo_report.prog.abap:8   [high] file access with variable file name (p_file) and no FILE_VALIDATE_NAME / cl_fs_path / S_DATASET check (path traversal)
        OPEN DATASET p_file FOR INPUT IN TEXT MODE ENCODING DEFAULT.
    fix: Avoid dynamic code generation and kernel calls. Use fixed transaction/report names or a whitelist (cl_abap_dyn_prg=>check_whitelist_str), validate file names with FILE_VALIDATE_NAME / cl_fs_path and check S_DATASET.

HIGH     ABP-004  Hard-coded credentials, default users or user-name bypass  (2)
    abap/src/zcl_demo_orders.clas.abap:26   [high] literal assigned to credential-like name 'password'
        lo_client->authenticate( username = 'SVC_SYNC' password = 'Wint…4!' ).
    abap/src/zcl_demo_orders.clas.abap:27   [high] logic bound to a literal user name (bypass / default user)
        IF sy-uname = 'DDIC'.
    fix: Keep secrets out of the code: use RFC/HTTP destinations (SM59), the secure store (SSF/STRUST), BTP Credential Store or the communication arrangement. Do not branch on literal user names or default clients; use authorization objects.

HIGH     BTP-001  CAP service or entity open to everyone  (2)
    cap/srv/catalog-service.cds:4   [high] service CatalogService has no @requires/@restrict and 2 unprotected member(s): Books, submitOrder
        service CatalogService @(path: '/catalog') {
    cap/srv/catalog-service.cds:10   [high] role 'any' grants access to everyone (including unauthenticated users)
        @restrict: [{ grant: '*', to: 'any' }]
    fix: Protect the service with @requires: '<role>' or @restrict: [{ grant: '...', to: '<role>' }] on the service or on every exposed entity/action; never use to: 'any' for non-public data.

HIGH     BTP-002  xs-security.json weakness (scopes, redirect URIs, token validity)  (1)
    cap/xs-security.json:7   [high] redirect URI over plain http (http://app.example.com/login/callback)
        "redirect-uris": ["http://app.example.com/login/callback"],
    fix: Define role templates for every scope, restrict redirect URIs to your own HTTPS hosts, use short token lifetimes and no wildcard grants.

HIGH     BTP-003  CAP auth/db configuration unsuitable for production  (1)
    cap/package.json:6   [high] cds.requires.auth.kind 'mocked' without a [production] override (production would run without real authentication)
        "auth": { "kind": "mocked" },
    fix: Use cds.requires.auth.kind = xsuaa or ias in the [production] profile; keep mocked/dummy auth and sqlite to the development profile only.

HIGH     BTP-004  Secrets or unsafe settings in mta.yaml, manifest.yml, default-env.json, .env  (1)
    cap/mta.yaml:9   [high] TLS certificate verification disabled
        NODE_TLS_REJECT_UNAUTHORIZED: 0
    fix: Never commit default-env.json / .cdsrc-private.json / .env with credentials. Use service bindings and ~{...}/${...} placeholders, no-route for DB deployers, and leave TLS verification enabled.

HIGH     BTP-005  Approuter (xs-app.json) route without authentication or scope  (1)
    cap/xs-app.json:4   [high] route ^/api/(.*)$ has authenticationType none and is not clearly static
        { "source": "^/api/(.*)$", "target": "$1", "destination": "srv-api", "authenticationType": "none" },
    fix: Use authenticationType xsuaa/ias for every route except clearly static resources, set csrfProtection for state-changing routes and require a scope on API routes.

HIGH     BTP-006  Insecure CAP handler code (CQN injection, privilege escalation, TLS off, ...)  (2)
    cap/srv/catalog-service.js:6   [high] string-built CQN predicate (CQN injection)
        return SELECT.from('Books').where(`title like '%${req.query.q}%'`)
    cap/srv/catalog-service.js:9   [high] TLS verification disabled
        const agent = new https.Agent({ rejectUnauthorized: false })
    fix: Use CQN objects and parameters (.where({ ID: id })), never concatenate user input into queries, keep TLS verification on, do not use privileged users in public handlers and never log tokens.

Summary: critical 0 | high 13 | medium 0 | low 0 | info 0
Guides: Clean ABAP https://github.com/SAP/styleguides/blob/main/clean-abap/CleanABAP.md | CAP security https://cap.cloud.sap/docs/guides/security/
```

## Using it in CI on an abapGit repository

abapGit serializes ABAP objects to files (for example `src/zcl_orders.clas.abap`), so a normal Git checkout is all sapscan needs. GitHub Actions example with SARIF upload (findings show up in the Security tab and as pull-request annotations):

```yaml
name: SAP security scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  sapscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      # pin to a release tag or commit SHA in real use
      - run: curl -fsSLO https://raw.githubusercontent.com/algebrainx/sap-security-scan/main/sapscan.py
      - run: python sapscan.py . -f sarif -o sapscan.sarif --fail-on none -q
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sapscan.sarif
      - name: Gate the build
        run: python sapscan.py . --fail-on high
```

Other CI systems (GitLab CI, Azure DevOps, Jenkins) only need `python sapscan.py . --fail-on high`; the exit code does the gating. For a clean-up phase start with `--fail-on critical` and tighten later.

## Docker

```bash
docker run --rm -v "$PWD:/work" ghcr.io/algebrainx/sap-security-scan .
docker run --rm -v "$PWD:/work" ghcr.io/algebrainx/sap-security-scan . -f sarif -o sapscan.sarif
```

Build it yourself with `docker build -t sap-security-scan .`. On Windows Git Bash use `MSYS_NO_PATHCONV=1` and `-v "$(pwd -W):/work"`. The image runs as a non-root user and contains git only to honour `.gitignore`.

## Rules

Severities are defaults; individual findings can be raised or lowered (for example an unchecked dynamic WHERE clause is `medium`, a clearly concatenated one is `high`).

### ABAP

| ID | Severity | What it looks for |
|---|---|---|
| ABP-001 | high | Dynamic SQL built from variables: `WHERE (lv)` / `FROM (lv)` / `ORDER BY (lv)` / dynamic column lists whose variable is assembled with `&&`, `\|...{ }...\|` or `CONCATENATE` without `cl_abap_dyn_prg`; ADBC `execute_query/update/ddl` with concatenated strings; `EXEC SQL` (medium) |
| ABP-002 | medium | File contains `DELETE`/`MODIFY`/`UPDATE`/`INSERT` on database tables, `CALL TRANSACTION`, `SUBMIT` or `CALL FUNCTION ... DESTINATION` but no `AUTHORITY-CHECK` anywhere (file-level heuristic; test includes are skipped) |
| ABP-003 | high / critical | `CALL TRANSACTION` / `SUBMIT (var)` with dynamic names, `CALL FUNCTION var` (medium), `CALL '...'` kernel calls, `OPEN/DELETE DATASET` with variable file names and no `FILE_VALIDATE_NAME`/`cl_fs_path`/`S_DATASET` check, and **critical** dynamic code generation (`GENERATE SUBROUTINE POOL`, `INSERT/READ/GENERATE REPORT`, `EDITOR-CALL FOR REPORT`) |
| ABP-004 | high | Hard-coded credentials (`password = '...'`, `VALUE '...'`, `Basic ...` headers, base64 of `user:pass`), logic on literal users (`sy-uname = 'DDIC'`) or default clients (`sy-mandt = '000'`) |
| ABP-005 | medium / low / info | `AUTHORITY-CHECK` or `AUTHORITY_CHECK_TCODE` without evaluating `sy-subrc`, `CALL TRANSACTION ... WITHOUT AUTHORITY-CHECK`; `BREAK-POINT`/`BREAK <user>`/`SET PARAMETER ID` leftovers (low); RFC to destination `NONE`/trusted (info) |
| ABP-006 | medium / low | `SELECT` inside `LOOP`/`DO`/`WHILE`, `COMMIT WORK` in loops, empty `CATCH cx_root` / `cx_sy_no_handler`, `SELECT ... ENDSELECT`, `SELECT *`, `FOR ALL ENTRIES` without an emptiness check, `WAIT UP TO` |
| ABP-007 | medium | `MESSAGE`, `WRITE`, `cl_demo_output`, `cl_bali_*` output of variables named like password/pwd/secret/token/iban/ssn/steuer/gehalt/salary (literal text is ignored) |
| ABP-008 | low / info | `GUI_DOWNLOAD`/`GUI_UPLOAD`/`WS_*`, `FORM` routines (info), `TABLES`, `HEADER LINE`/`OCCURS` |
| ABP-009 | medium | DDIC CDS views (`*.asddls`) without `@AccessControl.authorizationCheck` or with `#NOT_REQUIRED` |

ABAP sources are split into statements first: comment lines (`*` in column 1) and trailing `"` comments are removed, chained statements (`DATA: a, b.`) are expanded, string literals and templates are respected, matching is case-insensitive. Commented-out code is ignored.

### SAP BTP / CAP

| ID | Severity | What it looks for |
|---|---|---|
| BTP-001 | high / info | CDS `service` without `@requires`/`@restrict` on the service (or an `annotate` anywhere in the project) and with unprotected entities/actions; `to: 'any'` / `@requires: 'any'`; `@requires: 'authenticated-user'` only (info) |
| BTP-002 | high / medium / low / info | `xs-security.json`: missing `xsappname`, scopes not used by any role template, wildcard grants, wildcard or plain-`http://` redirect URIs, long token lifetimes, `grant-as-authority-to-apps` and shared tenant mode (info) |
| BTP-003 | high / medium / low / info | `cds.requires.auth` = `mocked`/`dummy` in the production profile or without a `[production]` override, `basic`, `sqlite` in production; positive note when `[production]` uses `xsuaa`/`ias` (also in `.cdsrc.json`) |
| BTP-004 | high / medium / low | Hard-coded secrets in `mta.yaml`, `manifest.yml`, `default-env.json`, `.env`, `*.mtaext`; committed `default-env.json` (high) / `.cdsrc-private.json` (medium); `NODE_TLS_REJECT_UNAUTHORIZED=0`; DB deployer with public route; `health-check-type: none`, `random-route`, `NODE_ENV` not production |
| BTP-005 | high / medium / low / info | `xs-app.json`: `authenticationType: none` on non-static routes, `authenticationMethod: none`, `csrfProtection: false` with state-changing methods, API routes without `scope`, `*` origins, `forwardAuthToken` (info), missing login/logout config |
| BTP-006 | high / medium | JS/TS handlers: string-built `.where(...)`/`cds.run(...)`/`SELECT.from(...)` (CQN injection), `cds.parse.*` with request data, `eval`, `child_process.exec`, `rejectUnauthorized: false`, literal `Authorization` headers, privileged users / `cds.context.user =`, runtime auth overrides, logging of tokens/headers, CORS `*`, SSRF through user-controlled URLs |
| BTP-007 | high / medium | Dockerfile (root user, `:latest`/untagged base image, secrets in `ENV`/`ARG`, disabled TLS verification), Kubernetes/Kyma YAML (`runAsUser: 0`, `privileged`, `:latest`, plain secret env values, `APIRule` with `allow`/`noop` handlers) |

### Generic secrets

`SEC-001` ... `SEC-013`: AWS keys, GitHub/Slack/Stripe/Google tokens, private keys, JWTs, database URLs with passwords, credentials in URLs and generic `password = '...'` assignments (adapted from [Security-Scanner](https://github.com/algebrainx/Security-Scanner)). A specific rule (for example ABP-004) wins over the generic one on the same line.

## Guidance referenced

- Clean ABAP style guide: <https://github.com/SAP/styleguides/blob/main/clean-abap/CleanABAP.md>
- CAP security guide: <https://cap.cloud.sap/docs/guides/security/>
- ABAP documentation for `cl_abap_dyn_prg` (quote, escape, check_table_name_str, check_whitelist_str), ABAP Programming Guidelines (security chapter) and the Code Vulnerability Analyzer in ATC.

## Limitations

- Heuristics, not analysis: no type information, no call graph, no cross-file data flow (except `annotate` targets in CDS). Expect false positives and false negatives.
- ABP-002 is file-level: an `AUTHORITY-CHECK` anywhere in the file satisfies it, and checks done by a caller, a framework or a RAP/CDS access control are not seen.
- Dynamic SQL and file-name checks follow variable assignments inside one file only. Values coming from other classes, attributes or function modules are reported as "unchecked source" (medium) rather than proven tainted.
- Handler rules (BTP-006) are single-line regexes; multi-line expressions can be missed. Public vs. internal handlers cannot be distinguished.
- XML metadata of abapGit objects, DCL (`*.asdcls`), BDEF/behavior definitions and Fiori/UI5 sources are not analyzed (apart from generic secret patterns).
- `READ TABLE ... BINARY SEARCH`, performance of nested loops over internal tables and most ABAP Unit/style issues are out of scope.
- Dependency vulnerabilities (npm, Maven) are out of scope. Use `npm audit`, SAP's own tooling or a dependency scanner.

## Tests

```bash
python -m unittest discover -s tests -v
```

Fixtures (vulnerable and safe abapGit and CAP trees for every rule) are created at runtime.

## License

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Imad Abu Shammah.
