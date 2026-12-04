# sap-security-scan

Statischer Security- und Clean-Code-Scanner für SAP-Entwicklungs-Repositories, ohne Abhängigkeiten (nur Python-Standardbibliothek, ab 3.8):

- **ABAP** im abapGit-Layout (`*.abap`, DDIC-CDS-Quelltext `*.asddls`)
- **SAP BTP / CAP**-Projekte (CDS-Modelle, `package.json` mit cds-Konfiguration, `xs-security.json`, `xs-app.json`, `mta.yaml`, `manifest.yml`, `default-env.json`, Dockerfiles, Kyma-/Kubernetes-Manifeste, `srv/*.js|ts`-Handler)

Eine Datei (`sapscan.py`), Ausgabe als Text, Markdown, JSON oder SARIF, `.sapscanignore`, Inline-Unterdrückung, maskierte Geheimnisse, CI-taugliche Exit-Codes.

> **Inoffizielles Community-Tool, nicht mit SAP SE verbunden und nicht von SAP SE unterstützt.** SAP, ABAP, BTP usw. sind Marken der SAP SE.

## Ehrlicher Umfang

sapscan ist ein **schneller Offline-Vorfilter auf Basis statischer Heuristiken** (Zeilen-/Statement-Muster, ein einfacher Herkunfts-Tracker für dynamisches SQL, Klammer-Parsing für CDS). Es ist **kein Ersatz** für den ABAP Test Cockpit (ATC), den Code Vulnerability Analyzer oder ein echtes SAST-Produkt und führt keine vollständige Datenfluss- oder Typanalyse durch. Jeder Treffer ist ein Hinweis, der im Code geprüft werden muss; keine Treffer bedeuten nicht „sicher“.

**Ergänzung zu ATC:** ATC läuft im ABAP-System und kennt Typen, Aufrufgraph und Datenfluss. sapscan läuft überall auf Dateien (Pull Request, Pre-Commit), braucht kein SAP-System und prüft zusätzlich die BTP-Seite (Autorisierung in CDS, `xs-security.json`, Approuter, MTA, Container), die ATC nie sieht. Für verbindliche ABAP-Ergebnisse bleibt ATC maßgeblich.

## Schnellstart

```bash
python sapscan.py                      # aktuelles Verzeichnis prüfen
python sapscan.py pfad/zum/repo        # anderes Verzeichnis prüfen
python sapscan.py . -f md -o report.md # Markdown-Bericht mit Zusammenfassung
python sapscan.py . -f sarif -o sapscan.sarif   # für GitHub Code Scanning
python sapscan.py . --fail-on high --min-severity low --exclude "legacy/**"
python sapscan.py rules                # alle Regeln auflisten
```

| Option | Bedeutung |
|---|---|
| `-f text\|md\|json\|sarif` | Ausgabeformat (Standard `text`) |
| `-o DATEI` | Bericht schreiben; Format nach Endung (`.md`, `.json`, `.sarif`) |
| `--fail-on {critical,high,medium,low,none}` | Exit-Code 1 ab dieser Schwere (Standard `high`) |
| `--min-severity {critical,high,medium,low,info}` | Treffer darunter ausblenden (Standard `low`, also ohne `info`) |
| `--exclude GLOB` | Dateien/Ordner überspringen (mehrfach möglich) |
| `-q` | keine Konsolenausgabe des Berichts |

Exit-Codes: `0` nichts ab `--fail-on`, `1` Treffer ab `--fail-on`, `2` Aufruffehler (z. B. Pfad ist kein Verzeichnis).

### Ignorieren und Unterdrücken

- `.sapscanignore` im geprüften Wurzelverzeichnis: ein Glob oder Ordner pro Zeile (`legacy/`), `#` für Kommentare.
- Inline-Unterdrückung in der Zeile oder in einer Kommentarzeile direkt darüber, optional für bestimmte Regeln:
  - ABAP: `DELETE FROM zlog WHERE ... . " sapscan:ignore ABP-002` oder eine Zeile `* sapscan:ignore` darüber
  - JS/TS: `eval(x) // sapscan:ignore BTP-006`
  - YAML: `NODE_ENV: development # sapscan:ignore BTP-004`
- Dateien in Ordnern wie `test`, `tests`, `examples`, `docs`, `fixtures` werden um eine Stufe herabgestuft und als `test file` markiert.
- Geheimnisse werden in jedem Ausgabeformat maskiert: die ersten 4 und die letzten 2 Zeichen bleiben sichtbar.

## Einsatz in CI auf einem abapGit-Repository

abapGit serialisiert ABAP-Objekte als Dateien (z. B. `src/zcl_orders.clas.abap`); ein normaler Git-Checkout genügt. Beispiel für GitHub Actions mit SARIF-Upload (Treffer erscheinen im Security-Tab und als Annotationen im Pull Request):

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
      # im echten Einsatz auf Release-Tag oder Commit-SHA festlegen
      - run: curl -fsSLO https://raw.githubusercontent.com/algebrainx/sap-security-scan/main/sapscan.py
      - run: python sapscan.py . -f sarif -o sapscan.sarif --fail-on none -q
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sapscan.sarif
      - name: Build absichern
        run: python sapscan.py . --fail-on high
```

Für GitLab CI, Azure DevOps oder Jenkins genügt `python sapscan.py . --fail-on high`; der Exit-Code steuert das Gate. Zum Einstieg in Altbestände bietet sich zunächst `--fail-on critical` an.

## Docker

```bash
docker run --rm -v "$PWD:/work" ghcr.io/algebrainx/sap-security-scan .
docker run --rm -v "$PWD:/work" ghcr.io/algebrainx/sap-security-scan . -f sarif -o sapscan.sarif
```

Selbst bauen: `docker build -t sap-security-scan .`. Unter Windows Git Bash `MSYS_NO_PATHCONV=1` und `-v "$(pwd -W):/work"` verwenden. Das Image läuft als Nicht-Root-Benutzer; git ist nur enthalten, damit `.gitignore` beachtet wird.

## Regelübersicht

Die Schweregrade sind Standardwerte; einzelne Treffer können höher oder niedriger eingestuft werden.

### ABAP

| ID | Schwere | Prüft auf |
|---|---|---|
| ABP-001 | high | Dynamisches SQL aus Variablen (`WHERE (lv)`, `FROM (lv)`, `ORDER BY (lv)`, Spaltenlisten), zusammengesetzt mit `&&`, `\|...{ }...\|` oder `CONCATENATE` ohne `cl_abap_dyn_prg`; ADBC `execute_query/update/ddl` mit verketteten Strings; `EXEC SQL` (medium) |
| ABP-002 | medium | Datei ändert DB-Tabellen (`DELETE`/`MODIFY`/`UPDATE`/`INSERT`), ruft `CALL TRANSACTION`, `SUBMIT` oder `CALL FUNCTION ... DESTINATION` auf, enthält aber kein `AUTHORITY-CHECK` (Heuristik auf Dateiebene; Testklassen werden übersprungen) |
| ABP-003 | high / critical | `CALL TRANSACTION` / `SUBMIT (var)` mit dynamischem Namen, `CALL FUNCTION var` (medium), Kernel-Aufrufe `CALL '...'`, `OPEN/DELETE DATASET` mit variablem Dateinamen ohne `FILE_VALIDATE_NAME`/`cl_fs_path`/`S_DATASET`, sowie **critical** bei dynamischer Codeerzeugung (`GENERATE SUBROUTINE POOL`, `INSERT/READ/GENERATE REPORT`, `EDITOR-CALL FOR REPORT`) |
| ABP-004 | high | Hartkodierte Zugangsdaten (`password = '...'`, `VALUE '...'`, `Basic ...`-Header), Logik auf Klartext-Benutzer (`sy-uname = 'DDIC'`) oder Standardmandanten (`sy-mandt = '000'`) |
| ABP-005 | medium / low / info | `AUTHORITY-CHECK` bzw. `AUTHORITY_CHECK_TCODE` ohne Auswertung von `sy-subrc`, `WITHOUT AUTHORITY-CHECK`; `BREAK-POINT`/`BREAK <user>`/`SET PARAMETER ID` (low); RFC mit Destination `NONE`/trusted (info) |
| ABP-006 | medium / low | `SELECT` in `LOOP`/`DO`/`WHILE`, `COMMIT WORK` in Schleifen, leeres `CATCH cx_root`/`cx_sy_no_handler`, `SELECT ... ENDSELECT`, `SELECT *`, `FOR ALL ENTRIES` ohne Leer-Prüfung, `WAIT UP TO` |
| ABP-007 | medium | Ausgabe von Variablen mit Namen wie password/pwd/secret/token/iban/ssn/steuer/gehalt/salary über `MESSAGE`, `WRITE`, `cl_demo_output`, `cl_bali_*` (Literaltexte werden ignoriert) |
| ABP-008 | low / info | `GUI_DOWNLOAD`/`GUI_UPLOAD`/`WS_*`, `FORM`-Routinen (info), `TABLES`, `HEADER LINE`/`OCCURS` |
| ABP-009 | medium | DDIC-CDS-Views (`*.asddls`) ohne `@AccessControl.authorizationCheck` oder mit `#NOT_REQUIRED` |

ABAP-Quelltext wird zuerst in Statements zerlegt: Kommentarzeilen (`*` in Spalte 1) und `"`-Kommentare werden entfernt, Kettensätze (`DATA: a, b.`) aufgelöst, Literale und Templates beachtet; die Auswertung ist unabhängig von Groß-/Kleinschreibung. Auskommentierter Code wird ignoriert.

### SAP BTP / CAP

| ID | Schwere | Prüft auf |
|---|---|---|
| BTP-001 | high / info | CDS-`service` ohne `@requires`/`@restrict` am Service (oder `annotate` irgendwo im Projekt) mit ungeschützten Entities/Actions; `to: 'any'`; nur `@requires: 'authenticated-user'` (info) |
| BTP-002 | high / medium / low / info | `xs-security.json`: fehlender `xsappname`, Scopes ohne Role-Template, Wildcard-Grants, Redirect-URIs mit Wildcard oder `http://`, lange Token-Laufzeiten, `grant-as-authority-to-apps`, Mandantenmodus shared (info) |
| BTP-003 | high / medium / low / info | `cds.requires.auth` = `mocked`/`dummy` im Produktionsprofil oder ohne `[production]`-Override, `basic`, `sqlite` in Produktion; positiver Hinweis, wenn `[production]` `xsuaa`/`ias` nutzt (auch in `.cdsrc.json`) |
| BTP-004 | high / medium / low | Geheimnisse in `mta.yaml`, `manifest.yml`, `default-env.json`, `.env`; eingechecktes `default-env.json` (high) bzw. `.cdsrc-private.json` (medium); `NODE_TLS_REJECT_UNAUTHORIZED=0`; DB-Deployer mit öffentlicher Route; `health-check-type: none`, `random-route`, `NODE_ENV` nicht production |
| BTP-005 | high / medium / low / info | `xs-app.json`: `authenticationType: none` auf nicht eindeutig statischen Routen, `csrfProtection: false` bei ändernden Methoden, API-Routen ohne `scope`, `*`-Origin, `forwardAuthToken` (info), fehlende Login-/Logout-Konfiguration |
| BTP-006 | high / medium | JS/TS-Handler: String-gebaute `.where(...)`/`cds.run(...)`/`SELECT.from(...)` (CQN-Injection), `cds.parse.*` mit Request-Daten, `eval`, `child_process.exec`, `rejectUnauthorized: false`, Klartext-`Authorization`-Header, privilegierte User, Laufzeit-Überschreiben der Auth-Konfiguration, Token im Log, CORS `*`, SSRF durch nutzerkontrollierte URLs |
| BTP-007 | high / medium | Dockerfile (Root-Benutzer, `:latest`, Secrets in `ENV`/`ARG`, abgeschaltete TLS-Prüfung), Kubernetes-/Kyma-YAML (`runAsUser: 0`, `privileged`, `:latest`, Klartext-Secrets, `APIRule` mit `allow`/`noop`) |

Dazu kommen generische Secret-Regeln `SEC-001` bis `SEC-013` (AWS-, GitHub-, Slack-, Stripe-, Google-Schlüssel, private Schlüssel, JWTs, DB-URLs mit Passwort, `password = '...'`). Eine spezifische Regel (z. B. ABP-004) hat in derselben Zeile Vorrang vor der generischen.

## Einschränkungen

- Heuristik statt Analyse: keine Typinformationen, kein Aufrufgraph, kein dateiübergreifender Datenfluss (außer `annotate`-Ziele in CDS). Mit False Positives und False Negatives rechnen.
- ABP-002 arbeitet auf Dateiebene: ein `AUTHORITY-CHECK` irgendwo in der Datei genügt; Prüfungen durch Aufrufer, Frameworks oder RAP/CDS-Zugriffskontrolle werden nicht erkannt.
- Dynamisches SQL und Dateinamen werden nur anhand von Zuweisungen innerhalb einer Datei verfolgt. Werte aus anderen Klassen, Attributen oder Funktionsbausteinen werden als „ungeprüfte Quelle“ (medium) gemeldet.
- Handler-Regeln (BTP-006) sind einzeilige Regex; mehrzeilige Ausdrücke können entgehen. Öffentliche und interne Handler lassen sich nicht unterscheiden.
- XML-Metadaten von abapGit-Objekten, DCL (`*.asdcls`), Verhaltensdefinitionen und Fiori/UI5-Quellen werden nicht analysiert (außer generischen Secret-Mustern).
- Abhängigkeits-Schwachstellen (npm, Maven) sind nicht abgedeckt; dafür `npm audit` oder einen Dependency-Scanner nutzen.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Lizenz

MIT, siehe [LICENSE](LICENSE). Copyright (c) 2026 Imad Abu Shammah.
