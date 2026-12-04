"""Tests build their fixtures at runtime (synthetic abapGit and CAP trees, vulnerable and safe)."""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import sapscan  # noqa: E402

# assembled at runtime so secret scanners do not flag this file
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"


def D(s):
    return textwrap.dedent(s).lstrip("\n")


def make_tree(files):
    d = Path(tempfile.mkdtemp())
    for name, body in files.items():
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(D(body) if isinstance(body, str) else json.dumps(body, indent=2), "utf-8")
    return d


def run_cli(*args):
    p = subprocess.run([sys.executable, str(ROOT / "sapscan.py"), *args], capture_output=True, text=True, encoding="utf-8")
    return p.returncode, p.stdout + p.stderr


class Base(unittest.TestCase):
    def tree(self, files):
        d = make_tree(files)
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def scan(self, files, exclude=None):
        d = files if isinstance(files, Path) else self.tree(files)
        found, _ = sapscan.scan(d, argparse.Namespace(exclude=exclude or []))
        return found

    def hits(self, files, rid, min_sev="info"):
        return [f for f in self.scan(files) if f.rule.id == rid and sapscan.RANK[f.sev] <= sapscan.RANK[min_sev]]

    def assertHit(self, files, rid, sev=None, note=None):
        hs = self.hits(files, rid)
        if sev:
            hs = [h for h in hs if h.sev == sev]
        if note:
            hs = [h for h in hs if note.lower() in h.note.lower()]
        self.assertTrue(hs, f"expected {rid} {sev or ''} {note or ''}, got {[(f.rule.id, f.sev, f.note) for f in self.scan(files)]}")
        return hs

    def assertClean(self, files, rid, min_sev="low"):
        hs = self.hits(files, rid, min_sev)
        self.assertFalse(hs, f"unexpected {rid}: {[(f.file, f.line, f.sev, f.note) for f in hs]}")


# ============================================================================ ABAP fixtures
ABAP_VULN = {
    "ABP-001": {"src/zcl_dyn.clas.abap": """
        CLASS zcl_dyn DEFINITION PUBLIC.
          PUBLIC SECTION.
            METHODS read IMPORTING iv_carrid TYPE s_carr_id iv_tab TYPE string.
        ENDCLASS.
        CLASS zcl_dyn IMPLEMENTATION.
          METHOD read.
            DATA lv_where TYPE string.
            lv_where = |carrid = '{ iv_carrid }'|.
            SELECT carrid FROM sflight WHERE (lv_where) INTO TABLE @DATA(lt).
            SELECT carrid FROM (iv_tab) INTO TABLE @DATA(lt2).
            DATA(lo_stmt) = NEW cl_sql_statement( ).
            DATA(lv_sql) = 'SELECT * FROM T WHERE X = ' && iv_carrid.
            lo_stmt->execute_query( lv_sql ).
            lo_stmt->execute_update( |DELETE FROM t WHERE x = { iv_carrid }| ).
            EXEC SQL.
              UPDATE t SET a = 1
            ENDEXEC.
          ENDMETHOD.
        ENDCLASS.
    """},
    "ABP-002": {"src/zcl_purge.clas.abap": """
        CLASS zcl_purge IMPLEMENTATION.
          METHOD purge.
            DELETE FROM zorders WHERE status = 'X'.
          ENDMETHOD.
        ENDCLASS.
    """},
    "ABP-003": {"src/zdanger.prog.abap": """
        REPORT zdanger.
        PARAMETERS p_file TYPE string.
        PARAMETERS p_tcode TYPE sy-tcode.
        PARAMETERS p_prog TYPE sy-repid.
        AUTHORITY-CHECK OBJECT 'S_TCODE' ID 'TCD' FIELD 'SE38'.
        IF sy-subrc <> 0.
          RETURN.
        ENDIF.
        CALL TRANSACTION p_tcode USING lt_bdc MODE 'N'.
        SUBMIT (p_prog) AND RETURN.
        OPEN DATASET p_file FOR INPUT IN TEXT MODE ENCODING DEFAULT.
        CALL 'SYSTEM' ID 'COMMAND' FIELD lv_cmd.
        GENERATE SUBROUTINE POOL lt_src NAME lv_pool.
        INSERT REPORT lv_name FROM lt_src.
        CALL FUNCTION lv_fm.
    """},
    "ABP-004": {"src/zcl_conn.clas.abap": """
        CLASS zcl_conn IMPLEMENTATION.
          METHOD connect.
            CONSTANTS gc_password TYPE string VALUE 'Welcome2024!'.
            lo_client->authenticate( username = 'SVC_USER' password = 'Sup3rS3cret' ).
            IF sy-uname = 'DDIC'.
              lv_bypass = abap_true.
            ENDIF.
            IF sy-mandt = '000'.
              lv_bypass = abap_true.
            ENDIF.
            lv_hdr = 'Basic dXNlcjpwYXNzd29yZDEyMw=='.
          ENDMETHOD.
        ENDCLASS.
    """},
    "ABP-005": {"src/zauth.prog.abap": """
        REPORT zauth.
        AUTHORITY-CHECK OBJECT 'ZORDER' ID 'ACTVT' FIELD '03'.
        lv_x = 1.
        lv_y = 2.
        lv_z = 3.
        CALL FUNCTION 'AUTHORITY_CHECK_TCODE'
          EXPORTING tcode = 'ZORDER'
          EXCEPTIONS ok = 0 not_ok = 1 OTHERS = 2.
        lv_a = 1.
        lv_b = 2.
        lv_c = 3.
        BREAK-POINT.
        BREAK imad.
        SET PARAMETER ID 'BUK' FIELD lv_bukrs.
        CALL FUNCTION 'Z_REMOTE' DESTINATION 'NONE'.
    """},
    "ABP-006": {"src/zperf.prog.abap": """
        REPORT zperf.
        AUTHORITY-CHECK OBJECT 'ZORDER' ID 'ACTVT' FIELD '03'.
        IF sy-subrc <> 0.
          RETURN.
        ENDIF.
        LOOP AT lt_orders INTO ls_order.
          SELECT SINGLE * FROM zcust INTO ls_cust WHERE id = ls_order-cust.
          COMMIT WORK.
        ENDLOOP.
        SELECT matnr FROM mara INTO ls_m.
          lv_n = lv_n + 1.
        ENDSELECT.
        SELECT matnr FROM marc INTO TABLE lt FOR ALL ENTRIES IN lt_orders WHERE matnr = lt_orders-matnr.
        TRY.
            lv_r = 1 / lv_z.
          CATCH cx_root.
        ENDTRY.
        WAIT UP TO 5 SECONDS.
    """},
    "ABP-007": {"src/zleak.prog.abap": """
        REPORT zleak.
        MESSAGE |Login with { lv_password }| TYPE 'I'.
        WRITE: / lv_iban.
        cl_demo_output=>write( ls_emp-salary ).
    """},
    "ABP-008": {"src/zold.prog.abap": """
        REPORT zold.
        TABLES: sflight.
        DATA it_x TYPE TABLE OF sflight WITH HEADER LINE.
        CALL FUNCTION 'GUI_DOWNLOAD' EXPORTING filename = lv_f TABLES data_tab = it_x.
        FORM do_it.
        ENDFORM.
    """},
    "ABP-009": {"src/z_orders.ddls.asddls": """
        @AbapCatalog.sqlViewName: 'ZVORDERS'
        @AccessControl.authorizationCheck: #NOT_REQUIRED
        define view Z_Orders as select from zorders { key id, amount }
    """,
                "src/z_noann.ddls.asddls": """
        @AbapCatalog.sqlViewName: 'ZVNOANN'
        define view Z_NoAnn as select from zorders { key id }
    """},
}

ABAP_SAFE = {
    "ABP-001": {"src/zcl_dyn.clas.abap": """
        CLASS zcl_dyn IMPLEMENTATION.
          METHOD read.
            DATA lv_where TYPE string.
            DATA lv_tab TYPE string.
            lv_where = |carrid = { cl_abap_dyn_prg=>quote( iv_carrid ) }|.
            SELECT carrid FROM sflight WHERE (lv_where) INTO TABLE @DATA(lt).
            lv_tab = cl_abap_dyn_prg=>check_table_name_str( val = iv_tab packages = 'ZTEST' ).
            SELECT carrid FROM (lv_tab) INTO TABLE @DATA(lt2).
            DATA lv_const TYPE string VALUE 'carrid = ''LH'''.
            SELECT carrid FROM sflight WHERE (lv_const) INTO TABLE @DATA(lt3).
            DATA(lo_stmt) = NEW cl_sql_statement( ).
            lo_stmt->execute_query( 'SELECT carrid FROM sflight WHERE carrid = ?' ).
          ENDMETHOD.
        ENDCLASS.
    """},
    "ABP-002": {"src/zcl_purge.clas.abap": """
        CLASS zcl_purge IMPLEMENTATION.
          METHOD purge.
            AUTHORITY-CHECK OBJECT 'ZORDER' ID 'ACTVT' FIELD '06'.
            IF sy-subrc <> 0.
              RAISE EXCEPTION TYPE zcx_no_auth.
            ENDIF.
            DELETE FROM zorders WHERE status = 'X'.
            DELETE lt_internal WHERE status = 'X'.
            MODIFY lt_internal FROM ls_row INDEX 1.
            INSERT ls_row INTO TABLE lt_internal.
          ENDMETHOD.
        ENDCLASS.
    """,
                "src/zcl_commented.clas.abap": """
        CLASS zcl_commented IMPLEMENTATION.
          METHOD m.
        * DELETE FROM zorders.
            lv_x = 1. " DELETE FROM zorders.
            DELETE lt_tab WHERE x = 1.
          ENDMETHOD.
        ENDCLASS.
    """},
    "ABP-003": {"src/zsafe_lit.prog.abap": """
        REPORT zsafe_lit.
        AUTHORITY-CHECK OBJECT 'S_TCODE' ID 'TCD' FIELD 'SE38'.
        IF sy-subrc <> 0.
          RETURN.
        ENDIF.
        DATA lv_file TYPE string VALUE '/usr/sap/trans/out.txt'.
        CALL TRANSACTION 'SE38' USING lt_bdc MODE 'N'.
        SUBMIT zmy_report AND RETURN.
        OPEN DATASET lv_file FOR INPUT IN TEXT MODE ENCODING DEFAULT.
        CALL FUNCTION 'Z_STATIC'.
    """,
                "src/zsafe_val.prog.abap": """
        REPORT zsafe_val.
        PARAMETERS p_file TYPE string.
        CALL FUNCTION 'FILE_VALIDATE_NAME'
          EXPORTING logical_filename = 'ZFILE'
          CHANGING physical_filename = p_file
          EXCEPTIONS OTHERS = 1.
        IF sy-subrc <> 0.
          RETURN.
        ENDIF.
        OPEN DATASET p_file FOR INPUT IN TEXT MODE ENCODING DEFAULT.
    """},
    "ABP-004": {"src/zcl_conn.clas.abap": """
        CLASS zcl_conn IMPLEMENTATION.
          METHOD connect.
            lv_password = lo_store->get_secret( ).
            lv_token_type = 'Bearer'.
            lo_client->authenticate( username = lv_user password = lv_password ).
            IF sy-uname = lv_admin.
              lv_ok = abap_true.
            ENDIF.
            lv_label = 'password'.
          ENDMETHOD.
        ENDCLASS.
    """},
    "ABP-005": {"src/zauth.prog.abap": """
        REPORT zauth.
        AUTHORITY-CHECK OBJECT 'ZORDER' ID 'ACTVT' FIELD '03'.
        IF sy-subrc <> 0.
          MESSAGE 'No authorization' TYPE 'E'.
        ENDIF.
        CALL FUNCTION 'AUTHORITY_CHECK_TCODE'
          EXPORTING tcode = 'ZORDER'
          EXCEPTIONS ok = 0 not_ok = 1 OTHERS = 2.
        IF sy-subrc <> 0.
          RETURN.
        ENDIF.
        CALL FUNCTION 'Z_REMOTE' DESTINATION lv_dest.
    """},
    "ABP-006": {"src/zperf.prog.abap": """
        REPORT zperf.
        AUTHORITY-CHECK OBJECT 'ZORDER' ID 'ACTVT' FIELD '03'.
        IF sy-subrc <> 0.
          RETURN.
        ENDIF.
        IF lt_orders IS NOT INITIAL.
          SELECT matnr, werks FROM marc INTO TABLE @DATA(lt) FOR ALL ENTRIES IN @lt_orders WHERE matnr = @lt_orders-matnr.
        ENDIF.
        SELECT SINGLE name1 FROM zcust INTO @DATA(lv_name) WHERE id = '1'.
        LOOP AT lt_orders INTO ls_order.
          lv_n = lv_n + 1.
        ENDLOOP.
        COMMIT WORK.
        TRY.
            lv_r = 1 / lv_z.
          CATCH cx_sy_zerodivide INTO DATA(lx).
            MESSAGE lx TYPE 'E'.
          CATCH cx_root INTO DATA(lx_root).
            RAISE EXCEPTION lx_root.
        ENDTRY.
    """},
    "ABP-007": {"src/zleak.prog.abap": """
        REPORT zleak.
        MESSAGE 'Password expired' TYPE 'E'.
        WRITE: / lv_name, 'Token refreshed'.
        cl_demo_output=>write( lv_masked ).
    """},
    "ABP-008": {"src/znew.clas.abap": """
        CLASS znew IMPLEMENTATION.
          METHOD run.
            DATA lt_x TYPE STANDARD TABLE OF sflight WITH EMPTY KEY.
            lv_x = 1.
          ENDMETHOD.
        ENDCLASS.
    """},
    "ABP-009": {"src/z_orders.ddls.asddls": """
        @AbapCatalog.sqlViewName: 'ZVORDERS'
        // @AccessControl.authorizationCheck: #NOT_REQUIRED
        @AccessControl.authorizationCheck: #CHECK
        define view Z_Orders as select from zorders { key id, amount }
    """},
}


class TestAbapRules(Base):
    def test_abp001_positive(self):
        files = ABAP_VULN["ABP-001"]
        hs = self.hits(files, "ABP-001")
        notes = " | ".join(h.note for h in hs)
        self.assertIn("WHERE clause (lv_where)", notes)
        self.assertIn("table name (iv_tab)", notes)
        self.assertIn("ADBC statement string (lv_sql)", notes)
        self.assertIn("ADBC statement is built", notes)
        self.assertIn("Native SQL", notes)
        self.assertTrue(all(h.sev in ("high", "medium") for h in hs))
        self.assertGreaterEqual(len([h for h in hs if h.sev == "high"]), 4)

    def test_abp001_negative(self):
        self.assertClean(ABAP_SAFE["ABP-001"], "ABP-001", "info")

    def test_abp001_unchecked_parameter_is_flagged(self):
        files = {"a.prog.abap": "SELECT carrid FROM sflight WHERE (iv_where) INTO TABLE @DATA(lt).\n"}
        self.assertHit(files, "ABP-001", "medium", "unchecked source")

    def test_abp002_positive(self):
        self.assertHit(ABAP_VULN["ABP-002"], "ABP-002", "medium")

    def test_abp002_negative(self):
        self.assertClean(ABAP_SAFE["ABP-002"], "ABP-002", "info")

    def test_abp002_other_triggers(self):
        for body in ("CALL TRANSACTION 'SE16' USING lt MODE 'N'.", "SUBMIT zrep AND RETURN.",
                     "CALL FUNCTION 'Z_X' DESTINATION 'ERP'.", "UPDATE zt SET a = 1 WHERE b = 2.",
                     "INSERT INTO zt VALUES ls_row.", "MODIFY zt FROM TABLE lt_rows."):
            with self.subTest(body=body):
                self.assertHit({"x.prog.abap": body + "\n"}, "ABP-002")

    def test_abp002_skips_test_classes(self):
        self.assertClean({"z.clas.testclasses.abap": "DELETE FROM zorders WHERE a = 1.\n"}, "ABP-002", "info")

    def test_abp003_positive(self):
        hs = self.hits(ABAP_VULN["ABP-003"], "ABP-003")
        notes = " | ".join(h.note for h in hs)
        for part in ("CALL TRANSACTION with dynamic name", "SUBMIT with dynamic report name", "path traversal",
                     "kernel call", "dynamic code generation", "dynamic function module"):
            self.assertIn(part, notes)
        self.assertEqual({h.sev for h in hs if "code generation" in h.note}, {"critical"})
        self.assertEqual(len([h for h in hs if "code generation" in h.note]), 2)

    def test_abp003_negative(self):
        self.assertClean(ABAP_SAFE["ABP-003"], "ABP-003", "info")

    def test_abp004_positive_and_masking(self):
        hs = self.assertHit(ABAP_VULN["ABP-004"], "ABP-004", "high")
        notes = " | ".join(h.note for h in hs)
        for part in ("credential-like name", "literal user name", "default client", "Authorization header"):
            self.assertIn(part, notes)
        dump = json.dumps([h.snippet for h in hs], ensure_ascii=False)
        self.assertNotIn("Sup3rS3cret", dump)
        self.assertNotIn("Welcome2024!", dump)
        self.assertIn("Sup3…et", dump)

    def test_abp004_negative(self):
        self.assertClean(ABAP_SAFE["ABP-004"], "ABP-004", "info")

    def test_abp004_beats_generic_secret_on_same_line(self):
        files = {"a.prog.abap": "lv_password = 'Sup3rS3cret99'.\n"}
        ids = [f.rule.id for f in self.scan(files)]
        self.assertIn("ABP-004", ids)
        self.assertNotIn("SEC-013", ids)

    def test_abp005_positive(self):
        hs = self.hits(ABAP_VULN["ABP-005"], "ABP-005")
        notes = " | ".join(h.note for h in hs)
        for part in ("sy-subrc of AUTHORITY-CHECK", "AUTHORITY_CHECK_TCODE", "BREAK-POINT", "SET PARAMETER ID", "NONE"):
            self.assertIn(part, notes)
        self.assertEqual(len([h for h in hs if "debug leftover" in h.note]), 2)
        self.assertTrue(any(h.sev == "info" for h in hs))

    def test_abp005_negative(self):
        self.assertClean(ABAP_SAFE["ABP-005"], "ABP-005", "info")

    def test_abp006_positive(self):
        hs = self.hits(ABAP_VULN["ABP-006"], "ABP-006")
        notes = " | ".join(h.note for h in hs)
        for part in ("SELECT *", "SELECT inside a loop", "COMMIT WORK inside a loop", "ENDSELECT",
                     "FOR ALL ENTRIES", "swallowed exception", "WAIT UP TO"):
            self.assertIn(part, notes)
        self.assertEqual(next(h.sev for h in hs if "inside a loop" in h.note and "SELECT" in h.note), "medium")

    def test_abp006_negative(self):
        self.assertClean(ABAP_SAFE["ABP-006"], "ABP-006", "info")

    def test_abp007_positive(self):
        hs = self.hits(ABAP_VULN["ABP-007"], "ABP-007")
        self.assertEqual(len(hs), 3)
        self.assertTrue(all(h.sev == "medium" for h in hs))

    def test_abp007_negative(self):
        self.assertClean(ABAP_SAFE["ABP-007"], "ABP-007", "info")

    def test_abp008_positive(self):
        hs = self.hits(ABAP_VULN["ABP-008"], "ABP-008")
        notes = " | ".join(h.note for h in hs)
        for part in ("GUI_DOWNLOAD", "FORM routine", "TABLES statement", "HEADER LINE"):
            self.assertIn(part, notes)
        self.assertEqual({h.sev for h in hs if "FORM" in h.note}, {"info"})

    def test_abp008_negative(self):
        self.assertClean(ABAP_SAFE["ABP-008"], "ABP-008", "info")

    def test_abp009_positive(self):
        hs = self.assertHit(ABAP_VULN["ABP-009"], "ABP-009", "medium")
        self.assertEqual(len(hs), 2)

    def test_abp009_negative(self):
        self.assertClean(ABAP_SAFE["ABP-009"], "ABP-009", "info")

    def test_abap_is_case_insensitive_and_chained(self):
        files = {"a.prog.abap": "select * from sflight into table lt_x.\ndata: lv_a type i,\n lv_password type string value 'Abcdef123'.\n"}
        self.assertHit(files, "ABP-006", "low", "SELECT *")
        self.assertHit(files, "ABP-004", "high")

    def test_commented_code_is_ignored(self):
        files = {"a.prog.abap": D("""
            REPORT a.
            * SELECT * FROM sflight INTO TABLE lt.
            * BREAK-POINT.
            lv_x = 1. " BREAK-POINT.
            """)}
        self.assertEqual([f for f in self.scan(files) if f.rule.id.startswith("ABP")], [])

    def test_inline_suppression(self):
        files = {"a.prog.abap": D("""
            REPORT a.
            DELETE FROM zorders WHERE a = 1. " sapscan:ignore ABP-002
            """),
                 "b.prog.abap": D("""
            REPORT b.
            " sapscan:ignore
            DELETE FROM zorders WHERE a = 1.
            """),
                 "c.prog.abap": D("""
            REPORT c.
            DELETE FROM zorders WHERE a = 1. " sapscan:ignore ABP-006
            """)}
        hs = self.hits(files, "ABP-002")
        self.assertEqual([h.file for h in hs], ["c.prog.abap"])

    def test_all_safe_abap_files_together_have_no_findings(self):
        files = {}
        for rid, fx in ABAP_SAFE.items():
            for name, body in fx.items():
                files[f"{rid.lower()}/{name}"] = body
        bad = [(f.rule.id, f.file, f.line, f.note) for f in self.scan(files) if f.sev != "info"]
        self.assertEqual(bad, [])


# ============================================================================ CAP fixtures
CAP_VULN = {
    "srv/cat-service.cds": """
        using my.bookshop as db from '../db/schema';
        service CatalogService @(path: '/catalog') {
          entity Books as projection on db.Books;
          action submitOrder(book: Integer, quantity: Integer);
        }
        service AdminService {
          @restrict: [{ grant: '*', to: 'any' }]
          entity Authors as projection on db.Authors;
        }
        service InfoService @(requires: 'authenticated-user') {
          entity Genres as projection on db.Genres;
        }
    """,
    "xs-security.json": {
        "xsappname": "",
        "tenant-mode": "shared",
        "scopes": [{"name": "$XSAPPNAME.Admin"}, {"name": "$XSAPPNAME.Unused"}],
        "role-templates": [{"name": "Admin", "scope-references": ["$XSAPPNAME.Admin", "*"]}],
        "oauth2-configuration": {
            "redirect-uris": ["https://*", "http://evil.example.com/cb", "https://*.my-app.cfapps.eu10.hana.ondemand.com/**"],
            "token-validity": 86400, "refresh-token-validity": 2592000},
    },
    "xs-app.json": {
        "authenticationMethod": "route",
        "websockets": {"enabled": True, "allowedOrigins": ["*"]},
        "routes": [
            {"source": "^/api/(.*)$", "target": "$1", "destination": "srv-api", "authenticationType": "none"},
            {"source": "^/odata/(.*)$", "destination": "srv-api", "csrfProtection": False,
             "httpMethods": ["POST", "GET"], "forwardAuthToken": True},
            {"source": "^/css/(.*)$", "localDir": "resources", "authenticationType": "none"},
        ],
    },
    "package.json": {"name": "bookshop", "cds": {"requires": {"auth": {"kind": "mocked"}, "db": {"kind": "sqlite"}}}},
    ".cdsrc.json": {"requires": {"[production]": {"auth": "dummy"}}},
    "mta.yaml": """
        _schema-version: '3.1'
        ID: bookshop
        modules:
          - name: bookshop-srv
            type: nodejs
            path: gen/srv
            properties:
              NODE_ENV: development
              NODE_TLS_REJECT_UNAUTHORIZED: 0
              API_KEY: abcd1234efgh5678
            parameters:
              health-check-type: none
              random-route: true
          - name: bookshop-db-deployer
            type: hdb
            path: gen/db
            parameters:
              no-route: false
    """,
    "default-env.json": {"VCAP_SERVICES": {"xsuaa": [{"credentials": {"clientsecret": "abcdef123456+xyzQ"}}]}},
    ".cdsrc-private.json": {"requires": {"db": {"binding": {"type": "cf"}}}},
    "srv/cat-service.js": """
        const cds = require('@sap/cds')
        module.exports = cds.service.impl(async function () {
          this.on('READ', 'Books', async (req) => {
            return SELECT.from('Books').where(`title like '%${req.query.q}%'`)
          })
          this.on('x', async (req) => {
            const r = await cds.run(`SELECT * FROM Books WHERE ID = ${req.data.id}`)
            eval(req.data.code)
            const agent = new https.Agent({ rejectUnauthorized: false })
            cds.context.user = new cds.User.Privileged()
            LOG.info('auth', req.headers.authorization)
            res.setHeader('Access-Control-Allow-Origin', '*')
            await executeHttpRequest({ destinationName: 'x' }, { url: req.data.url })
            const h = { Authorization: 'Basic dXNlcjpwYXNzd29yZDEyMw==' }
            child_process.exec('ls ' + req.data.dir)
            cds.env.requires.auth = { kind: 'dummy' }
            if (req.user.is('any')) return
          })
        })
    """,
    "Dockerfile": """
        FROM node:latest
        ENV DB_PASSWORD=hunter2hunter2
        COPY . /app
        CMD ["node", "server.js"]
    """,
    "k8s/apirule.yaml": """
        apiVersion: gateway.kyma-project.io/v1beta1
        kind: APIRule
        spec:
          rules:
            - path: /.*
              accessStrategies:
                - handler: allow
    """,
    "k8s/deploy.yaml": """
        apiVersion: apps/v1
        kind: Deployment
        spec:
          template:
            spec:
              containers:
                - name: app
                  image: registry.example.com/app:latest
                  securityContext:
                    runAsNonRoot: false
                    privileged: true
                  env:
                    - name: DB_PASSWORD
                      value: plainTextValue1
    """,
}

CAP_SAFE = {
    "srv/cat-service.cds": """
        using my.bookshop as db from '../db/schema';
        service CatalogService @(requires: 'Viewer') {
          entity Books as projection on db.Books;
        }
        service AdminService {
          @restrict: [{ grant: '*', to: 'Admin' }]
          entity Authors as projection on db.Authors;
          @requires: 'Admin'
          action reset();
        }
        annotate OrdersService with @(requires: 'Buyer');
        service OrdersService {
          entity Orders as projection on db.Orders;
        }
        // service Hidden { entity X as projection on db.X; }
    """,
    "xs-security.json": {
        "xsappname": "bookshop",
        "tenant-mode": "dedicated",
        "scopes": [{"name": "$XSAPPNAME.Admin"}],
        "role-templates": [{"name": "Admin", "scope-references": ["$XSAPPNAME.Admin"]}],
        "oauth2-configuration": {
            "redirect-uris": ["https://bookshop.cfapps.eu10.hana.ondemand.com/**", "http://localhost:5000/**"],
            "token-validity": 3600},
    },
    "xs-app.json": {
        "authenticationMethod": "route",
        "login": {"callbackEndpoint": "/login/callback"},
        "logout": {"logoutEndpoint": "/logout"},
        "routes": [
            {"source": "^/api/(.*)$", "target": "$1", "destination": "srv-api", "authenticationType": "xsuaa", "scope": "$XSAPPNAME.Admin"},
            {"source": "^/(css|images|resources)/(.*)$", "localDir": "resources", "authenticationType": "none"},
        ],
    },
    "package.json": {"name": "bookshop", "cds": {"requires": {
        "auth": {"kind": "mocked"}, "db": {"kind": "sqlite"},
        "[production]": {"auth": "xsuaa", "db": "hana"}}}},
    "mta.yaml": """
        _schema-version: '3.1'
        ID: bookshop
        modules:
          - name: bookshop-srv
            type: nodejs
            path: gen/srv
            properties:
              NODE_ENV: production
              CLIENT_SECRET: ~{xsuaa/clientsecret}
            parameters:
              health-check-type: http
          - name: bookshop-db-deployer
            type: hdb
            path: gen/db
            parameters:
              no-route: true
    """,
    "srv/cat-service.js": """
        const cds = require('@sap/cds')
        const LOG = cds.log('cat')
        module.exports = cds.service.impl(async function () {
          this.on('READ', 'Books', async (req) => {
            LOG.info('Books read')
            return SELECT.from('Books').where({ ID: req.data.id })
          })
          this.on('x', async (req) => {
            if (!req.user.is('Admin')) return req.reject(403)
            const r = await cds.run(SELECT.from('Books').where('ID =', req.data.id))
            // eval(req.data.code) is not used
            return r
          })
        })
    """,
    "Dockerfile": """
        FROM node:20.11-alpine AS build
        WORKDIR /app
        COPY . .
        FROM node:20.11-alpine
        COPY --from=build /app /app
        ENV NODE_ENV=production
        USER node
        CMD ["node", "server.js"]
    """,
    "k8s/apirule.yaml": """
        apiVersion: gateway.kyma-project.io/v1beta1
        kind: APIRule
        spec:
          rules:
            - path: /.*
              accessStrategies:
                - handler: jwt
    """,
    "k8s/deploy.yaml": """
        apiVersion: apps/v1
        kind: Deployment
        spec:
          template:
            spec:
              containers:
                - name: app
                  image: registry.example.com/app:1.4.2
                  securityContext:
                    runAsNonRoot: true
                  env:
                    - name: DB_PASSWORD
                      valueFrom:
                        secretKeyRef:
                          name: db
                          key: password
    """,
}


class TestCapRules(Base):
    def test_btp001_positive(self):
        hs = self.hits(CAP_VULN, "BTP-001")
        sevs = [(h.sev, h.note) for h in hs]
        self.assertTrue(any(s == "high" and "service CatalogService" in n for s, n in sevs), sevs)
        self.assertTrue(any(s == "high" and "'any'" in n for s, n in sevs), sevs)
        self.assertTrue(any(s == "info" and "authenticated-user" in n for s, n in sevs), sevs)
        # AdminService has its member protected by @restrict, only the 'any' grant is reported
        self.assertFalse(any("service AdminService" in n for _, n in sevs), sevs)
        self.assertFalse(any("InfoService" in n and s == "high" for s, n in sevs), sevs)

    def test_btp001_negative(self):
        self.assertClean({"srv/cat-service.cds": CAP_SAFE["srv/cat-service.cds"]}, "BTP-001", "low")

    def test_btp001_annotate_in_other_file_secures_service(self):
        files = {"srv/a.cds": "service Foo { entity E as projection on db.E; }\n",
                 "srv/auth.cds": "annotate Foo with @(requires: 'Admin');\n"}
        self.assertClean(files, "BTP-001", "low")
        self.assertHit({"srv/a.cds": files["srv/a.cds"]}, "BTP-001", "high")

    def test_btp001_protocol_none_is_internal(self):
        self.assertClean({"srv/a.cds": "service Internal @(protocol: 'none') { entity E as projection on db.E; }\n"}, "BTP-001", "low")

    def test_btp002_positive(self):
        hs = self.hits(CAP_VULN, "BTP-002")
        notes = " | ".join(f"{h.sev}:{h.note}" for h in hs)
        for part in ("medium:xsappname is missing", "low:scope $XSAPPNAME.Unused", "high:wildcard grant '*'",
                     "high:wildcard in redirect URI host (https://*)", "high:redirect URI over plain http",
                     "medium:wildcard in redirect URI host (https://*.my-app", "low:token-validity", "low:refresh-token-validity",
                     "info:tenant-mode shared"):
            self.assertIn(part, notes)

    def test_btp002_negative(self):
        self.assertClean({"xs-security.json": CAP_SAFE["xs-security.json"]}, "BTP-002", "info")

    def test_btp003_positive(self):
        hs = self.hits({"package.json": CAP_VULN["package.json"], ".cdsrc.json": CAP_VULN[".cdsrc.json"]}, "BTP-003")
        notes = " | ".join(f"{h.sev}:{h.note}" for h in hs)
        self.assertIn("high:cds.requires.auth.kind 'mocked' without a [production] override", notes)
        self.assertIn("low:sqlite at top level", notes)
        self.assertIn("high:mocked/dummy authentication configured for the [production] profile", notes)

    def test_btp003_negative_and_positive_note(self):
        hs = self.hits({"package.json": CAP_SAFE["package.json"]}, "BTP-003")
        self.assertEqual([(h.sev, "positive" in h.note) for h in hs], [("info", True)])

    def test_btp004_positive(self):
        hs = self.hits(CAP_VULN, "BTP-004")
        notes = " | ".join(f"{h.sev}:{h.file}:{h.note}" for h in hs)
        for part in ("high:default-env.json", "medium:.cdsrc-private.json", "high:mta.yaml:hard-coded secret",
                     "TLS certificate verification disabled", "low:mta.yaml:NODE_ENV", "health-check-type",
                     "random-route", "database deployer module 'bookshop-db-deployer'"):
            self.assertIn(part, notes)
        dump = json.dumps([h.snippet for h in hs], ensure_ascii=False)
        self.assertNotIn("abcd1234efgh5678", dump)
        self.assertNotIn("abcdef123456+xyzQ", dump)
        self.assertIn("abcd…78", dump)

    def test_btp004_negative(self):
        self.assertClean({"mta.yaml": CAP_SAFE["mta.yaml"]}, "BTP-004", "info")

    def test_btp004_gitignored_default_env_is_ok(self):
        files = {"default-env.json": '{"a": 1}\n', ".gitignore": "default-env.json\n"}
        self.assertClean(files, "BTP-004", "info")

    def test_btp004_example_env_is_ignored(self):
        self.assertClean({".env.example": "API_KEY=abcd1234efgh5678\n"}, "BTP-004", "info")

    def test_btp005_positive(self):
        hs = self.hits({"xs-app.json": CAP_VULN["xs-app.json"]}, "BTP-005")
        notes = " | ".join(f"{h.sev}:{h.note}" for h in hs)
        for part in ("high:route ^/api/(.*)$ has authenticationType none", "medium:route ^/odata/(.*)$ disables csrfProtection",
                     "medium:API route ^/odata/(.*)$", "medium:CORS / websocket origin", "info:route ^/odata",
                     "low:missing login/logout"):
            self.assertIn(part, notes)
        self.assertNotIn("^/css/", notes)

    def test_btp005_negative(self):
        self.assertClean({"xs-app.json": CAP_SAFE["xs-app.json"]}, "BTP-005", "info")

    def test_btp006_positive(self):
        hs = self.hits({"srv/cat-service.js": CAP_VULN["srv/cat-service.js"]}, "BTP-006")
        notes = " | ".join(f"{h.sev}:{h.note}" for h in hs)
        for part in ("high:string-built CQN predicate", "high:string-built query passed to run()", "high:eval",
                     "high:TLS verification disabled", "medium:privileged user", "medium:token / authorization header",
                     "medium:CORS allows any origin", "medium:user-controlled URL", "high:hard-coded destination credentials",
                     "high:child_process.exec", "medium:authentication configuration changed", "medium:role check that is always true"):
            self.assertIn(part, notes)
        dump = json.dumps([h.snippet for h in hs], ensure_ascii=False)
        self.assertNotIn("dXNlcjpwYXNzd29yZDEyMw==", dump)
        self.assertIn("dXNl…==", dump)

    def test_btp006_negative(self):
        self.assertClean({"srv/cat-service.js": CAP_SAFE["srv/cat-service.js"]}, "BTP-006", "info")

    def test_btp006_ignores_non_cap_js_and_comments(self):
        self.assertClean({"lib/util.js": "eval('1+1')\n"}, "BTP-006", "info")
        self.assertClean({"srv/a.js": "// eval(x)\nconst cds = require('@sap/cds')\n"}, "BTP-006", "info")

    def test_btp006_inline_suppression(self):
        files = {"srv/a.js": "const cds = require('@sap/cds')\neval(x) // sapscan:ignore BTP-006\n"}
        self.assertClean(files, "BTP-006", "info")

    def test_btp007_positive(self):
        hs = self.hits(CAP_VULN, "BTP-007")
        notes = " | ".join(f"{h.sev}:{h.file}:{h.note}" for h in hs)
        for part in ("medium:Dockerfile:base image node:latest", "high:Dockerfile:secret DB_PASSWORD",
                     "medium:Dockerfile:container runs as root", "high:k8s/apirule.yaml:Kyma APIRule",
                     "medium:k8s/deploy.yaml:image tag :latest", "medium:k8s/deploy.yaml:container runs as root",
                     "high:k8s/deploy.yaml:privileged container", "high:k8s/deploy.yaml:secret DB_PASSWORD given as plain value"):
            self.assertIn(part, notes)
        self.assertNotIn("hunter2hunter2", json.dumps([h.snippet for h in hs], ensure_ascii=False))

    def test_btp007_negative(self):
        files = {k: v for k, v in CAP_SAFE.items() if k in ("Dockerfile", "k8s/apirule.yaml", "k8s/deploy.yaml")}
        self.assertClean(files, "BTP-007", "info")

    def test_all_safe_cap_files_together_have_no_findings(self):
        bad = [(f.rule.id, f.file, f.line, f.note) for f in self.scan(CAP_SAFE) if f.sev != "info"]
        self.assertEqual(bad, [])


class TestSecretsAndCommon(Base):
    def test_generic_secrets_are_found_and_masked(self):
        files = {"config.txt": f"key = {AWS}\n", "app.js": "const password = 'Abcdef123456';\n"}
        found = self.scan(files)
        ids = {f.rule.id for f in found}
        self.assertEqual({"SEC-001", "SEC-013"}, ids & {"SEC-001", "SEC-013"})
        dump = json.dumps([f.snippet for f in found], ensure_ascii=False)
        self.assertNotIn(AWS, dump)
        self.assertIn("AKIA…OP", dump)
        self.assertIn("Abcd…56", dump)

    def test_secret_negative(self):
        self.assertEqual(self.scan({"a.js": "const password = process.env.PASSWORD;\nconst x = 'hello world';\n"}), [])

    def test_ignore_file_and_exclude(self):
        files = {"src/a.prog.abap": "DELETE FROM zt WHERE a = 1.\n", "legacy/b.prog.abap": "DELETE FROM zt WHERE a = 1.\n",
                 ".sapscanignore": "# comment\nlegacy/\n"}
        self.assertEqual([h.file for h in self.hits(files, "ABP-002")], ["src/a.prog.abap"])
        d = self.tree({"src/a.prog.abap": "DELETE FROM zt WHERE a = 1.\n", "old/b.prog.abap": "DELETE FROM zt WHERE a = 1.\n"})
        found = self.scan(d, exclude=["old/"])
        self.assertEqual([f.file for f in found if f.rule.id == "ABP-002"], ["src/a.prog.abap"])

    def test_example_and_test_dirs_are_downgraded(self):
        files = {"examples/a.prog.abap": "CALL 'SYSTEM' ID 'COMMAND' FIELD lv.\n"}
        h = self.hits(files, "ABP-003")[0]
        self.assertEqual(h.sev, "medium")
        self.assertIn("test file", h.note)

    def test_rule_catalogue(self):
        ids = {r.id for r in sapscan.RULES}
        for n in range(1, 10):
            self.assertIn(f"ABP-{n:03d}", ids)
        for n in range(1, 8):
            self.assertIn(f"BTP-{n:03d}", ids)
        for r in sapscan.RULES:
            self.assertTrue(r.fix and r.ref and r.title)


class TestCli(Base):
    def vuln_dir(self):
        return str(self.tree({**{k: v for k, v in CAP_VULN.items()}, **ABAP_VULN["ABP-001"], **ABAP_VULN["ABP-003"]}))

    def test_exit_codes(self):
        vd = self.vuln_dir()
        self.assertEqual(run_cli(vd, "-q")[0], 1)
        self.assertEqual(run_cli(vd, "-q", "--fail-on", "none")[0], 0)
        self.assertEqual(run_cli(vd, "-q", "--fail-on", "critical")[0], 1)  # ABP-003 code generation
        safe = str(self.tree({**ABAP_SAFE["ABP-002"], **CAP_SAFE}))
        self.assertEqual(run_cli(safe, "-q")[0], 0)
        self.assertEqual(run_cli(str(Path(vd) / "does-not-exist"))[0], 2)

    def test_text_output(self):
        code, out = run_cli(self.vuln_dir(), "--fail-on", "none")
        self.assertIn("ABP-001", out)
        self.assertIn("BTP-001", out)
        self.assertIn("fix:", out)
        self.assertIn("Summary:", out)
        self.assertIn("Clean ABAP", out)
        self.assertIn("CAP security", out)
        self.assertNotIn("Sup3rS3cret", out)

    def test_json_output(self):
        code, out = run_cli(self.vuln_dir(), "-f", "json", "--fail-on", "none", "--min-severity", "info")
        data = json.loads(out)
        self.assertEqual(data["tool"], "sapscan")
        self.assertTrue(data["findings"])
        self.assertTrue({"id", "severity", "file", "line", "fix", "reference"} <= set(data["findings"][0]))
        self.assertEqual(sum(data["counts"].values()), len(data["findings"]))

    def test_min_severity_filter(self):
        code, out = run_cli(self.vuln_dir(), "-f", "json", "--fail-on", "none", "--min-severity", "high")
        data = json.loads(out)
        self.assertTrue(data["findings"])
        self.assertTrue(all(f["severity"] in ("critical", "high") for f in data["findings"]))

    def test_sarif_output(self):
        code, out = run_cli(self.vuln_dir(), "-f", "sarif", "--fail-on", "none")
        data = json.loads(out)
        self.assertEqual(data["version"], "2.1.0")
        run = data["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "sapscan")
        res = run["results"][0]
        self.assertIn(res["level"], ("error", "warning", "note"))
        loc = res["locations"][0]["physicalLocation"]
        self.assertGreaterEqual(loc["region"]["startLine"], 1)
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertTrue({r["ruleId"] for r in run["results"]} <= rule_ids)
        self.assertIn("security-severity", run["tool"]["driver"]["rules"][0]["properties"])

    def test_markdown_report_file(self):
        vd = self.vuln_dir()
        out = Path(vd).parent / (Path(vd).name + "-report.md")
        self.addCleanup(lambda: out.unlink() if out.exists() else None)
        code, text = run_cli(vd, "-o", str(out), "--fail-on", "none", "-q")
        body = out.read_text("utf-8")
        self.assertIn("## Summary", body)
        self.assertIn("| Critical | High | Medium | Low | Info |", body)
        self.assertIn("| Rule | Severity | Findings | Title |", body)
        self.assertIn("### [HIGH] ABP-001", body)
        self.assertIn("Fix:", body)
        self.assertIn("static heuristics", body.lower())

    def test_rules_subcommand(self):
        code, out = run_cli("rules")
        self.assertEqual(code, 0)
        for rid in ("ABP-001", "ABP-009", "BTP-001", "BTP-007", "SEC-013"):
            self.assertIn(rid, out)

    def test_version(self):
        code, out = run_cli("--version")
        self.assertEqual(code, 0)
        self.assertIn("sapscan", out)

    def test_examples_directory_has_findings(self):
        ex = ROOT / "examples"
        if not ex.is_dir():
            self.skipTest("no examples")
        code, out = run_cli(str(ex), "-f", "json", "--fail-on", "none", "--min-severity", "info")
        ids = {f["id"] for f in json.loads(out)["findings"]}
        self.assertTrue({"ABP-001", "ABP-002", "BTP-001", "BTP-005"} <= ids, ids)


if __name__ == "__main__":
    unittest.main()
