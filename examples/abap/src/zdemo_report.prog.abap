* Synthetic, intentionally vulnerable sample for sapscan. Not real code.
REPORT zdemo_report.
PARAMETERS: p_tcode TYPE sy-tcode,
            p_file  TYPE string.

START-OF-SELECTION.
  CALL TRANSACTION p_tcode USING lt_bdc MODE 'N'.
  OPEN DATASET p_file FOR INPUT IN TEXT MODE ENCODING DEFAULT.
  MESSAGE |Imported with token { lv_token }| TYPE 'I'.
