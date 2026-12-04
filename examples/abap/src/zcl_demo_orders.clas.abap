* Synthetic, intentionally vulnerable sample for sapscan. Not real code.
CLASS zcl_demo_orders DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS find_orders IMPORTING iv_customer TYPE string
                        RETURNING VALUE(rt_orders) TYPE zt_orders.
    METHODS purge_old.
    METHODS sync_remote.
ENDCLASS.

CLASS zcl_demo_orders IMPLEMENTATION.
  METHOD find_orders.
    DATA lv_where TYPE string.
    lv_where = |customer = '{ iv_customer }'|.
    SELECT * FROM zorders INTO TABLE @rt_orders WHERE (lv_where).
    LOOP AT rt_orders INTO DATA(ls_order).
      SELECT SINGLE name1 FROM kna1 INTO @DATA(lv_name) WHERE kunnr = @ls_order-customer.
    ENDLOOP.
  ENDMETHOD.

  METHOD purge_old.
    DELETE FROM zorders WHERE created_on < sy-datum.
    BREAK-POINT.
  ENDMETHOD.

  METHOD sync_remote.
    lo_client->authenticate( username = 'SVC_SYNC' password = 'Winter2024!' ).
    IF sy-uname = 'DDIC'.
      lv_skip_checks = abap_true.
    ENDIF.
    TRY.
        lo_client->send( ).
      CATCH cx_root.
    ENDTRY.
  ENDMETHOD.
ENDCLASS.
