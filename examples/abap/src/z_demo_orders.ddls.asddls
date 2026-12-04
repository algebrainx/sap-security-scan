// Synthetic, intentionally vulnerable sample for sapscan. Not real code.
@AbapCatalog.sqlViewName: 'ZVDEMOORDERS'
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view Z_Demo_Orders as select from zorders {
  key order_id,
      customer,
      amount
}
