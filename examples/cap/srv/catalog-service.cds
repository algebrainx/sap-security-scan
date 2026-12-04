// Synthetic, intentionally vulnerable sample for sapscan. Not real code.
using demo.bookshop as db from '../db/schema';

service CatalogService @(path: '/catalog') {
  entity Books as projection on db.Books;
  action submitOrder(book: Integer, quantity: Integer);
}

service AdminService @(requires: 'authenticated-user') {
  @restrict: [{ grant: '*', to: 'any' }]
  entity Authors as projection on db.Authors;
}
