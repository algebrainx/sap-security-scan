// Synthetic, intentionally vulnerable sample for sapscan. Not real code.
const cds = require('@sap/cds')

module.exports = cds.service.impl(async function () {
  this.on('READ', 'Books', async (req) => {
    return SELECT.from('Books').where(`title like '%${req.query.q}%'`)
  })
  this.on('submitOrder', async (req) => {
    const agent = new https.Agent({ rejectUnauthorized: false })
    LOG.info('order from', req.headers.authorization)
  })
})
