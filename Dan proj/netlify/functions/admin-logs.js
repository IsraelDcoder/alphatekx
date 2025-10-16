const { getSheetsClient } = require('./_sheets');

function unauthorized() { return { statusCode: 401, body: JSON.stringify({ success:false, message:'Unauthorized' }) }; }

exports.handler = async function(event) {
  try {
    if (event.httpMethod !== 'GET') return { statusCode: 405, body: 'Method not allowed' };
    const token = event.headers['x-admin-token'] || event.headers['X-Admin-Token'];
    if (!process.env.ADMIN_TOKEN || token !== process.env.ADMIN_TOKEN) return unauthorized();

    const { sheets, spreadsheetId } = await getSheetsClient();
    const res = await sheets.spreadsheets.values.get({ spreadsheetId, range: 'attempts!A:E' }).catch(()=>({ data:{ values: [] }}));
    const rows = res.data.values || [];
    // Map to objects: ts, contact, ip, code_hash, result
    const logs = rows.map(r => ({
      ts: r[0] || '',
      contact: r[1] || '',
      ip: r[2] || '',
      code_hash: r[3] || '',
      result: r[4] || ''
    })).reverse(); // show newest first if you appended in time order

    return { statusCode: 200, body: JSON.stringify({ success:true, logs }) };
  } catch (err) {
    console.error(err);
    return { statusCode: 500, body: JSON.stringify({ success:false, message:'Server error.' }) };
  }
};
