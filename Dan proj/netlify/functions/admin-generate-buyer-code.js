const { getSheetsClient, sha256 } = require('./_sheets');

function unauthorized() { return { statusCode: 401, body: JSON.stringify({ success:false, message:'Unauthorized' }) }; }

exports.handler = async function(event) {
  try {
    if (event.httpMethod !== 'POST') return { statusCode: 405, body: 'Method not allowed' };
    const token = event.headers['x-admin-token'] || event.headers['X-Admin-Token'];
    if (!process.env.ADMIN_TOKEN || token !== process.env.ADMIN_TOKEN) return unauthorized();

    const body = JSON.parse(event.body || '{}');
    const contact = body.contact || '';
    const length = parseInt(body.length) || 8;
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let code = "";
    for (let i = 0; i < length; i++) code += chars.charAt(Math.floor(Math.random() * chars.length));
    const codeHash = sha256(code);
    const createdAt = new Date().toISOString();

    const { sheets, spreadsheetId } = await getSheetsClient();
    // Append to buyer_codes sheet (columns: created_at, contact, code_hash)
    await sheets.spreadsheets.values.append({
      spreadsheetId,
      range: 'buyer_codes!A:C',
      valueInputOption: 'RAW',
      requestBody: { values: [[createdAt, contact, codeHash]] }
    });

    return { statusCode: 200, body: JSON.stringify({ success:true, code, contact }) };
  } catch (err) {
    console.error(err);
    return { statusCode: 500, body: JSON.stringify({ success:false, message:'Server error.' }) };
  }
};
