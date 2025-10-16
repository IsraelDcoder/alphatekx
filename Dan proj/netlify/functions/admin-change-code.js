const { getSheetsClient, sha256 } = require('./_sheets');

function unauthorized() { return { statusCode: 401, body: JSON.stringify({ success:false, message:'Unauthorized' }) }; }

exports.handler = async function(event) {
  try {
    if (event.httpMethod !== 'POST') return { statusCode: 405, body: 'Method not allowed' };
    const token = event.headers['x-admin-token'] || event.headers['X-Admin-Token'];
    if (!process.env.ADMIN_TOKEN || token !== process.env.ADMIN_TOKEN) return unauthorized();

    const body = JSON.parse(event.body || '{}');
    const { newCode } = body || {};
    if (!newCode) return { statusCode: 400, body: JSON.stringify({ success:false, message:'Missing newCode.' }) };

    const newHash = sha256(newCode);
    const { sheets, spreadsheetId } = await getSheetsClient();

    // Read current settings
    const settingsRes = await sheets.spreadsheets.values.get({ spreadsheetId, range: 'settings!A:B' }).catch(()=>({ data:{ values: [] }}));
    const rows = settingsRes.data.values || [];

    // Find if override_code_hash exists and update, else append
    let found = false;
    for (let i=0;i<rows.length;i++) {
      if (rows[i][0] === 'override_code_hash') {
        const rowIndex = i + 1;
        const range = `settings!B${rowIndex}`;
        await sheets.spreadsheets.values.update({
          spreadsheetId,
          range,
          valueInputOption: 'RAW',
          requestBody: { values: [[newHash]] }
        });
        found = true;
        break;
      }
    }
    if (!found) {
      await sheets.spreadsheets.values.append({
        spreadsheetId,
        range: 'settings!A:B',
        valueInputOption: 'RAW',
        requestBody: { values: [['override_code_hash', newHash]] }
      });
    }

    // Optionally log rotation to attempts sheet
    const ts = new Date().toISOString();
    await sheets.spreadsheets.values.append({
      spreadsheetId,
      range: 'attempts!A:E',
      valueInputOption: 'RAW',
      requestBody: { values: [[ts, 'admin-rotation', (event.headers['x-forwarded-for']||''), newHash, 'rotation']] }
    });

    return { statusCode: 200, body: JSON.stringify({ success:true, message:'Override code updated (hashed).' }) };
  } catch (err) {
    console.error(err);
    return { statusCode: 500, body: JSON.stringify({ success:false, message:'Server error.' }) };
  }
};
