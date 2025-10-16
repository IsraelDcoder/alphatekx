const { getSheetsClient, sha256 } = require('./_sheets');

exports.handler = async function(event) {
  try {
    if (event.httpMethod !== 'POST') return { statusCode: 405, body: 'Method not allowed' };
    const body = JSON.parse(event.body || '{}');
    const { code, contact } = body;
    if (!code) return { statusCode: 400, body: JSON.stringify({ success: false, message: 'Missing code.' }) };

    const clientIp = (event.headers['x-forwarded-for'] || event.headers['client-ip'] || event.requestContext?.identity?.sourceIp || '').split(',')[0].trim();
    const submittedHash = sha256(code);

    let ok = false;

    // 1) plain env master code
    if (process.env.MASTER_UNLOCK_CODE && code === process.env.MASTER_UNLOCK_CODE) {
      ok = true;
    } else {
      // use Google Sheets to check override and buyer codes
      const { sheets, spreadsheetId } = await getSheetsClient();

      // Check settings override_code_hash in sheet 'settings' (assumes A:key, B:value)
      try {
        const settingsRes = await sheets.spreadsheets.values.get({ spreadsheetId, range: 'settings!A:B' });
        const rows = settingsRes.data.values || [];
        for (const r of rows) {
          if (r[0] === 'override_code_hash' && r[1] && r[1] === submittedHash) { ok = true; break; }
        }
      } catch (err) {
        // ignore read errors; continue to buyer_codes check
      }

      if (!ok) {
        // Check buyer_codes sheet for matching code_hash in column B (assumes columns: created_at, contact, code_hash)
        try {
          const bcRes = await sheets.spreadsheets.values.get({ spreadsheetId, range: 'buyer_codes!A:C' });
          const bcRows = bcRes.data.values || [];
          for (const r of bcRows) {
            const codeHash = (r[2] || '').toString();
            if (codeHash === submittedHash) { ok = true; break; }
          }
        } catch (err) {
          // ignore
        }
      }
    }

    // Log attempt to 'attempts' sheet (columns: ts, contact, ip, code_hash, result)
    try {
      const ts = new Date().toISOString();
      const result = ok ? 'approved' : 'rejected';
      const values = [[ts, contact || '', clientIp || '', submittedHash, result]];
      const { sheets, spreadsheetId } = await getSheetsClient();
      await sheets.spreadsheets.values.append({
        spreadsheetId,
        range: 'attempts!A:E',
        valueInputOption: 'RAW',
        requestBody: { values }
      });
    } catch (err) {
      console.error('Failed to log attempt:', err);
    }

    return { statusCode: 200, body: JSON.stringify({ success: ok, message: ok ? 'Code validated.' : 'Invalid code.' }) };
  } catch (err) {
    console.error(err);
    return { statusCode: 500, body: JSON.stringify({ success:false, message: 'Server error.' }) };
  }
};
