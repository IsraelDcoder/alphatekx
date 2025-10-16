const { google } = require('googleapis');
const crypto = require('crypto');

function sha256(input) {
  return crypto.createHash('sha256').update(input || '').digest('hex');
}

async function getSheetsClient() {
  const b64 = process.env.GOOGLE_SERVICE_ACCOUNT_BASE64;
  if (!b64) throw new Error('GOOGLE_SERVICE_ACCOUNT_BASE64 env missing');
  const keyJson = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));

  const jwtClient = new google.auth.JWT(
    keyJson.client_email,
    null,
    (keyJson.private_key || '').replace(/\\n/g, '\n'),
    ['https://www.googleapis.com/auth/spreadsheets']
  );

  await jwtClient.authorize();
  const sheets = google.sheets({ version: 'v4', auth: jwtClient });
  return { sheets, spreadsheetId: process.env.GOOGLE_SHEETS_ID };
}

module.exports = { getSheetsClient, sha256 };
