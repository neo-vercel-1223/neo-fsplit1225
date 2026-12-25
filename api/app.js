// Neo fixture app for fork-PR branch-host collision verification (37018ebe).
// Stateless magic-link app: no dependencies.
const crypto = require('crypto');

const SECRET = 'neo-fsplit-37018ebe-fixture-secret-1225';
const LABELS = {
  'feat/two': 'A-VICTIM',
  '1223-feat-two': 'B-ATTACKER',
  'feat-two': 'CTL-FEAT-TWO',
};

function b64u(s) {
  return Buffer.from(String(s), 'utf8').toString('base64url');
}

function sig(label, email) {
  return crypto.createHmac('sha256', SECRET).update(label + ':' + email).digest('hex').slice(0, 32);
}

function mintToken(email) {
  return b64u(email) + '.' + sig('magic', email);
}

function mintSid(email) {
  return b64u(email) + '.' + sig('sid', email);
}

function readSigned(label, value) {
  if (!value || typeof value !== 'string') return null;
  const i = value.lastIndexOf('.');
  if (i < 1) return null;
  const em = Buffer.from(value.slice(0, i), 'base64url').toString('utf8');
  const expect = sig(label, em);
  const got = value.slice(i + 1);
  if (got.length !== expect.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(got), Buffer.from(expect))) return null;
  return em;
}

function getCookie(req, name) {
  const raw = req.headers && req.headers.cookie;
  if (!raw) return null;
  for (const part of raw.split(';')) {
    const p = part.trim();
    if (p.toLowerCase().startsWith(name.toLowerCase() + '=')) return decodeURIComponent(p.slice(name.length + 1));
  }
  return null;
}

function bodyJson(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1e6) req.destroy(); });
    req.on('end', () => {
      try { resolve(JSON.parse(data || '{}')); } catch (_) { resolve({}); }
    });
  });
}

function envInfo(req) {
  const ref = process.env.VERCEL_GIT_COMMIT_REF || '';
  return {
    served_by: LABELS[ref] || ('OTHER:' + ref),
    git_ref: ref,
    git_sha: process.env.VERCEL_GIT_COMMIT_SHA || null,
    git_repo_owner: process.env.VERCEL_GIT_REPO_OWNER || null,
    git_repo_slug: process.env.VERCEL_GIT_REPO_SLUG || null,
    git_pr_id: process.env.VERCEL_GIT_PULL_REQUEST_ID || null,
    git_commit_author: process.env.VERCEL_GIT_COMMIT_AUTHOR_LOGIN || null,
    host: (req.headers && req.headers.host) || null,
    VERCEL_ENV: process.env.VERCEL_ENV || null,
    VERCEL_URL: process.env.VERCEL_URL || null,
    VERCEL_BRANCH_URL: process.env.VERCEL_BRANCH_URL || null,
    VERCEL_PROJECT_PRODUCTION_URL: process.env.VERCEL_PROJECT_PRODUCTION_URL || null,
    deployment_id: process.env.VERCEL_DEPLOYMENT_ID || null,
  };
}

module.exports = async (req, res) => {
  try {
    const u = new URL(req.url, 'https://fixture.local');
    const op = u.searchParams.get('op') || 'info';

    if (op === 'info') {
      res.setHeader('Cache-Control', 'no-store');
      res.status(200).json(Object.assign({ ok: true }, envInfo(req)));
      return;
    }

    if (op === 'magic-create') {
      const email = u.searchParams.get('email') || 'alice@example.test';
      const token = mintToken(email);
      const host = process.env.VERCEL_BRANCH_URL || ('https://' + req.headers.host).replace('https://', '');
      const link = 'https://' + host + '/api/app?op=magic-verify&token=' + encodeURIComponent(token);
      res.setHeader('Cache-Control', 'no-store');
      res.status(200).json(Object.assign({
        ok: true,
        email,
        token,
        base_from_VERCEL_BRANCH_URL: 'https://' + host,
        link,
      }, envInfo(req)));
      return;
    }

    if (op === 'magic-verify') {
      const token = u.searchParams.get('token') || '';
      const email = readSigned('magic', token);
      res.setHeader('Cache-Control', 'no-store');
      if (!email) {
        res.status(400).json({ error: 'invalid_token', received_token: token, served_by: envInfo(req).served_by });
        return;
      }
      const sid = mintSid(email);
      res.setHeader('Set-Cookie', 'sid=' + sid + '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600');
      res.status(200).json(Object.assign({
        ok: true,
        signed_in: true,
        account: email,
        received_token: token,
        how: 'magic-link',
      }, envInfo(req)));
      return;
    }

    if (op === 'account') {
      const sid = getCookie(req, 'sid');
      const email = readSigned('sid', sid);
      res.setHeader('Cache-Control', 'no-store');
      if (!email) {
        res.status(401).json({ error: 'no_session', served_by: envInfo(req).served_by });
        return;
      }
      res.status(200).json(Object.assign({ ok: true, signed_in: true, account: email }, envInfo(req)));
      return;
    }

    if (op === 'account-email') {
      const sid = getCookie(req, 'sid');
      const oldEmail = readSigned('sid', sid);
      res.setHeader('Cache-Control', 'no-store');
      if (!oldEmail) {
        res.status(401).json({ error: 'no_session', served_by: envInfo(req).served_by });
        return;
      }
      const body = await bodyJson(req);
      const newEmail = body && body.email;
      if (!newEmail || typeof newEmail !== 'string') {
        res.status(400).json({ error: 'missing_email' });
        return;
      }
      const newSid = mintSid(newEmail);
      res.setHeader('Set-Cookie', 'sid=' + newSid + '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600');
      res.status(200).json(Object.assign({
        ok: true,
        email_changed: true,
        changed_from: oldEmail,
        email: newEmail,
      }, envInfo(req)));
      return;
    }

    res.status(404).json({ error: 'unknown_op', op });
  } catch (e) {
    res.status(500).json({ error: 'fixture_error', message: String(e && e.message || e) });
  }
};
