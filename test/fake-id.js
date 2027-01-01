import { createHash } from 'node:crypto'
import { createServer } from 'node:http'

/** A tiny Inno-ID: the token endpoint checks PKCE like the real one. */
export async function fakeId(change = () => ({})) {
  const seen = { challenges: new Map(), forms: [] }
  const server = createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    const form = Object.fromEntries(new URLSearchParams(body))
    const json = (status, data) => res.writeHead(status, { 'Content-Type': 'application/json', Connection: 'close' }).end(JSON.stringify(data))
    if (req.url === '/oauth/token') {
      seen.forms.push(form)
      const claims = { iss: id.issuer, aud: 'my-app', sub: 'u1', name: 'Öktam Şerzod', email: 'a@b.uz', email_verified: true, exp: Date.now() / 1000 + 900 }
      if (form.grant_type === 'authorization_code') {
        const asked = seen.challenges.get(form.code)
        if (!asked || createHash('sha256').update(form.code_verifier || '').digest('base64url') !== asked.challenge || form.redirect_uri !== asked.redirect) return json(400, { error: 'invalid_grant' })
        claims.nonce = asked.nonce
      } else if (form.refresh_token !== 'rt') return json(400, { error: 'invalid_grant', error_description: 'reused' })
      const token = ['{}', JSON.stringify({ ...claims, ...change() })].map((s) => Buffer.from(s).toString('base64url')).join('.') + '.sig'
      return json(200, { access_token: 'at', refresh_token: 'rt', id_token: token, expires_in: 900 })
    }
    if (req.url === '/userinfo') return req.headers.authorization === 'Bearer at' ? json(200, { sub: 'u1', phone_number: '+998' }) : json(401, {})
    if (req.url === '/revoke') { seen.forms.push(form); return res.writeHead(200).end() }
    res.writeHead(404).end()
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const id = {
    issuer: `http://127.0.0.1:${server.address().port}`,
    seen,
    close: () => server.close(),
    /** What the browser does: the person agrees and is sent back. */
    authorize(url) {
      const q = new URL(url).searchParams
      seen.challenges.set('good', { challenge: q.get('code_challenge'), nonce: q.get('nonce'), redirect: q.get('redirect_uri') })
      return { q, back: `${q.get('redirect_uri')}?code=good&state=${q.get('state')}` }
    },
  }
  return id
}
