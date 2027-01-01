// OAuth 2.0 and OpenID Connect for public clients: authorization code + PKCE.
// There is no client secret: an app on someone's device can't keep one.

export const DEFAULT_ISSUER = 'https://id.innomart.uz'

/** Anything that went wrong signing in. `code` is an OAuth error or one of ours. */
export class InnoIdError extends Error {
  constructor(code, message) {
    super(message ? `${code}: ${message}` : code)
    this.name = 'InnoIdError'
    this.code = code
  }
}

export class Core {
  /** crypto: { random(bytes) => base64url, sha256(text) => base64url }, either may be async. */
  constructor(config, crypto) {
    if (!config || !config.clientId) throw new InnoIdError('invalid_config', 'clientId is required')
    this.clientId = config.clientId
    this.issuer = (config.issuer || DEFAULT_ISSUER).replace(/\/+$/, '')
    this.scopes = config.scopes && config.scopes.length ? [...config.scopes] : ['openid', 'profile', 'email']
    if (!this.scopes.includes('openid')) this.scopes.unshift('openid')
    this.fetch = config.fetch || ((...args) => fetch(...args))
    this.crypto = crypto
  }

  /** The sign-in page's address, and what to keep until the callback. */
  async begin(redirectUri, options = {}) {
    const [state, nonce, verifier] = [await this.crypto.random(24), await this.crypto.random(24), await this.crypto.random(48)]
    const url = `${this.issuer}/authorize?${form({
      response_type: 'code',
      client_id: this.clientId,
      redirect_uri: redirectUri,
      scope: this.scopes.join(' '),
      state,
      nonce,
      code_challenge: await this.crypto.sha256(verifier),
      code_challenge_method: 'S256',
      prompt: options.prompt,
      login_hint: options.loginHint,
      ui_locales: options.locale,
    })}`
    return { url, pending: { state, nonce, verifier, redirectUri } }
  }

  /** Checks the callback and exchanges its code for tokens. */
  async finish(callbackUrl, pending) {
    const query = parseQuery(callbackUrl)
    if (!query.state || query.state !== pending.state) throw new InnoIdError('state_mismatch', 'the callback belongs to another sign-in')
    if (query.error) throw new InnoIdError(query.error, query.error_description)
    if (!query.code) throw new InnoIdError('invalid_callback', 'no code')
    return this.token({
      grant_type: 'authorization_code',
      code: query.code,
      redirect_uri: pending.redirectUri,
      code_verifier: pending.verifier,
    }, pending.nonce)
  }

  /** New tokens. The old refresh token stops working: store the new one. */
  refresh(refreshToken) {
    return this.token({ grant_type: 'refresh_token', refresh_token: refreshToken })
  }

  /** The person's fresh profile. */
  async userInfo(accessToken) {
    const claims = await this.send('/userinfo', { headers: { Accept: 'application/json', Authorization: `Bearer ${accessToken}` } })
    return toUser(claims)
  }

  /** Signs out of the app: the refresh token stops working. */
  async revoke(token) {
    await this.send('/revoke', post({ token, client_id: this.clientId }))
  }

  async token(fields, nonce) {
    const r = await this.send('/oauth/token', post({ ...fields, client_id: this.clientId }))
    if (!r.access_token) throw new InnoIdError('invalid_response', 'no access_token')
    if (nonce && !r.id_token) throw new InnoIdError('invalid_response', 'no id_token')
    const claims = r.id_token ? this.checkIdToken(r.id_token, nonce) : null
    return {
      accessToken: r.access_token,
      refreshToken: r.refresh_token || null,
      idToken: r.id_token || null,
      expiresAt: Date.now() + (Number(r.expires_in) || 0) * 1000,
      user: claims ? toUser(claims) : null,
    }
  }

  // The ID token comes straight from Inno-ID over TLS, so its signature need not
  // be checked (OpenID Connect Core, 3.1.3.7); everything else is.
  checkIdToken(jwt, nonce) {
    let c
    try {
      c = JSON.parse(decodeBase64Url(jwt.split('.')[1]))
    } catch {
      throw new InnoIdError('invalid_id_token', 'malformed')
    }
    const audience = [].concat(c.aud || [])
    if (c.iss !== this.issuer) throw new InnoIdError('invalid_id_token', 'wrong issuer')
    if (!audience.includes(this.clientId)) throw new InnoIdError('invalid_id_token', 'issued to another app')
    if (!c.sub) throw new InnoIdError('invalid_id_token', 'no sub')
    // Clocks on devices drift, hence ten minutes.
    if (!(c.exp * 1000 > Date.now() - 600_000)) throw new InnoIdError('invalid_id_token', 'expired')
    if (nonce && c.nonce !== nonce) throw new InnoIdError('invalid_id_token', 'wrong nonce')
    return c
  }

  async send(path, init) {
    let res, text
    try {
      res = await this.fetch(this.issuer + path, init)
      text = await res.text()
    } catch (e) {
      throw new InnoIdError('network_error', String((e && e.message) || e))
    }
    let body = {}
    try {
      body = text ? JSON.parse(text) : {}
    } catch {
      if (res.ok) throw new InnoIdError('invalid_response', 'not JSON')
    }
    if (!res.ok) throw new InnoIdError(body.error || `http_${res.status}`, body.error_description)
    return body
  }
}

function toUser(c) {
  return {
    id: c.sub,
    name: c.name || null,
    givenName: c.given_name || null,
    familyName: c.family_name || null,
    picture: c.picture || null,
    email: c.email || null,
    emailVerified: c.email_verified === true,
    phone: c.phone_number || null,
    phoneVerified: c.phone_number_verified === true,
    locale: c.locale || null,
  }
}

function post(fields) {
  return {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form(fields),
  }
}

function form(fields) {
  return Object.entries(fields)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`)
    .join('&')
}

// By hand: URL in React Native does not read custom schemes everywhere.
export function parseQuery(url) {
  const out = {}
  const start = url.indexOf('?')
  if (start < 0) return out
  for (const part of url.slice(start + 1).split('#')[0].split('&')) {
    const i = part.indexOf('=')
    if (i < 1) continue
    try {
      out[decode(part.slice(0, i))] = decode(part.slice(i + 1))
    } catch { /* a malformed escape: skip the field */ }
  }
  return out
}

const decode = (s) => decodeURIComponent(s.replace(/\+/g, ' '))

function decodeBase64Url(s) {
  const binary = atob(s.replace(/-/g, '+').replace(/_/g, '/'))
  let escaped = ''
  for (let i = 0; i < binary.length; i++) escaped += '%' + binary.charCodeAt(i).toString(16).padStart(2, '0')
  return decodeURIComponent(escaped)
}
