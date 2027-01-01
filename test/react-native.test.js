import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { mock, test } from 'node:test'
import { fakeId } from './fake-id.js'

let browser
mock.module('expo-crypto', {
  namedExports: {
    CryptoDigestAlgorithm: { SHA256: 'SHA-256' }, CryptoEncoding: { BASE64: 'base64' },
    getRandomBytesAsync: async (n) => new Uint8Array(randomBytes(n)),
    digestStringAsync: async (_, text) => createHash('sha256').update(text).digest('base64'),
  },
})
mock.module('expo-web-browser', { namedExports: { openAuthSessionAsync: (...args) => browser(...args) } })
const { InnoId } = await import('../src/index.js')

const code = (c) => (e) => e.name === 'InnoIdError' && e.code === c
const redirectUri = 'com.example.app:/callback'

test('signs in through the system browser', async (t) => {
  const id = await fakeId()
  t.after(id.close)
  const app = new InnoId({ clientId: 'my-app', redirectUri, issuer: id.issuer })
  browser = async (url, redirect) => {
    assert.equal(redirect, redirectUri)
    const { q, back } = id.authorize(url)
    assert.equal(q.get('scope'), 'openid profile email')
    assert.equal(q.get('login_hint'), 'a+b@c.uz')
    return { type: 'success', url: back }
  }
  const s = await app.signIn({ loginHint: 'a+b@c.uz' })
  assert.equal(s.user.name, 'Öktam Şerzod')
  assert.equal(s.user.emailVerified, true)
  assert.ok(!('client_secret' in id.seen.forms[0]))
  assert.equal((await app.refresh(s.refreshToken)).user.id, 'u1')
  assert.equal((await app.userInfo('at')).id, 'u1')
  await app.revoke('rt')
})

test('cancelled, refused and foreign callbacks fail', async (t) => {
  const id = await fakeId()
  t.after(id.close)
  const app = new InnoId({ clientId: 'my-app', redirectUri, issuer: id.issuer })
  browser = async () => ({ type: 'cancel' })
  await assert.rejects(app.signIn(), code('cancelled'))
  browser = async () => ({ type: 'locked' })
  await assert.rejects(app.signIn(), code('in_progress'))
  browser = async () => ({ type: 'success', url: redirectUri + '?code=good&state=other' })
  await assert.rejects(app.signIn(), code('state_mismatch'))
  browser = async (url) => ({ type: 'success', url: `${redirectUri}?error=access_denied&error_description=The+person+refused&state=${new URL(url).searchParams.get('state')}#` })
  await assert.rejects(app.signIn(), (e) => code('access_denied')(e) && /The person refused/.test(e.message))
  const offline = new InnoId({ clientId: 'my-app', redirectUri, issuer: id.issuer, fetch: async () => { throw new TypeError('offline') } })
  browser = async (url) => ({ type: 'success', url: id.authorize(url).back })
  await assert.rejects(offline.signIn(), code('network_error'))
  assert.throws(() => new InnoId({ clientId: 'my-app' }), code('invalid_config'))
})

test('refuses a foreign ID token', async (t) => {
  for (const claims of [{ iss: 'https://evil.test' }, { aud: ['other'] }, { nonce: 'x' }, { exp: 1 }]) {
    const id = await fakeId(() => claims)
    t.after(id.close)
    browser = async (url) => ({ type: 'success', url: id.authorize(url).back })
    await assert.rejects(new InnoId({ clientId: 'my-app', redirectUri, issuer: id.issuer }).signIn(), code('invalid_id_token'))
  }
})
