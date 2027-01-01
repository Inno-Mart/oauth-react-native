// Sign in with Inno-ID for React Native and Expo.
import * as ExpoCrypto from 'expo-crypto'
import * as WebBrowser from 'expo-web-browser'
import { Core, InnoIdError } from './core.js'

export { DEFAULT_ISSUER, InnoIdError } from './core.js'

const toBase64Url = (s) => s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

const crypto = {
  random: async (n) => toBase64Url(btoa(String.fromCharCode(...(await ExpoCrypto.getRandomBytesAsync(n))))),
  sha256: async (text) => toBase64Url(await ExpoCrypto.digestStringAsync(
    ExpoCrypto.CryptoDigestAlgorithm.SHA256, text, { encoding: ExpoCrypto.CryptoEncoding.BASE64 })),
}

export class InnoId {
  constructor(config) {
    this._core = new Core(config, crypto)
    if (!config.redirectUri) throw new InnoIdError('invalid_config', 'redirectUri is required')
    this._redirectUri = config.redirectUri
  }

  /** Opens Inno-ID in the system browser sheet and returns the tokens and the person. */
  async signIn(options = {}) {
    const { url, pending } = await this._core.begin(this._redirectUri, options)
    const result = await WebBrowser.openAuthSessionAsync(url, this._redirectUri, {
      preferEphemeralSession: options.ephemeral === true,
    })
    if (result.type === 'success') return this._core.finish(result.url, pending)
    if (result.type === 'locked') throw new InnoIdError('in_progress', 'another sign-in is open')
    throw new InnoIdError('cancelled', 'sign-in was cancelled')
  }

  refresh(refreshToken) { return this._core.refresh(refreshToken) }
  userInfo(accessToken) { return this._core.userInfo(accessToken) }
  revoke(token) { return this._core.revoke(token) }
}
