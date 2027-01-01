# Вход через Inno-ID для React Native и Expo

Кнопка «Войти через Inno-ID» в вашем приложении: OAuth 2.0 и OpenID Connect,
код авторизации + PKCE, вход в системном браузере. Один пакет для Expo и для обычного React Native, Android и iOS.

## Установка

```sh
npx expo install expo-web-browser expo-crypto
npm install github:Inno-Mart/oauth-react-native#v0.1.0
```

В проекте без Expo сначала выполните `npx install-expo-modules@latest`.

Создайте в кабинете разработчика Inno-ID приложение вида «Мобильное или десктопное»
и добавьте адрес возврата `com.example.app:/callback`. Секрета у такого приложения нет.

Укажите схему адреса в приложении:

- Expo: `"scheme": "com.example.app"` в `app.json` и новая сборка. В Expo Go своя схема не работает, нужна development build.
- React Native без Expo: на Android добавьте `<data android:scheme="com.example.app" />` в `intent-filter` с `VIEW`,
  `DEFAULT` и `BROWSABLE` у `MainActivity`. На iOS настраивать не нужно.

## Вход

```js
import { InnoId } from '@inno-mart/oauth-react-native'

const innoId = new InnoId({ clientId: 'my-app', redirectUri: 'com.example.app:/callback' })

async function signIn() {
  try {
    const session = await innoId.signIn()
    // session.user.id — постоянный id человека, ещё есть name, email, picture.
    // session.idToken отправьте на свой сервер, если вход нужен и там.
  } catch (e) {
    if (e.code !== 'cancelled') { /* показать ошибку */ }
  }
}
```

## Дальше

По умолчанию запрашиваются `openid`, `profile` и `email`. Другие права укажите в `scopes`
и включите у приложения: `phone` — телефон, `offline_access` — refresh-токен.

- `refresh(refreshToken)` — новые токены. Refresh-токен каждый раз меняется, сохраняйте новый.
- `userInfo(accessToken)` — свежий профиль.
- `revoke(refreshToken)` — выход из приложения: refresh-токен перестаёт работать.

SDK не хранит токены. Refresh-токен держите в защищённом хранилище: `expo-secure-store`.
На своём сервере проверяйте подпись ID-токена, например через
[oauth-go](https://github.com/Inno-Mart/oauth-go) или [oauth-php](https://github.com/Inno-Mart/oauth-php).

Код ошибки лежит в `code`: `cancelled` — человек закрыл окно, `network_error` — нет связи,
`access_denied` — отказ, `invalid_grant` — refresh-токен больше не действует, нужен новый вход.

## Лицензия

[MIT](LICENSE)
