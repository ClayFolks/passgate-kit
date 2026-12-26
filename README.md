# PassGate Kit

Reusable password and PIN protection for React Native apps (iOS, Android, React Native Web) and plain websites. Pick from **5 visual styles** and **4 security levels**, preview them live, and export ready-to-use React Native code, web code, and a JSON policy.

**Live Studio:** [https://clayfolks.github.io/passgate-kit/](https://clayfolks.github.io/passgate-kit/)

## Languages & Tech Stack

| Part | Languages / tech |
| --- | --- |
| `packages/react-native/` | **TypeScript**, **React Native** (iOS, Android, React Native Web) |
| `web/` | **HTML5**, **CSS3**, **JavaScript** (zero-build drop-in widget + live Studio) |
| `backends/python-fastapi/` | **Python (FastAPI)**, **RESTful API** |
| `backends/go-verify/` | **Go** (`net/http`), **RESTful API** |
| `data/` | **JSON** presets: style themes, security levels, sample policies |

## Visual styles

| Style | ID | Tier |
| --- | --- | --- |
| Glassmorphic Modal | `glass` | Free preview |
| Minimal Numeric PIN Pad | `pinpad` | Free preview |
| Cyber / Terminal Vault | `terminal` | Pro |
| Corporate / Enterprise SSO-Style Gate | `corporate` | Pro |
| Frosted Full-Screen Blur Curtain | `curtain` | Pro |

## Security levels

| Level | What it does | Tier |
| --- | --- | --- |
| 1 | Basic passcode / PIN gate with constant-time comparison | Free preview |
| 2 | Salted PBKDF2-HMAC-SHA-256 (or salted SHA-256) hash gate with attempt throttling and an escalating cooldown | Free preview |
| 3 | Multi-tier role / license-key gate, HMAC-SHA-256 signed expiring session token, biometric / WebAuthn hook | Pro |
| 4 | Zero-knowledge client-side AES-256-GCM encrypted content vault; the password derives the key with PBKDF2 and the content is decrypted locally | Pro |

## Free preview and Pro

The live Studio lets you preview every style and level. The free preview exports the Glass and PIN Pad styles with Levels 1 and 2. **[PassGate Kit Pro ($4.99)](https://payhip.com/b/d7eV0)** unlocks the Terminal, Corporate, and Curtain styles, Levels 3 and 4, and full code export. The [$29.99 ClayFolks All-Access Pass](https://payhip.com/b/DQT94) unlocks Pro in every ClayFolks app with one key. Enter your license key with the **Unlock Pro** button in the Studio.

## React Native usage

Copy `packages/react-native/src/` into your app, then:

```tsx
import React from 'react';
import { Text, View } from 'react-native';
import { PassGate, hashSecret } from './passgate-kit/src';

export default function MembersScreen() {
  return (
    <PassGate
      style="glass"
      level={2}
      title="Members area"
      credential={{
        algorithm: 'pbkdf2',
        salt: '70617373676174652d6c6576656c32',
        iterations: 120000,
        hash: '<hex hash from hashSecret()>',
      }}
      maxAttempts={5}
      cooldownSeconds={30}
      onUnlock={(result) => console.log('Unlocked', result)}
    >
      <View><Text>Protected content</Text></View>
    </PassGate>
  );
}
```

Create a credential record once (never ship the plain password):

```ts
const credential = await hashSecret('correct horse');
// { algorithm: 'pbkdf2', salt: '...', iterations: 150000, hash: '...' }
```

Level 3 biometric hook: pass `onBiometric` and call your platform check inside it, for example `expo-local-authentication`:

```tsx
<PassGate
  style="corporate"
  level={3}
  roles={roles}
  sessionSecret={SESSION_SECRET}
  sessionMinutes={30}
  onBiometric={async () => (await LocalAuthentication.authenticateAsync()).success}
>
  <Dashboard />
</PassGate>
```

Level 4 vault:

```tsx
import { seal } from './passgate-kit/src';
const vault = await seal('Private notes', 'vault-pass');
// <PassGate style="curtain" level={4} vault={vault}>...</PassGate>
```

The React Native crypto is dependency-free TypeScript: SHA-256, HMAC, PBKDF2, and AES-256-GCM all work on native iOS and Android without WebCrypto, and vault files are interchangeable with the web widget.

## Web usage

```html
<link rel="stylesheet" href="passgate.css">
<script src="passgate-web.js"></script>

<div id="protected">
  <h1>Protected content</h1>
</div>

<script>
  PassGate.mount('#protected', {
    style: 'glass',
    level: 1,
    passcode: 'open-sesame',
    onUnlock: function (result) { console.log('Unlocked', result); }
  });
</script>
```

Helpers: `PassGate.hashSecret(secret, opts)`, `PassGate.verifySecret(secret, credential)`, `PassGate.seal(text, password)`, `PassGate.open(vault, password)`, `PassGate.issueToken(claims, secret, ttl)`, `PassGate.verifyToken(token, secret)`.

## RESTful API (Python and Go)

Both services expose the same endpoints and issue mutually compatible HMAC-SHA-256 session tokens (also accepted by the web widget and React Native `verifyToken`).

| Method | Endpoint | Description |
| --- | --- | --- |
| GET | `/api/health` | Service status |
| POST | `/api/hash` | Create a salted PBKDF2 or salted SHA-256 credential record |
| POST | `/api/verify` | Verify a password against `credential`, or a role key against `roles`; `issue_token: true` returns a signed session token |
| POST | `/api/token` | Validate a session token and return its claims |

```bash
# Python (FastAPI)
cd backends/python-fastapi
pip install -r requirements.txt
PASSGATE_TOKEN_SECRET=change-me uvicorn main:app --port 8000

# Go (zero dependencies)
cd backends/go-verify
PASSGATE_TOKEN_SECRET=change-me go run .     # listens on :8080

curl -X POST http://localhost:8000/api/verify \
  -H "Content-Type: application/json" \
  -d '{"secret":"correct horse","credential":{"algorithm":"pbkdf2","salt":"...","iterations":120000,"hash":"..."},"issue_token":true}'
```

Verification endpoints are rate-limited per IP (`PASSGATE_RATE_LIMIT`, default 10 per `PASSGATE_RATE_WINDOW` of 60 seconds).

## Project structure

- `packages/react-native/` — TypeScript `<PassGate>` component library: `src/PassGate.tsx`, `src/styles.ts`, `src/crypto.ts`, `src/types.ts`, `src/index.ts`, plus `app.json` and `package.json`.
- `web/` — `passgate-web.js` and `passgate.css` drop-in widget, `index.html` + `app.js` + `studio.css` live Studio, `manifest.webmanifest`, icons, ClayFolks Pro license gate, and `data/presets.json`.
- `backends/python-fastapi/` — Python FastAPI verification service.
- `backends/go-verify/` — Go verification microservice.
- `data/presets.json` — canonical JSON presets (copied to `web/data/presets.json`).
- `tests/` — Node test suite for crypto compatibility, presets, and license gating.

## Security notes

A client-side gate deters casual visitors; anyone who can read the page source can study it. For sensitive content use Level 4, which keeps the content encrypted until the right password derives the key, and verify credentials and issue session tokens on a server when you can. Serve pages over HTTPS so WebCrypto is available.

## License

MIT License — see [LICENSE](LICENSE) for details. Copyright (c) 2026 ClayFolks.
