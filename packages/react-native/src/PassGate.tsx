// PassGate Kit - reusable <PassGate> password / PIN gate for React Native (iOS, Android) and React Native Web.
// Made by Farbod Yekta.

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Animated, Pressable, Text, TextInput, View } from 'react-native';
import { issueToken, open, safeEqual, verifySecret, verifyToken } from './crypto';
import { THEMES, styles } from './styles';
import type { PassGateProps, PassGateStorage, UnlockResult } from './types';

const memory = new Map<string, string>();
const memoryStorage: PassGateStorage = {
  getItem: (k) => (memory.has(k) ? (memory.get(k) as string) : null),
  setItem: (k, v) => { memory.set(k, v); },
  removeItem: (k) => { memory.delete(k); },
};

interface Attempts { fails: number; until: number; rounds: number }

const KEYS = ['1', '2', '3', '4', '5', '6', '7', '8', '9', 'C', '0', '⌫'];

export function PassGate(props: PassGateProps) {
  const {
    style = 'glass', level = 1, title, subtitle, placeholder = 'Passcode', buttonLabel = 'Unlock',
    brand = 'Secure Workspace', hint, passcode, pinLength = 4, credential, roles = [], sessionSecret,
    sessionMinutes = 30, enableBiometrics = true, onBiometric, vault, verify, maxAttempts = 5, cooldownSeconds = 30,
    storage = memoryStorage, storageKey, children, onUnlock, onLockout, containerStyle,
  } = props;

  const theme = THEMES[style] || THEMES.glass;
  const isPin = style === 'pinpad';
  const key = 'passgate_' + (storageKey || style + '_l' + level);
  const [unlocked, setUnlocked] = useState(false);
  const [value, setValue] = useState('');
  const [message, setMessage] = useState<{ text: string; kind?: 'err' | 'warn' }>({ text: '' });
  const [cooldown, setCooldown] = useState(0);
  const [busy, setBusy] = useState(false);
  const [plaintext, setPlaintext] = useState<string | null>(null);
  const [result, setResult] = useState<UnlockResult | null>(null);
  const shake = useRef(new Animated.Value(0)).current;
  const busyRef = useRef(false);

  const heading = title || (isPin && level === 1 ? 'Enter PIN' : level === 4 ? 'Encrypted vault' : level === 3 ? 'Team workspace' : 'Protected area');
  const sub = subtitle || 'Enter the passcode to continue.';

  const finish = useCallback((r: UnlockResult) => {
    setUnlocked(true);
    setResult(r);
    if (typeof r.plaintext === 'string') setPlaintext(r.plaintext);
    storage.removeItem(key + '_attempts');
    onUnlock && onUnlock(r);
  }, [key, onUnlock, storage]);

  // Level 3: restore a saved, unexpired session token.
  useEffect(() => {
    let alive = true;
    (async () => {
      if (level !== 3 || !sessionSecret) return;
      const tok = await storage.getItem(key + '_token');
      if (!tok || !alive) return;
      const v = verifyToken(tok, sessionSecret);
      if (v.ok && v.claims) finish({ level: 3, role: v.claims.role, token: tok, restored: true, expiresAt: v.claims.exp * 1000 });
      else await storage.removeItem(key + '_token');
    })();
    return () => { alive = false; };
  }, [level, sessionSecret, key, storage, finish]);

  const readAttempts = async (): Promise<Attempts> => {
    try { const raw = await storage.getItem(key + '_attempts'); return raw ? JSON.parse(raw) : { fails: 0, until: 0, rounds: 0 }; }
    catch { return { fails: 0, until: 0, rounds: 0 }; }
  };

  // Cooldown countdown (Level 2+).
  useEffect(() => {
    let timer: any;
    (async () => {
      if (level < 2) return;
      const a = await readAttempts();
      const tick = () => {
        const left = Math.max(0, Math.ceil((a.until - Date.now()) / 1000));
        setCooldown(left);
        if (left > 0) setMessage({ text: 'Too many attempts. Try again in ' + left + 's.', kind: 'warn' });
        else if (timer) clearInterval(timer);
      };
      if (a.until > Date.now()) { tick(); timer = setInterval(tick, 500); }
    })();
    return () => { if (timer) clearInterval(timer); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cooldown > 0, level]);

  const doShake = () => {
    shake.setValue(0);
    Animated.sequence([
      Animated.timing(shake, { toValue: 1, duration: 60, useNativeDriver: true }),
      Animated.timing(shake, { toValue: -1, duration: 60, useNativeDriver: true }),
      Animated.timing(shake, { toValue: 1, duration: 60, useNativeDriver: true }),
      Animated.timing(shake, { toValue: 0, duration: 60, useNativeDriver: true }),
    ]).start();
  };

  const registerFail = async () => {
    doShake();
    setValue('');
    if (level < 2) { setMessage({ text: 'Incorrect passcode. Please try again.', kind: 'err' }); return; }
    const a = await readAttempts();
    a.fails += 1;
    if (a.fails >= maxAttempts) {
      a.rounds += 1;
      a.until = Date.now() + cooldownSeconds * 1000 * Math.pow(2, a.rounds - 1);
      a.fails = 0;
      await storage.setItem(key + '_attempts', JSON.stringify(a));
      setCooldown(Math.ceil((a.until - Date.now()) / 1000));
      onLockout && onLockout({ rounds: a.rounds, until: a.until });
      return;
    }
    await storage.setItem(key + '_attempts', JSON.stringify(a));
    const left = maxAttempts - a.fails;
    setMessage({ text: 'Incorrect. ' + left + ' attempt' + (left === 1 ? '' : 's') + ' left before a cooldown.', kind: 'err' });
  };

  const submit = async (secret: string) => {
    if (busyRef.current || unlocked) return;
    if (cooldown > 0) return;
    if (!secret) { setMessage({ text: isPin ? 'Enter your PIN.' : 'Enter the passcode.', kind: 'warn' }); return; }
    busyRef.current = true;
    setBusy(true);
    try {
      if (level === 1) {
        const ok = verify ? await verify(secret) : safeEqual(secret, passcode != null ? passcode : '');
        if (ok) return finish({ level: 1 });
      } else if (level === 2) {
        const ok = verify ? await verify(secret) : await verifySecret(secret, credential);
        if (ok) return finish({ level: 2 });
      } else if (level === 3) {
        let role: string | null = null;
        if (verify) {
          const r = await verify(secret);
          if (r) role = typeof r === 'string' ? r : ((r as any).role || 'member');
        } else {
          for (const rc of roles) {
            if (await verifySecret(secret, rc.credential)) { role = rc.role; break; }
          }
        }
        if (role) {
          const r: UnlockResult = { level: 3, role };
          if (sessionSecret) {
            r.token = issueToken({ role, sub: storageKey || 'passgate' }, sessionSecret, sessionMinutes * 60);
            r.expiresAt = Date.now() + sessionMinutes * 60000;
            await storage.setItem(key + '_token', r.token);
          }
          return finish(r);
        }
      } else if (level === 4 && vault) {
        try {
          const pt = await open(vault, secret);
          return finish({ level: 4, plaintext: pt });
        } catch { /* wrong password or tampered vault */ }
      }
      await registerFail();
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  };

  const pressKey = (k: string) => {
    if (cooldown > 0) return;
    let next = value;
    if (k === 'C') next = '';
    else if (k === '⌫') next = value.slice(0, -1);
    else if (value.length < 12) next = value + k;
    setValue(next);
    if (next.length === pinLength && k !== 'C' && k !== '⌫') submit(next);
  };

  const biometric = async () => {
    if (!onBiometric) { setMessage({ text: 'Connect onBiometric to Face ID, fingerprint, or a passkey.', kind: 'warn' }); return; }
    const r = await onBiometric();
    if (r) finish({ level: 3, role: typeof r === 'string' ? r : ((r as any).role || 'biometric'), biometric: true });
    else setMessage({ text: 'Biometric check was not completed.', kind: 'warn' });
  };

  const translateX = shake.interpolate({ inputRange: [-1, 1], outputRange: [-8, 8] });
  const align = theme.align;
  const font = theme.fontFamily ? { fontFamily: theme.fontFamily } : null;
  const dots = useMemo(() => {
    const n = Math.max(pinLength, value.length);
    return Array.from({ length: n }, (_, i) => i < value.length);
  }, [pinLength, value]);

  if (unlocked) {
    return (
      <View style={[styles.content, containerStyle]}>
        {children}
        {plaintext != null && (
          <View style={styles.vault} accessibilityLabel="Decrypted vault content">
            <Text>{plaintext}</Text>
          </View>
        )}
        {result && result.role ? <Text style={styles.meta}>Role: {result.role}</Text> : null}
      </View>
    );
  }

  const disabled = cooldown > 0 || busy;

  return (
    <View style={[styles.root, containerStyle]}>
      <View style={[styles.overlay, { backgroundColor: theme.overlay }]} accessibilityViewIsModal>
        <Animated.View
          style={[
            styles.card,
            {
              backgroundColor: theme.card,
              borderColor: theme.cardBorder,
              borderRadius: theme.radius,
              alignItems: align === 'center' ? 'center' : 'stretch',
              transform: [{ translateX }],
              borderTopWidth: style === 'corporate' ? 4 : 1,
              borderTopColor: style === 'corporate' ? theme.accent : theme.cardBorder,
            },
          ]}
        >
          {style === 'terminal' && (
            <View style={styles.termBar}>
              <View style={[styles.termDot, { backgroundColor: '#ef4444' }]} />
              <View style={[styles.termDot, { backgroundColor: '#f59e0b' }]} />
              <View style={[styles.termDot, { backgroundColor: '#22c55e' }]} />
              <Text style={[{ color: '#86efac', fontSize: 12 }, font]}>vault://secure-shell</Text>
            </View>
          )}
          {style === 'corporate' && (
            <View style={styles.corpBrand}>
              <Text style={{ color: theme.iconText, fontWeight: '700' }}>🔒  {brand}</Text>
            </View>
          )}
          {style !== 'corporate' && (
            <View style={[styles.icon, { backgroundColor: theme.iconBg, borderRadius: style === 'pinpad' || style === 'curtain' ? 28 : 18 }]}>
              <Text style={[styles.iconText, { color: theme.iconText }]}>🔒</Text>
            </View>
          )}
          <Text style={[styles.title, { color: theme.text, textAlign: align === 'center' ? 'center' : 'left' }, font]} accessibilityRole="header">
            {style === 'terminal' ? '> ' + heading : heading}
          </Text>
          <Text style={[styles.subtitle, { color: theme.subtext, textAlign: align === 'center' ? 'center' : 'left' }, font]}>{sub}</Text>

          {isPin ? (
            <View style={{ width: '100%' }}>
              <View style={styles.dots} accessibilityLabel={value.length + ' of ' + pinLength + ' digits entered'}>
                {dots.map((on, i) => (
                  <View key={i} style={[styles.dot, { borderColor: '#94a3b8', backgroundColor: on ? theme.accent : 'transparent' }]} />
                ))}
              </View>
              <View style={styles.grid}>
                {KEYS.map((k) => (
                  <Pressable
                    key={k}
                    disabled={disabled}
                    onPress={() => pressKey(k)}
                    accessibilityRole="button"
                    accessibilityLabel={k === 'C' ? 'Clear' : k === '⌫' ? 'Delete' : k}
                    style={[styles.key, { backgroundColor: k === 'C' || k === '⌫' ? '#f1f5f9' : '#ffffff', borderColor: '#e2e8f0', opacity: disabled ? 0.5 : 1 }]}
                  >
                    <Text style={[styles.keyText, { color: '#0f172a' }]}>{k}</Text>
                  </Pressable>
                ))}
              </View>
              <Pressable disabled={disabled} onPress={() => submit(value)} style={[styles.button, { backgroundColor: theme.buttonBg }]} accessibilityRole="button">
                <Text style={[styles.buttonText, { color: theme.buttonText }]}>{buttonLabel}</Text>
              </Pressable>
            </View>
          ) : (
            <View style={{ width: '100%' }}>
              {style === 'corporate' && <Text style={[styles.label, { color: '#334155' }]}>{level === 3 ? 'License key or password' : 'Password'}</Text>}
              <TextInput
                value={value}
                onChangeText={setValue}
                editable={!disabled}
                secureTextEntry
                autoCapitalize="none"
                autoCorrect={false}
                placeholder={style === 'terminal' ? 'guest@vault:~$' : placeholder}
                placeholderTextColor={theme.subtext}
                onSubmitEditing={() => submit(value)}
                accessibilityLabel={placeholder}
                style={[styles.input, { backgroundColor: theme.inputBg, borderColor: theme.inputBorder, color: theme.inputText, textAlign: style === 'curtain' ? 'center' : 'left', borderRadius: style === 'curtain' ? 999 : style === 'terminal' ? 0 : 12 }, font]}
              />
              <Pressable disabled={disabled} onPress={() => submit(value)} style={[styles.button, { backgroundColor: theme.buttonBg, borderColor: style === 'terminal' ? theme.accent : 'transparent', borderRadius: style === 'curtain' ? 999 : style === 'terminal' ? 4 : 12, opacity: disabled ? 0.6 : 1 }]} accessibilityRole="button">
                <Text style={[styles.buttonText, { color: theme.buttonText }, font]}>{style === 'terminal' ? '[ ' + buttonLabel.toUpperCase() + ' ]' : buttonLabel}</Text>
              </Pressable>
            </View>
          )}

          <Text style={[styles.message, { color: message.kind === 'err' ? '#f87171' : message.kind === 'warn' ? '#fbbf24' : theme.subtext }, font]} accessibilityLiveRegion="polite">
            {message.text}
          </Text>
          {level === 3 && enableBiometrics && (
            <Pressable onPress={biometric} style={[styles.bio, { borderColor: theme.inputBorder }]} accessibilityRole="button">
              <Text style={[styles.bioText, { color: theme.text }]}>Use biometrics / passkey</Text>
            </Pressable>
          )}
          <Text style={[styles.meta, { color: theme.subtext }, font]}>Level {level}{hint ? '   ·   Demo hint: ' + hint : ''}</Text>
        </Animated.View>
      </View>
    </View>
  );
}

export default PassGate;
