// PassGate Kit - public TypeScript types for the React Native component.
// Made by Farbod Yekta.

import type { ReactNode } from 'react';
import type { StyleProp, ViewStyle } from 'react-native';

/** The five visual styles. `glass` and `pinpad` are free preview; the rest are Pro. */
export type PassGateStyle = 'glass' | 'pinpad' | 'terminal' | 'corporate' | 'curtain';

/** Security levels 1-4. Levels 1-2 are free preview; Levels 3-4 are Pro. */
export type PassGateLevel = 1 | 2 | 3 | 4;

/** A salted credential record produced by `hashSecret`. */
export interface Credential {
  algorithm: 'pbkdf2' | 'sha256';
  /** Hex-encoded random salt. */
  salt: string;
  /** Hex-encoded derived hash. */
  hash: string;
  /** PBKDF2 iteration count (pbkdf2 only). */
  iterations?: number;
}

/** Level 3: one role and the salted hash of its license key / password. */
export interface RoleCredential {
  role: string;
  credential: Credential;
}

/** Level 4: AES-256-GCM vault produced by `seal` (same JSON format as the web widget). */
export interface Vault {
  v: 1;
  alg: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  salt: string;
  iv: string;
  aad?: string;
  ciphertext: string;
}

/** Level 3: claims inside an HMAC-SHA-256 signed session token. */
export interface SessionClaims {
  role?: string;
  sub?: string;
  iat: number;
  exp: number;
  [key: string]: unknown;
}

/** Result delivered to `onUnlock`. */
export interface UnlockResult {
  level: PassGateLevel;
  role?: string;
  /** Level 3 session token (when `sessionSecret` is set). */
  token?: string;
  /** Expiry of the session token in milliseconds since epoch. */
  expiresAt?: number;
  /** True when the gate opened from a saved, still-valid session token. */
  restored?: boolean;
  biometric?: boolean;
  /** Level 4: the decrypted vault content. */
  plaintext?: string;
}

/** Minimal async storage contract (compatible with AsyncStorage). */
export interface PassGateStorage {
  getItem(key: string): Promise<string | null> | string | null;
  setItem(key: string, value: string): Promise<void> | void;
  removeItem(key: string): Promise<void> | void;
}

export interface PassGateProps {
  style?: PassGateStyle;
  level?: PassGateLevel;
  title?: string;
  subtitle?: string;
  placeholder?: string;
  buttonLabel?: string;
  /** Corporate style brand label. */
  brand?: string;
  /** Optional demo hint shown under the form. */
  hint?: string;

  /** Level 1: the expected passcode or PIN (or supply `verify`). */
  passcode?: string;
  /** PIN pad length (pinpad style). Default 4. */
  pinLength?: number;

  /** Level 2: salted hash record. */
  credential?: Credential;

  /** Level 3: role / license-key records. */
  roles?: RoleCredential[];
  /** Level 3: secret used to sign session tokens (prefer tokens issued by your server). */
  sessionSecret?: string;
  sessionMinutes?: number;
  /** Level 3: show the biometric button. Default true. */
  enableBiometrics?: boolean;
  /**
   * Level 3 biometric hook. Return true (or a role) when the platform biometric check
   * (Face ID, fingerprint, passkey) succeeds. Plug in expo-local-authentication or
   * react-native-biometrics here.
   */
  onBiometric?: () => Promise<boolean | string | { role?: string } | null | undefined>;

  /** Level 4: encrypted vault. */
  vault?: Vault;

  /** Custom verifier (for example a call to the Python or Go backend). */
  verify?: (secret: string) => Promise<boolean | string | { role?: string } | null | undefined> | boolean | string;

  /** Level 2+: failed attempts allowed before a cooldown. Default 5. */
  maxAttempts?: number;
  /** Level 2+: first cooldown in seconds; doubles after each lockout. Default 30. */
  cooldownSeconds?: number;

  /** Storage for attempt counters and session tokens. Defaults to in-memory. */
  storage?: PassGateStorage;
  /** Unique key so several gates keep separate counters. */
  storageKey?: string;

  /** Protected content, rendered after unlock. */
  children?: ReactNode;
  onUnlock?: (result: UnlockResult) => void;
  onLockout?: (info: { rounds: number; until: number }) => void;
  containerStyle?: StyleProp<ViewStyle>;
}
