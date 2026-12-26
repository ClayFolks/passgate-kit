// PassGate Kit - React Native + React Native Web entry point.
// Made by Farbod Yekta.

export { PassGate, PassGate as default } from './PassGate';
export { THEMES, styles as passGateStyles } from './styles';
export type { GateTheme } from './styles';
export {
  hashSecret,
  verifySecret,
  sha256Hex,
  seal,
  open,
  issueToken,
  verifyToken,
  safeEqual,
  pbkdf2,
  randomBytes,
} from './crypto';
export type {
  PassGateProps,
  PassGateStyle,
  PassGateLevel,
  PassGateStorage,
  Credential,
  RoleCredential,
  Vault,
  SessionClaims,
  UnlockResult,
} from './types';

/** Styles and levels included in the free preview tier. */
export const FREE_STYLES = ['glass', 'pinpad'] as const;
export const FREE_LEVELS = [1, 2] as const;
export const PRO_STYLES = ['terminal', 'corporate', 'curtain'] as const;
export const PRO_LEVELS = [3, 4] as const;
export const VERSION = '1.0.0';
