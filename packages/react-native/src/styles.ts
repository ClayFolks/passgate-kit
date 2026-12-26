// PassGate Kit - React Native StyleSheet themes for the five visual styles.
// Made by Farbod Yekta.

import { Platform, StyleSheet } from 'react-native';
import type { PassGateStyle } from './types';

const mono = Platform.select({ ios: 'Menlo', android: 'monospace', default: 'ui-monospace, Menlo, Consolas, monospace' });

export interface GateTheme {
  overlay: string;
  card: string;
  cardBorder: string;
  text: string;
  subtext: string;
  inputBg: string;
  inputBorder: string;
  inputText: string;
  buttonBg: string;
  buttonText: string;
  iconBg: string;
  iconText: string;
  accent: string;
  radius: number;
  fontFamily?: string;
  align: 'center' | 'flex-start';
}

export const THEMES: Record<PassGateStyle, GateTheme> = {
  glass: {
    overlay: 'rgba(15, 23, 42, 0.72)', card: 'rgba(255, 255, 255, 0.12)', cardBorder: 'rgba(255, 255, 255, 0.24)',
    text: '#f8fafc', subtext: 'rgba(248, 250, 252, 0.78)', inputBg: 'rgba(255, 255, 255, 0.12)', inputBorder: 'rgba(255, 255, 255, 0.28)',
    inputText: '#ffffff', buttonBg: '#7c6cf6', buttonText: '#ffffff', iconBg: '#8b7cf8', iconText: '#ffffff', accent: '#c4b5fd',
    radius: 24, align: 'center',
  },
  pinpad: {
    overlay: '#f8fafc', card: '#f8fafc', cardBorder: 'transparent',
    text: '#0f172a', subtext: '#475569', inputBg: '#ffffff', inputBorder: '#e2e8f0',
    inputText: '#0f172a', buttonBg: '#0f172a', buttonText: '#ffffff', iconBg: '#e2e8f0', iconText: '#334155', accent: '#0f172a',
    radius: 18, align: 'center',
  },
  terminal: {
    overlay: '#020604', card: '#03120a', cardBorder: '#166534',
    text: '#4ade80', subtext: '#86efac', inputBg: '#03120a', inputBorder: '#166534',
    inputText: '#bbf7d0', buttonBg: 'transparent', buttonText: '#4ade80', iconBg: '#052e16', iconText: '#4ade80', accent: '#22c55e',
    radius: 10, align: 'flex-start', fontFamily: mono,
  },
  corporate: {
    overlay: '#e2e8f0', card: '#ffffff', cardBorder: '#e2e8f0',
    text: '#0f172a', subtext: '#475569', inputBg: '#ffffff', inputBorder: '#cbd5e1',
    inputText: '#0f172a', buttonBg: '#1d4ed8', buttonText: '#ffffff', iconBg: '#dbeafe', iconText: '#1e3a8a', accent: '#1d4ed8',
    radius: 14, align: 'flex-start',
  },
  curtain: {
    overlay: 'rgba(2, 6, 23, 0.55)', card: 'rgba(255, 255, 255, 0.14)', cardBorder: 'rgba(255, 255, 255, 0.30)',
    text: '#f8fafc', subtext: 'rgba(248, 250, 252, 0.8)', inputBg: 'rgba(255, 255, 255, 0.14)', inputBorder: 'rgba(255, 255, 255, 0.32)',
    inputText: '#ffffff', buttonBg: '#ffffff', buttonText: '#0f172a', iconBg: 'rgba(255, 255, 255, 0.16)', iconText: '#ffffff', accent: '#e0f2fe',
    radius: 28, align: 'center',
  },
};

export const styles = StyleSheet.create({
  root: { flex: 1 },
  overlay: { ...StyleSheet.absoluteFillObject, alignItems: 'center', justifyContent: 'center', padding: 18 },
  card: { width: '100%', maxWidth: 400, paddingHorizontal: 24, paddingVertical: 26, borderWidth: 1 },
  icon: { width: 56, height: 56, borderRadius: 18, alignItems: 'center', justifyContent: 'center', marginBottom: 12 },
  iconText: { fontSize: 26 },
  title: { fontSize: 22, fontWeight: '700', marginBottom: 6 },
  subtitle: { fontSize: 14, lineHeight: 20, marginBottom: 18 },
  label: { fontSize: 13, fontWeight: '600', marginBottom: 6 },
  input: { width: '100%', fontSize: 16, paddingHorizontal: 14, paddingVertical: 12, borderRadius: 12, borderWidth: 1 },
  button: { marginTop: 10, paddingVertical: 13, borderRadius: 12, alignItems: 'center', borderWidth: 1, borderColor: 'transparent' },
  buttonText: { fontSize: 15, fontWeight: '700' },
  message: { minHeight: 18, marginTop: 10, fontSize: 13, textAlign: 'center' },
  meta: { marginTop: 10, fontSize: 11.5, opacity: 0.75 },
  bio: { marginTop: 10, paddingVertical: 10, borderRadius: 10, borderWidth: 1, alignItems: 'center' },
  bioText: { fontSize: 13, fontWeight: '600' },
  dots: { flexDirection: 'row', justifyContent: 'center', marginBottom: 18 },
  dot: { width: 14, height: 14, borderRadius: 7, borderWidth: 2, marginHorizontal: 7 },
  grid: { flexDirection: 'row', flexWrap: 'wrap', justifyContent: 'space-between' },
  key: { width: '30%', aspectRatio: 1.35, borderRadius: 18, borderWidth: 1, alignItems: 'center', justifyContent: 'center', marginBottom: 12 },
  keyText: { fontSize: 22, fontWeight: '600' },
  termBar: { flexDirection: 'row', alignItems: 'center', marginHorizontal: -24, marginTop: -26, marginBottom: 14, paddingHorizontal: 12, paddingVertical: 8, backgroundColor: '#052e16' },
  termDot: { width: 10, height: 10, borderRadius: 5, marginRight: 6 },
  corpBrand: { flexDirection: 'row', alignItems: 'center', paddingBottom: 12, marginBottom: 16, borderBottomWidth: 1, borderBottomColor: '#e2e8f0' },
  content: { flex: 1 },
  vault: { margin: 16, padding: 12, borderRadius: 10, borderWidth: 1, borderStyle: 'dashed', borderColor: '#94a3b8' },
});
