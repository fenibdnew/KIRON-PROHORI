/**
 * @license
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 ARIFUZZAMAN (Kiron)
 *
 * 100% Zero-Server Digital Magic Certificate, Continuous Protection Streak,
 * Milestone Badges, Pure-JS Offline QR Encoder & Tamper-Proof WebCrypto Verifier.
 * Byte-for-byte wire compatible with KironProhori.Agent.Core.Certificates.DigitalMagicCertificateManager.
 */

export const DEFAULT_VERIFICATION_BASE_URL =
  'https://fenibdnew.github.io/KIRON-PROHORI/#verify';

const INTEGRITY_DOMAIN_SEED =
  'KIRON-PROHORI::DIGITAL-MAGIC-CERTIFICATE::INTEGRITY-V1::fenibdnew/KIRON-PROHORI';
const SIGNATURE_MESSAGE_PREFIX = 'KP-CERT-V1|';
const PIN_DERIVATION_SUFFIX = '|KP-CERT-PRIV-V1';
const PBKDF2_ITERATIONS = 100_000;
const SALT_BYTES = 16;
const NONCE_BYTES = 12;
const LEDGER_STORAGE_KEY = 'kp_protection_streak_ledger_v1';

export interface MilestoneBadgeMeta {
  id: string;
  requiredDays: number;
  title: string;
  tier: string;
}

export const MILESTONE_BADGES: readonly MilestoneBadgeMeta[] = [
  { id: 'day1', requiredDays: 1, title: 'Day 1 Initiated', tier: '1d' },
  { id: 'd7', requiredDays: 7, title: '7-Day Sentinel', tier: '7d' },
  { id: 'd30', requiredDays: 30, title: '30-Day Guardian', tier: '30d' },
  { id: 'd90', requiredDays: 90, title: '90-Day Shield Master', tier: '90d' },
  { id: 'y1', requiredDays: 365, title: '1-Year Cyber Legend', tier: '365d' },
] as const;

export interface ProtectionStreakBreakdown {
  years: number;
  months: number;
  weeks: number;
  days: number;
  totalDays: number;
  totalDailyCheckpoints: number;
  unlockedBadgeIds: string[];
  unlockedBadgeTitles: string[];
}

export interface CertificateOwnerProfileInput {
  fullName: string;
  mobileNumber: string;
  address: string;
  country: string;
  ownerPrivacyPin: string;
}

export interface EncryptedPrivateVault {
  s: string; // salt base64url
  n: string; // nonce base64url
  c: string; // ciphertext||tag base64url
}

export interface PrivateCertificateSecrets {
  m: string; // FullMobileNumber
  a: string; // FullAddress
  h: string; // FullMachineId
}

export interface CertificateQrPayload {
  v: number;
  n: string;
  co: string;
  lic: string;
  ins: string;
  mm: string;
  mh: string;
  sy: number;
  smo: number;
  sw: number;
  sd: number;
  td: number;
  cp: number;
  b: string[];
  pv: EncryptedPrivateVault;
}

export interface GeneratedDigitalCertificate {
  fullMachineId: string;
  maskedMachineId: string;
  freeLicenseId: string;
  firstInstallAtUtc: string;
  holderName: string;
  country: string;
  maskedMobile: string;
  streak: ProtectionStreakBreakdown;
  payloadBase64Url: string;
  integritySignatureBase64Url: string;
  verificationQrUrl: string;
  payload: CertificateQrPayload;
}

export interface CertificateVerificationResult {
  isValid: boolean;
  statusCode: 'VERIFIED_AUTHENTIC' | 'INVALID_TAMPERED_CERTIFICATE';
  message: string;
  payload: CertificateQrPayload | null;
  badgeTitles: string[];
}

export interface DailyCheckpointRecord {
  dateUtc: string;
  previousChainHash: string;
  entryHash: string;
}

interface PersistedWebLedger {
  machineId: string;
  firstInstallAtUtc: string;
  checkpoints: DailyCheckpointRecord[];
}

export interface QrMatrixResult {
  version: number;
  size: number;
  modules: boolean[][];
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function getSubtle(): SubtleCrypto {
  const g = globalThis as unknown as { crypto?: Crypto };
  if (!g.crypto || !g.crypto.subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this environment.');
  }
  return g.crypto.subtle;
}

function getRandomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(b64Url: string): Uint8Array {
  let s = b64Url.replace(/-/g, '+').replace(/_/g, '/');
  const mod = s.length % 4;
  if (mod === 2) s += '==';
  else if (mod === 3) s += '=';
  else if (mod !== 0) throw new Error('Invalid Base64Url length');
  const binary = atob(s);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toHexUpper(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

function toHexLower(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array> {
  const data = typeof input === 'string' ? textEncoder.encode(input) : input;
  const buf = await getSubtle().digest('SHA-256', data as BufferSource);
  return new Uint8Array(buf);
}

function constantTimeEquals(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function isValidOwnerPin(pin: string | null | undefined): boolean {
  if (!pin) return false;
  const trimmed = pin.trim();
  return /^\d{4,6}$/.test(trimmed);
}

export function maskMachineId(fullMachineId: string): string {
  const trimmed = (fullMachineId || '').trim();
  if (trimmed.length <= 11) return 'KP-MCH-****';
  return `${trimmed.slice(0, 11)}****`;
}

export function maskMobileNumber(rawMobile: string): string {
  const trimmed = (rawMobile || '').trim();
  if (!trimmed) return '***';
  const digits = trimmed.replace(/\D/g, '');
  if (digits.length < 6) return '***';
  const hasPlus = trimmed.startsWith('+');
  const lastThree = digits.slice(-3);
  if (digits.length >= 10) {
    const prefix = (hasPlus ? '+' : '') + digits.slice(0, 3);
    const carrier = digits.slice(3, 5);
    return `${prefix} ${carrier}***${lastThree}`;
  }
  return `${hasPlus ? '+' : ''}${digits.slice(0, 2)}***${lastThree}`;
}

export function calculateStreakAndBadges(
  continuousDays: number,
  dailyCheckpoints: number,
): ProtectionStreakBreakdown {
  const safeDays = Math.max(1, Math.floor(continuousDays));
  const safeCheckpoints = Math.max(1, Math.floor(dailyCheckpoints));
  const years = Math.floor(safeDays / 365);
  const remAfterYears = safeDays % 365;
  const months = Math.floor(remAfterYears / 30);
  const remAfterMonths = remAfterYears % 30;
  const weeks = Math.floor(remAfterMonths / 7);
  const days = remAfterMonths % 7;

  const unlocked = MILESTONE_BADGES.filter((b) => safeDays >= b.requiredDays);
  return {
    years,
    months,
    weeks,
    days,
    totalDays: safeDays,
    totalDailyCheckpoints: safeCheckpoints,
    unlockedBadgeIds: unlocked.map((b) => b.id),
    unlockedBadgeTitles: unlocked.map((b) => b.title),
  };
}

export function resolveBadgeTitles(badgeIds: readonly string[] | undefined): string[] {
  if (!Array.isArray(badgeIds)) return [];
  const titles: string[] = [];
  for (const id of badgeIds) {
    const match = MILESTONE_BADGES.find(
      (b) => b.id.toLowerCase() === String(id).toLowerCase(),
    );
    if (match) titles.push(match.title);
  }
  return titles;
}

export async function detectDeterministicMachineId(overrideSeed?: string): Promise<string> {
  let rawSeed: string;
  if (overrideSeed && overrideSeed.trim()) {
    rawSeed = overrideSeed.trim();
  } else {
    const nav = typeof navigator !== 'undefined' ? navigator : undefined;
    const scr = typeof screen !== 'undefined' ? screen : undefined;
    const platform = nav?.platform || 'Win32';
    const cores = nav?.hardwareConcurrency || 4;
    const lang = nav?.language || 'en-US';
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
    const res = scr ? `${scr.width}x${scr.height}` : '1920x1080';
    rawSeed = `KP-BROWSER-PREVIEW|${platform}|${cores}|${lang}|${tz}|${res}`;
  }
  const hash = await sha256Bytes(`KP-HW-ID-V1|${rawSeed}`);
  return `KP-MCH-${toHexUpper(hash).slice(0, 12)}`;
}

export async function computeDeterministicFreeLicenseId(
  fullMachineId: string,
  firstInstallIsoUtc: string,
): Promise<string> {
  const datePart = firstInstallIsoUtc.slice(0, 10);
  const hash = await sha256Bytes(`KP-FREE-LIC-V1|${fullMachineId}|${datePart}`);
  const hex8 = toHexUpper(hash).slice(0, 8);
  return `KP-FREE-${hex8.slice(0, 4)}-${hex8.slice(4, 8)}`;
}

async function computeCheckpointEntryHash(
  machineId: string,
  dateUtc: string,
  previousHash: string,
): Promise<string> {
  const hash = await sha256Bytes(`KP-CP-V1|${machineId}|${dateUtc}|${previousHash}`);
  return toHexLower(hash);
}

export async function verifyCheckpointChain(
  machineId: string,
  checkpoints: readonly DailyCheckpointRecord[],
): Promise<boolean> {
  let expectedPrev = 'GENESIS';
  for (const cp of checkpoints) {
    if (cp.previousChainHash !== expectedPrev) return false;
    const expectedHash = await computeCheckpointEntryHash(
      machineId,
      cp.dateUtc,
      expectedPrev,
    );
    if (cp.entryHash !== expectedHash) return false;
    expectedPrev = cp.entryHash;
  }
  return true;
}

export async function recordLocalDailyCheckpointAndGetStreak(options?: {
  simulatedStreakDays?: number;
  machineIdOverride?: string;
}): Promise<{
  firstInstallAtUtc: string;
  fullMachineId: string;
  freeLicenseId: string;
  streak: ProtectionStreakBreakdown;
  checkpointChainValid: boolean;
}> {
  const now = new Date();
  const todayUtc = now.toISOString().slice(0, 10);
  const fullMachineId = await detectDeterministicMachineId(options?.machineIdOverride);

  let ledger: PersistedWebLedger | null = null;
  try {
    const raw =
      typeof localStorage !== 'undefined' ? localStorage.getItem(LEDGER_STORAGE_KEY) : null;
    if (raw) {
      const parsed = JSON.parse(raw) as PersistedWebLedger;
      if (parsed && typeof parsed.machineId === 'string' && parsed.firstInstallAtUtc) {
        ledger = parsed;
      }
    }
  } catch {
    ledger = null;
  }

  if (!ledger) {
    ledger = {
      machineId: fullMachineId,
      firstInstallAtUtc: now.toISOString().replace(/\.\d{3}Z$/, 'Z'),
      checkpoints: [],
    };
  }

  const valid = await verifyCheckpointChain(ledger.machineId, ledger.checkpoints);
  if (!valid) {
    ledger.checkpoints = [];
  }

  if (!ledger.checkpoints.some((c) => c.dateUtc === todayUtc)) {
    const prevHash =
      ledger.checkpoints.length > 0
        ? ledger.checkpoints[ledger.checkpoints.length - 1].entryHash
        : 'GENESIS';
    const entryHash = await computeCheckpointEntryHash(
      ledger.machineId,
      todayUtc,
      prevHash,
    );
    ledger.checkpoints.push({
      dateUtc: todayUtc,
      previousChainHash: prevHash,
      entryHash,
    });
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(LEDGER_STORAGE_KEY, JSON.stringify(ledger));
      }
    } catch {
      // ignore storage quota failures
    }
  }

  const installMs = Date.parse(ledger.firstInstallAtUtc);
  const elapsedDays = Number.isFinite(installMs)
    ? Math.max(1, Math.floor((Date.now() - installMs) / 86_400_000) + 1)
    : 1;
  const effectiveDays = Math.max(
    elapsedDays,
    ledger.checkpoints.length,
    options?.simulatedStreakDays ? Math.max(1, Math.floor(options.simulatedStreakDays)) : 1,
  );
  const effectiveCheckpoints = Math.max(
    ledger.checkpoints.length,
    options?.simulatedStreakDays ? Math.max(1, Math.floor(options.simulatedStreakDays)) : 1,
  );
  const freeLicenseId = await computeDeterministicFreeLicenseId(
    ledger.machineId,
    ledger.firstInstallAtUtc,
  );
  const streak = calculateStreakAndBadges(effectiveDays, effectiveCheckpoints);
  const chainValid = await verifyCheckpointChain(ledger.machineId, ledger.checkpoints);

  return {
    firstInstallAtUtc: ledger.firstInstallAtUtc,
    fullMachineId: ledger.machineId,
    freeLicenseId,
    streak,
    checkpointChainValid: chainValid,
  };
}

async function deriveAesPinKey(
  ownerPin: string,
  salt: Uint8Array,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  const subtle = getSubtle();
  const baseKey = await subtle.importKey(
    'raw',
    textEncoder.encode(`${ownerPin.trim()}${PIN_DERIVATION_SUFFIX}`),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  );
}

export async function encryptPrivateVaultWithPin(
  secrets: PrivateCertificateSecrets,
  ownerPin: string,
): Promise<EncryptedPrivateVault> {
  if (!isValidOwnerPin(ownerPin)) {
    throw new Error('Owner Privacy PIN must be 4 to 6 numeric digits.');
  }
  const salt = getRandomBytes(SALT_BYTES);
  const nonce = getRandomBytes(NONCE_BYTES);
  const key = await deriveAesPinKey(ownerPin, salt, ['encrypt']);
  const plaintext = textEncoder.encode(JSON.stringify(secrets));
  const encryptedBuf = await getSubtle().encrypt(
    { name: 'AES-GCM', iv: nonce as BufferSource, tagLength: 128 },
    key,
    plaintext,
  );
  return {
    s: base64UrlEncode(salt),
    n: base64UrlEncode(nonce),
    c: base64UrlEncode(new Uint8Array(encryptedBuf)),
  };
}

export async function tryUnlockPrivateVaultWithPin(
  vault: EncryptedPrivateVault | null | undefined,
  ownerPin: string,
): Promise<PrivateCertificateSecrets | null> {
  if (!vault || !isValidOwnerPin(ownerPin)) return null;
  try {
    const salt = base64UrlDecode(vault.s);
    const nonce = base64UrlDecode(vault.n);
    const combined = base64UrlDecode(vault.c);
    if (salt.length !== SALT_BYTES || nonce.length !== NONCE_BYTES || combined.length <= 16) {
      return null;
    }
    const key = await deriveAesPinKey(ownerPin, salt, ['decrypt']);
    const decryptedBuf = await getSubtle().decrypt(
      { name: 'AES-GCM', iv: nonce as BufferSource, tagLength: 128 },
      key,
      combined as BufferSource,
    );
    const parsed = JSON.parse(
      textDecoder.decode(new Uint8Array(decryptedBuf)),
    ) as PrivateCertificateSecrets;
    if (
      !parsed ||
      typeof parsed.m !== 'string' ||
      typeof parsed.a !== 'string' ||
      typeof parsed.h !== 'string'
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export async function computeIntegritySignature(payloadBase64Url: string): Promise<string> {
  const subtle = getSubtle();
  const integrityKeyRaw = await sha256Bytes(INTEGRITY_DOMAIN_SEED);
  const hmacKey = await subtle.importKey(
    'raw',
    integrityKeyRaw as BufferSource,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const macBuf = await subtle.sign(
    'HMAC',
    hmacKey,
    textEncoder.encode(`${SIGNATURE_MESSAGE_PREFIX}${payloadBase64Url}`),
  );
  return base64UrlEncode(new Uint8Array(macBuf));
}

export async function generateSignedCertificate(
  input: CertificateOwnerProfileInput,
  options?: {
    verificationBaseUrl?: string;
    simulatedStreakDays?: number;
    machineIdOverride?: string;
  },
): Promise<GeneratedDigitalCertificate> {
  const fullName = input.fullName.trim();
  const mobile = input.mobileNumber.trim();
  const address = input.address.trim();
  const country = input.country.trim();
  const pin = input.ownerPrivacyPin.trim();

  if (!fullName || fullName.length > 80) {
    throw new Error('Full Name is required (1–80 characters).');
  }
  if (!mobile || mobile.length < 6 || mobile.length > 24) {
    throw new Error('Valid Mobile Number is required.');
  }
  if (!address || address.length > 140) {
    throw new Error('Address is required (1–140 characters).');
  }
  if (!country || country.length > 60) {
    throw new Error('Country is required (1–60 characters).');
  }
  if (!isValidOwnerPin(pin)) {
    throw new Error('Owner Privacy PIN must be 4 to 6 numeric digits.');
  }

  const state = await recordLocalDailyCheckpointAndGetStreak({
    simulatedStreakDays: options?.simulatedStreakDays,
    machineIdOverride: options?.machineIdOverride,
  });

  const maskedMobile = maskMobileNumber(mobile);
  const maskedMachine = maskMachineId(state.fullMachineId);
  const pv = await encryptPrivateVaultWithPin(
    { m: mobile, a: address, h: state.fullMachineId },
    pin,
  );

  const payload: CertificateQrPayload = {
    v: 1,
    n: fullName,
    co: country,
    lic: state.freeLicenseId,
    ins: state.firstInstallAtUtc,
    mm: maskedMobile,
    mh: maskedMachine,
    sy: state.streak.years,
    smo: state.streak.months,
    sw: state.streak.weeks,
    sd: state.streak.days,
    td: state.streak.totalDays,
    cp: state.streak.totalDailyCheckpoints,
    b: state.streak.unlockedBadgeIds,
    pv,
  };

  const payloadUtf8 = textEncoder.encode(JSON.stringify(payload));
  const payloadBase64Url = base64UrlEncode(payloadUtf8);
  const integritySignatureBase64Url = await computeIntegritySignature(payloadBase64Url);
  const baseUrl = options?.verificationBaseUrl || DEFAULT_VERIFICATION_BASE_URL;
  const verificationQrUrl = `${baseUrl}?p=${payloadBase64Url}&s=${integritySignatureBase64Url}`;

  return {
    fullMachineId: state.fullMachineId,
    maskedMachineId: maskedMachine,
    freeLicenseId: state.freeLicenseId,
    firstInstallAtUtc: state.firstInstallAtUtc,
    holderName: fullName,
    country,
    maskedMobile,
    streak: state.streak,
    payloadBase64Url,
    integritySignatureBase64Url,
    verificationQrUrl,
    payload,
  };
}

export async function verifyCertificateParameters(
  payloadBase64Url: string | null | undefined,
  signatureBase64Url: string | null | undefined,
): Promise<CertificateVerificationResult> {
  const p = (payloadBase64Url || '').trim();
  const s = (signatureBase64Url || '').trim();
  if (!p || !s || p.length > 8192 || s.length > 256 || !/^[A-Za-z0-9_-]+$/.test(p) || !/^[A-Za-z0-9_-]+$/.test(s)) {
    return {
      isValid: false,
      statusCode: 'INVALID_TAMPERED_CERTIFICATE',
      message: 'INVALID / TAMPERED CERTIFICATE — Missing or malformed verification parameters.',
      payload: null,
      badgeTitles: [],
    };
  }

  try {
    const expectedSig = await computeIntegritySignature(p);
    if (!constantTimeEquals(expectedSig, s)) {
      return {
        isValid: false,
        statusCode: 'INVALID_TAMPERED_CERTIFICATE',
        message: 'INVALID / TAMPERED CERTIFICATE — Cryptographic integrity signature mismatch.',
        payload: null,
        badgeTitles: [],
      };
    }

    const decodedBytes = base64UrlDecode(p);
    const parsed = JSON.parse(textDecoder.decode(decodedBytes)) as CertificateQrPayload;
    if (
      !parsed ||
      parsed.v !== 1 ||
      typeof parsed.lic !== 'string' ||
      !parsed.lic.trim() ||
      typeof parsed.n !== 'string' ||
      !parsed.pv
    ) {
      return {
        isValid: false,
        statusCode: 'INVALID_TAMPERED_CERTIFICATE',
        message: 'INVALID / TAMPERED CERTIFICATE — Certificate structure is invalid.',
        payload: null,
        badgeTitles: [],
      };
    }

    return {
      isValid: true,
      statusCode: 'VERIFIED_AUTHENTIC',
      message: 'VERIFIED AUTHENTIC — KIRON PROHORI Digital Protection Certificate.',
      payload: parsed,
      badgeTitles: resolveBadgeTitles(parsed.b),
    };
  } catch {
    return {
      isValid: false,
      statusCode: 'INVALID_TAMPERED_CERTIFICATE',
      message: 'INVALID / TAMPERED CERTIFICATE — Payload could not be verified.',
      payload: null,
      badgeTitles: [],
    };
  }
}

export function extractVerifyParamsFromUrlOrHash(
  input: string,
): { p: string; s: string } | null {
  if (!input || input.length > 10000) return null;
  const idx = input.indexOf('?');
  const query = idx >= 0 ? input.slice(idx + 1) : input;
  const params = new URLSearchParams(query);
  const p = params.get('p');
  const s = params.get('s');
  if (!p && !s) return null;
  return { p: p || '', s: s || '' };
}

// =============================================================================
// PURE-JS ISO/IEC 18004 QR CODE ENCODER (BYTE MODE, ECC LEVEL L, V1..V40)
// ZERO EXTERNAL API CALLS — 100% OFFLINE
// =============================================================================

const QR_TOTAL_CODEWORDS = [
  0, 26, 44, 70, 100, 134, 172, 196, 242, 292, 346, 404, 466, 532, 581, 655, 733, 815, 901, 991,
  1085, 1156, 1258, 1364, 1474, 1588, 1706, 1828, 1921, 2051, 2185, 2323, 2465, 2611, 2761, 2876,
  3034, 3196, 3362, 3532, 3706,
];

const QR_ECC_CODEWORDS_PER_BLOCK_L = [
  0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30,
  26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
];

const QR_NUM_BLOCKS_L = [
  0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14,
  15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
];

function getAlignmentPatternPositions(version: number): number[] {
  if (version === 1) return [];
  const numAlign = Math.floor(version / 7) + 2;
  const step =
    version === 32 ? 26 : Math.ceil((version * 4 + 4) / (numAlign * 2 - 2)) * 2;
  const result = new Array<number>(numAlign);
  result[0] = 6;
  for (let i = numAlign - 1, pos = version * 4 + 10; i >= 1; i--, pos -= step) {
    result[i] = pos;
  }
  return result;
}

function gfMul(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >> 7) * 0x11d);
    z ^= ((y >> i) & 1) * x;
  }
  return z & 0xff;
}

function rsComputeDivisor(degree: number): Uint8Array {
  const result = new Uint8Array(degree);
  result[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      result[j] = gfMul(result[j], root);
      if (j + 1 < degree) result[j] ^= result[j + 1];
    }
    root = gfMul(root, 0x02);
  }
  return result;
}

function rsComputeRemainder(data: Uint8Array, divisor: Uint8Array): Uint8Array {
  const result = new Uint8Array(divisor.length);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ result[0];
    for (let j = 0; j < result.length - 1; j++) {
      result[j] = result[j + 1];
    }
    result[result.length - 1] = 0;
    for (let j = 0; j < result.length; j++) {
      result[j] ^= gfMul(divisor[j], factor);
    }
  }
  return result;
}

function buildDataCodewords(data: Uint8Array, version: number, dataCapacityBytes: number): Uint8Array {
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(data.length, version <= 9 ? 8 : 16);
  for (let i = 0; i < data.length; i++) pushBits(data[i], 8);

  const capBits = dataCapacityBytes * 8;
  const term = Math.min(4, capBits - bits.length);
  for (let i = 0; i < term; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const result = new Uint8Array(dataCapacityBytes);
  let byteIdx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    result[byteIdx++] = b;
  }
  let padToggle = false;
  while (byteIdx < dataCapacityBytes) {
    result[byteIdx++] = padToggle ? 0x11 : 0xec;
    padToggle = !padToggle;
  }
  return result;
}

function addEccAndInterleave(data: Uint8Array, version: number): Uint8Array {
  const numBlocks = QR_NUM_BLOCKS_L[version];
  const blockEccLen = QR_ECC_CODEWORDS_PER_BLOCK_L[version];
  const rawCodewords = QR_TOTAL_CODEWORDS[version];
  const numShortBlocks = numBlocks - (rawCodewords % numBlocks);
  const shortBlockLen = Math.floor(rawCodewords / numBlocks);

  const blocks: Uint8Array[] = [];
  const rsDiv = rsComputeDivisor(blockEccLen);
  let offset = 0;
  for (let i = 0; i < numBlocks; i++) {
    const datLen = shortBlockLen - blockEccLen + (i < numShortBlocks ? 0 : 1);
    const dat = data.slice(offset, offset + datLen);
    offset += datLen;
    const ecc = rsComputeRemainder(dat, rsDiv);
    const block = new Uint8Array(shortBlockLen + 1);
    block.set(dat, 0);
    if (i < numShortBlocks) {
      block.set(ecc, datLen + 1);
    } else {
      block.set(ecc, datLen);
    }
    blocks.push(block);
  }

  const out: number[] = [];
  for (let i = 0; i < shortBlockLen + 1; i++) {
    for (let j = 0; j < blocks.length; j++) {
      if (i !== shortBlockLen - blockEccLen || j >= numShortBlocks) {
        out.push(blocks[j][i]);
      }
    }
  }
  return new Uint8Array(out);
}

export function encodeQrMatrix(text: string): QrMatrixResult {
  const data = textEncoder.encode(text);
  let version = -1;
  for (let v = 1; v <= 40; v++) {
    const dataCodewords = QR_TOTAL_CODEWORDS[v] - QR_ECC_CODEWORDS_PER_BLOCK_L[v] * QR_NUM_BLOCKS_L[v];
    const headerBits = 4 + (v <= 9 ? 8 : 16);
    if (headerBits + data.length * 8 <= dataCodewords * 8) {
      version = v;
      break;
    }
  }
  if (version === -1) {
    throw new Error('Payload exceeds QR Code capacity.');
  }

  const dataCodewords =
    QR_TOTAL_CODEWORDS[version] - QR_ECC_CODEWORDS_PER_BLOCK_L[version] * QR_NUM_BLOCKS_L[version];
  const padded = buildDataCodewords(data, version, dataCodewords);
  const allCodewords = addEccAndInterleave(padded, version);

  const size = version * 4 + 17;
  const modules: boolean[][] = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const isFunc: boolean[][] = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));

  const setFunc = (r: number, c: number, isDark: boolean) => {
    modules[r][c] = isDark;
    isFunc[r][c] = true;
  };

  // Timing patterns
  for (let i = 0; i < size; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Finder patterns
  const drawFinder = (cr: number, cc: number) => {
    for (let dr = -4; dr <= 4; dr++) {
      for (let dc = -4; dc <= 4; dc++) {
        const r = cr + dr;
        const c = cc + dc;
        if (r >= 0 && r < size && c >= 0 && c < size) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(r, c, dist !== 2 && dist !== 4);
        }
      }
    }
  };
  drawFinder(3, 3);
  drawFinder(3, size - 4);
  drawFinder(size - 4, 3);

  // Alignment patterns
  const alignPos = getAlignmentPatternPositions(version);
  for (let i = 0; i < alignPos.length; i++) {
    for (let j = 0; j < alignPos.length; j++) {
      if (
        (i === 0 && j === 0) ||
        (i === 0 && j === alignPos.length - 1) ||
        (i === alignPos.length - 1 && j === 0)
      ) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          setFunc(alignPos[i] + dr, alignPos[j] + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
        }
      }
    }
  }

  const drawFormatBits = (mask: number) => {
    const formatData = (1 << 3) | mask; // ECC L = 01
    let rem = formatData;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const bits = ((formatData << 10) | rem) ^ 0x5412;
    for (let i = 0; i <= 5; i++) setFunc(i, 8, ((bits >>> i) & 1) !== 0);
    setFunc(7, 8, ((bits >>> 6) & 1) !== 0);
    setFunc(8, 8, ((bits >>> 7) & 1) !== 0);
    setFunc(8, 7, ((bits >>> 8) & 1) !== 0);
    for (let i = 9; i < 15; i++) setFunc(8, 14 - i, ((bits >>> i) & 1) !== 0);
    for (let i = 0; i < 8; i++) setFunc(8, size - 1 - i, ((bits >>> i) & 1) !== 0);
    for (let i = 8; i < 15; i++) setFunc(size - 15 + i, 8, ((bits >>> i) & 1) !== 0);
    setFunc(size - 8, 8, true);
  };

  drawFormatBits(0);

  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const bits = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = ((bits >>> i) & 1) !== 0;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunc(b, a, bit);
      setFunc(a, b, bit);
    }
  }

  // Place codewords
  let bitIdx = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        if (!isFunc[y][x] && bitIdx < allCodewords.length * 8) {
          modules[y][x] = ((allCodewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) !== 0;
          bitIdx++;
        }
      }
    }
  }

  const applyMask = (mask: number) => {
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (isFunc[y][x]) continue;
        let invert = false;
        switch (mask) {
          case 0: invert = (x + y) % 2 === 0; break;
          case 1: invert = y % 2 === 0; break;
          case 2: invert = x % 3 === 0; break;
          case 3: invert = (x + y) % 3 === 0; break;
          case 4: invert = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; break;
          case 5: invert = ((x * y) % 2) + ((x * y) % 3) === 0; break;
          case 6: invert = (((x * y) % 2) + ((x * y) % 3)) % 2 === 0; break;
          case 7: invert = (((x + y) % 2) + ((x * y) % 3)) % 2 === 0; break;
        }
        if (invert) modules[y][x] = !modules[y][x];
      }
    }
  };

  const penaltyScore = (): number => {
    let score = 0;
    for (let y = 0; y < size; y++) {
      let runColor = modules[y][0];
      let runLen = 1;
      for (let x = 1; x < size; x++) {
        if (modules[y][x] === runColor) {
          runLen++;
          if (runLen === 5) score += 3;
          else if (runLen > 5) score += 1;
        } else {
          runColor = modules[y][x];
          runLen = 1;
        }
      }
    }
    for (let x = 0; x < size; x++) {
      let runColor = modules[0][x];
      let runLen = 1;
      for (let y = 1; y < size; y++) {
        if (modules[y][x] === runColor) {
          runLen++;
          if (runLen === 5) score += 3;
          else if (runLen > 5) score += 1;
        } else {
          runColor = modules[y][x];
          runLen = 1;
        }
      }
    }
    for (let y = 0; y < size - 1; y++) {
      for (let x = 0; x < size - 1; x++) {
        const c = modules[y][x];
        if (c === modules[y][x + 1] && c === modules[y + 1][x] && c === modules[y + 1][x + 1]) {
          score += 3;
        }
      }
    }
    let dark = 0;
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (modules[y][x]) dark++;
      }
    }
    const total = size * size;
    const k = Math.max(0, Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1);
    score += k * 10;
    return score;
  };

  let bestMask = 0;
  let minPenalty = Number.MAX_SAFE_INTEGER;
  for (let m = 0; m < 8; m++) {
    applyMask(m);
    drawFormatBits(m);
    const p = penaltyScore();
    if (p < minPenalty) {
      minPenalty = p;
      bestMask = m;
    }
    applyMask(m);
  }
  applyMask(bestMask);
  drawFormatBits(bestMask);

  return { version, size, modules };
}

export function drawQrToCanvas(
  canvas: HTMLCanvasElement,
  qr: QrMatrixResult,
  quietZone = 3,
): void {
  const totalModules = qr.size + quietZone * 2;
  const targetSize = canvas.width || 220;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  ctx.fillStyle = '#FFFFFF';
  ctx.fillRect(0, 0, targetSize, targetSize);

  const cell = targetSize / totalModules;
  ctx.fillStyle = '#0F172A';
  for (let r = 0; r < qr.size; r++) {
    for (let c = 0; c < qr.size; c++) {
      if (qr.modules[r][c]) {
        const x = Math.floor((c + quietZone) * cell);
        const y = Math.floor((r + quietZone) * cell);
        const w = Math.ceil((c + quietZone + 1) * cell) - x;
        const h = Math.ceil((r + quietZone + 1) * cell) - y;
        ctx.fillRect(x, y, w, h);
      }
    }
  }
}

export function exportCertificateCardToPngDataUrl(
  cert: GeneratedDigitalCertificate,
  qr: QrMatrixResult,
): string {
  const width = 1040;
  const height = 580;
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) return '';

  // Deep slate-emerald card background
  const grad = ctx.createLinearGradient(0, 0, width, height);
  grad.addColorStop(0, '#07111C');
  grad.addColorStop(1, '#0F1B2D');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, width, height);

  // Outer emerald frame
  ctx.strokeStyle = '#10B981';
  ctx.lineWidth = 5;
  ctx.strokeRect(14, 14, width - 28, height - 28);

  // Inner hairline frame
  ctx.strokeStyle = 'rgba(52, 211, 153, 0.25)';
  ctx.lineWidth = 1.5;
  ctx.strokeRect(28, 28, width - 56, height - 56);

  // KP Shield Emblem
  ctx.fillStyle = '#064E3B';
  ctx.fillRect(54, 52, 64, 64);
  ctx.strokeStyle = '#10B981';
  ctx.lineWidth = 2;
  ctx.strokeRect(54, 52, 64, 64);
  ctx.fillStyle = '#34D399';
  ctx.font = 'bold 28px "Plus Jakarta Sans", system-ui, sans-serif';
  ctx.fillText('KP', 67, 94);

  // Header
  ctx.fillStyle = '#34D399';
  ctx.font = '700 14px "Plus Jakarta Sans", system-ui, sans-serif';
  ctx.fillText('KIRON PROHORI · DIGITAL PROTECTION CERTIFICATE', 136, 72);

  ctx.fillStyle = '#F8FAFC';
  ctx.font = '800 30px "Plus Jakarta Sans", system-ui, sans-serif';
  ctx.fillText(cert.holderName, 136, 108);

  ctx.fillStyle = '#94A3B8';
  ctx.font = '500 15px "Plus Jakarta Sans", system-ui, sans-serif';
  ctx.fillText(`${cert.country}  ·  MIT Open Source  ·  100% Free Forever`, 136, 132);

  // Metadata Box
  ctx.fillStyle = 'rgba(15, 23, 42, 0.78)';
  ctx.fillRect(54, 162, 610, 178);
  ctx.strokeStyle = 'rgba(148, 163, 184, 0.22)';
  ctx.lineWidth = 1;
  ctx.strokeRect(54, 162, 610, 178);

  ctx.fillStyle = '#64748B';
  ctx.font = '700 12px monospace';
  ctx.fillText('AUTO FREE LICENSE ID', 74, 190);
  ctx.fillStyle = '#34D399';
  ctx.font = '700 22px monospace';
  ctx.fillText(cert.freeLicenseId, 74, 218);

  ctx.fillStyle = '#CBD5E1';
  ctx.font = '500 15px monospace';
  ctx.fillText(`Installed : ${cert.firstInstallAtUtc.replace('T', ' ').replace('Z', ' UTC')}`, 74, 254);
  ctx.fillText(`Machine   : ${cert.maskedMachineId}  (Full ID PIN-Locked)`, 74, 282);
  ctx.fillText(`Mobile    : ${cert.maskedMobile}  (Full Mobile PIN-Locked)`, 74, 310);

  // Streak & Badges Box
  ctx.fillStyle = 'rgba(15, 23, 42, 0.78)';
  ctx.fillRect(54, 360, 610, 146);
  ctx.strokeStyle = 'rgba(16, 185, 129, 0.35)';
  ctx.strokeRect(54, 360, 610, 146);

  ctx.fillStyle = '#64748B';
  ctx.font = '700 12px monospace';
  ctx.fillText('CONTINUOUS PROTECTION STREAK & MILESTONE BADGES', 74, 388);

  ctx.fillStyle = '#F8FAFC';
  ctx.font = '700 21px monospace';
  ctx.fillText(
    `${cert.streak.years}y · ${cert.streak.months}m · ${cert.streak.weeks}w · ${cert.streak.days}d   (${cert.streak.totalDailyCheckpoints} Daily Checkpoints)`,
    74,
    420,
  );

  // Badge tags
  let bx = 74;
  let by = 442;
  ctx.font = '600 13px "Plus Jakarta Sans", system-ui, sans-serif';
  for (const title of cert.streak.unlockedBadgeTitles) {
    const tw = ctx.measureText(title).width + 20;
    if (bx + tw > 646) {
      bx = 74;
      by += 32;
    }
    ctx.fillStyle = 'rgba(16, 185, 129, 0.16)';
    ctx.fillRect(bx, by, tw, 26);
    ctx.strokeStyle = 'rgba(52, 211, 153, 0.45)';
    ctx.strokeRect(bx, by, tw, 26);
    ctx.fillStyle = '#34D399';
    ctx.fillText(title, bx + 10, by + 17);
    bx += tw + 8;
  }

  // Right QR Panel
  const qrBoxX = 696;
  const qrBoxY = 162;
  const qrBoxSize = 290;
  ctx.fillStyle = '#FFFFFF';
  ctx.fillRect(qrBoxX, qrBoxY, qrBoxSize, qrBoxSize + 54);

  const quiet = 3;
  const totalModules = qr.size + quiet * 2;
  const drawArea = 262;
  const cell = drawArea / totalModules;
  const ox = qrBoxX + 14;
  const oy = qrBoxY + 14;
  ctx.fillStyle = '#0F172A';
  for (let r = 0; r < qr.size; r++) {
    for (let c = 0; c < qr.size; c++) {
      if (qr.modules[r][c]) {
        const x = Math.floor(ox + (c + quiet) * cell);
        const y = Math.floor(oy + (r + quiet) * cell);
        const w = Math.ceil(ox + (c + quiet + 1) * cell) - x;
        const h = Math.ceil(oy + (r + quiet + 1) * cell) - y;
        ctx.fillRect(x, y, w, h);
      }
    }
  }

  ctx.fillStyle = '#0F172A';
  ctx.font = '800 13px "Plus Jakarta Sans", system-ui, sans-serif';
  ctx.fillText('SCAN TAMPER-PROOF QR TO VERIFY', qrBoxX + 26, qrBoxY + 304);
  ctx.fillStyle = '#475569';
  ctx.font = '600 11px monospace';
  ctx.fillText('fenibdnew.github.io/KIRON-PROHORI/#verify', qrBoxX + 16, qrBoxY + 324);

  // Footer
  ctx.fillStyle = '#64748B';
  ctx.font = '500 12px monospace';
  ctx.fillText(
    'Zero-Server Cryptographic Integrity Signature · Private Fields Locked via AES-256-GCM Owner PIN',
    54,
    538,
  );

  return canvas.toDataURL('image/png');
}
