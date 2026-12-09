/**
 * @license
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 ARIFUZZAMAN (Kiron)
 */

import React, { useEffect, useRef, useState } from 'react';
import {
  Award,
  Check,
  Copy,
  Download,
  KeyRound,
  Lock,
  QrCode,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  X,
} from 'lucide-react';
import {
  type CertificateVerificationResult,
  type GeneratedDigitalCertificate,
  MILESTONE_BADGES,
  type PrivateCertificateSecrets,
  drawQrToCanvas,
  encodeQrMatrix,
  exportCertificateCardToPngDataUrl,
  extractVerifyParamsFromUrlOrHash,
  generateSignedCertificate,
  recordLocalDailyCheckpointAndGetStreak,
  tryUnlockPrivateVaultWithPin,
  verifyCertificateParameters,
} from '../lib/digitalCertificate';

interface DigitalCertificateStudioProps {
  onOpenVerifyRoute: (verifyUrl: string) => void;
  onNotify?: (message: string) => void;
}

export const DigitalCertificateStudio: React.FC<DigitalCertificateStudioProps> = ({
  onOpenVerifyRoute,
  onNotify,
}) => {
  const [fullName, setFullName] = useState('');
  const [mobileNumber, setMobileNumber] = useState('');
  const [address, setAddress] = useState('');
  const [country, setCountry] = useState('Bangladesh');
  const [ownerPin, setOwnerPin] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [isGenerating, setIsGenerating] = useState(false);

  const [autoDetected, setAutoDetected] = useState<{
    machineId: string;
    licenseId: string;
    installedAt: string;
    streakLabel: string;
    checkpoints: number;
    chainValid: boolean;
  } | null>(null);

  const [certificate, setCertificate] = useState<GeneratedDigitalCertificate | null>(null);
  const qrCanvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    let active = true;
    recordLocalDailyCheckpointAndGetStreak()
      .then((state) => {
        if (!active) return;
        setAutoDetected({
          machineId: state.fullMachineId,
          licenseId: state.freeLicenseId,
          installedAt: state.firstInstallAtUtc.replace('T', ' ').replace('Z', ' UTC'),
          streakLabel: `${state.streak.years}y · ${state.streak.months}m · ${state.streak.weeks}w · ${state.streak.days}d`,
          checkpoints: state.streak.totalDailyCheckpoints,
          chainValid: state.checkpointChainValid,
        });
      })
      .catch(() => {
        // Non-blocking optional module
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!certificate || !qrCanvasRef.current) return;
    try {
      const matrix = encodeQrMatrix(certificate.verificationQrUrl);
      drawQrToCanvas(qrCanvasRef.current, matrix, 3);
    } catch {
      // ignore canvas errors
    }
  }, [certificate]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setIsGenerating(true);
    try {
      const cert = await generateSignedCertificate({
        fullName,
        mobileNumber,
        address,
        country,
        ownerPrivacyPin: ownerPin,
      });
      setCertificate(cert);
      setAutoDetected({
        machineId: cert.fullMachineId,
        licenseId: cert.freeLicenseId,
        installedAt: cert.firstInstallAtUtc.replace('T', ' ').replace('Z', ' UTC'),
        streakLabel: `${cert.streak.years}y · ${cert.streak.months}m · ${cert.streak.weeks}w · ${cert.streak.days}d`,
        checkpoints: cert.streak.totalDailyCheckpoints,
        chainValid: true,
      });
      onNotify?.(`Certificate ready · ${cert.freeLicenseId}`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to generate certificate.');
    } finally {
      setIsGenerating(false);
    }
  };

  const handleSavePng = () => {
    if (!certificate) return;
    const matrix = encodeQrMatrix(certificate.verificationQrUrl);
    const dataUrl = exportCertificateCardToPngDataUrl(certificate, matrix);
    if (!dataUrl) return;
    const a = document.createElement('a');
    a.href = dataUrl;
    a.download = `KIRON-PROHORI-Certificate-${certificate.freeLicenseId}.png`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    onNotify?.('Certificate PNG downloaded');
  };

  const handleCopyVerifyLink = async () => {
    if (!certificate) return;
    try {
      await navigator.clipboard.writeText(certificate.verificationQrUrl);
      onNotify?.('Tamper-proof #verify link copied');
    } catch {
      onNotify?.('Copy failed — use Verify button directly');
    }
  };

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0D1628] p-5 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 pb-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
            <Award className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <h4 className="text-sm font-bold text-slate-900 dark:text-white">
              Digital Magic Certificate &amp; Streak Badges
            </h4>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Optional · Zero-Server · AES-256-GCM Owner PIN Vault · Offline QR
            </p>
          </div>
        </div>
        {autoDetected && (
          <span className="font-mono tabular-nums text-[11px] text-emerald-700 dark:text-emerald-400">
            {autoDetected.licenseId} · {autoDetected.checkpoints}d checkpoint
          </span>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* LEFT: Optional Owner Profile Form */}
        <form onSubmit={handleGenerate} className="lg:col-span-5 space-y-3 text-xs">
          <div>
            <label
              htmlFor="kp-cert-fullname"
              className="block font-semibold text-slate-700 dark:text-slate-300 mb-1"
            >
              Full Name
            </label>
            <input
              id="kp-cert-fullname"
              type="text"
              required
              maxLength={80}
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              placeholder="e.g. Arifuzzaman Kiron"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="kp-cert-mobile"
                className="block font-semibold text-slate-700 dark:text-slate-300 mb-1"
              >
                Mobile Number
              </label>
              <input
                id="kp-cert-mobile"
                type="tel"
                required
                maxLength={24}
                value={mobileNumber}
                onChange={(e) => setMobileNumber(e.target.value)}
                placeholder="+880 1800000416"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 font-mono text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="kp-cert-country"
                className="block font-semibold text-slate-700 dark:text-slate-300 mb-1"
              >
                Country
              </label>
              <input
                id="kp-cert-country"
                type="text"
                required
                maxLength={60}
                value={country}
                onChange={(e) => setCountry(e.target.value)}
                placeholder="Bangladesh"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="kp-cert-address"
              className="block font-semibold text-slate-700 dark:text-slate-300 mb-1"
            >
              Address (Locked with AES-256-GCM Owner PIN)
            </label>
            <input
              id="kp-cert-address"
              type="text"
              required
              maxLength={140}
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder="House / Road / City"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="kp-cert-pin"
              className="block font-semibold text-slate-700 dark:text-slate-300 mb-1"
            >
              Secret Owner Privacy PIN (4–6 digits)
            </label>
            <input
              id="kp-cert-pin"
              type="password"
              inputMode="numeric"
              required
              minLength={4}
              maxLength={6}
              pattern="[0-9]{4,6}"
              value={ownerPin}
              onChange={(e) => setOwnerPin(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="4–6 digit PIN"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 font-mono tracking-widest text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {errorMsg && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-[11px] font-medium text-rose-700 dark:text-rose-300">
              {errorMsg}
            </div>
          )}

          <button
            type="submit"
            disabled={isGenerating}
            className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-60 transition-colors"
          >
            <QrCode className="h-4 w-4" aria-hidden="true" />
            <span>
              {isGenerating ? 'Encrypting & Signing...' : 'Detect & Generate Certificate'}
            </span>
          </button>

          {autoDetected && (
            <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 p-3 font-mono tabular-nums text-[11px] text-slate-700 dark:text-slate-300 space-y-1">
              <div>Machine ID : {autoDetected.machineId}</div>
              <div>License ID : {autoDetected.licenseId}</div>
              <div>Installed  : {autoDetected.installedAt}</div>
              <div>
                Streak     : {autoDetected.streakLabel} ({autoDetected.checkpoints} checkpoint
                {autoDetected.checkpoints === 1 ? '' : 's'})
              </div>
            </div>
          )}
        </form>

        {/* RIGHT: Sleek Digital Protection Certificate Card */}
        <div className="lg:col-span-7 space-y-3">
          <div className="rounded-xl border-2 border-emerald-500 bg-[#0B1320] p-5 text-slate-100 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border border-emerald-400/40 bg-emerald-500/15 font-extrabold text-emerald-300">
                  KP
                </div>
                <div className="min-w-0">
                  <div className="font-mono text-[10px] font-bold tracking-wider text-emerald-400">
                    KIRON PROHORI · DIGITAL PROTECTION CERTIFICATE
                  </div>
                  <div className="truncate text-lg font-bold text-white">
                    {certificate ? certificate.holderName : 'Protected Device Owner'}
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {certificate ? certificate.country : country || 'Bangladesh'} · Free Forever (MIT)
                  </div>
                </div>
              </div>
              <span className="inline-flex items-center gap-1 font-mono text-[10px] font-semibold text-emerald-300 shrink-0">
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                {certificate ? 'SIGNED' : 'READY'}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-12 gap-4 items-start">
              <div className="sm:col-span-8 space-y-3">
                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3 font-mono tabular-nums text-[11px] space-y-1">
                  <div className="text-[10px] font-bold text-slate-400">AUTO FREE LICENSE ID</div>
                  <div className="text-sm font-bold text-emerald-400">
                    {certificate
                      ? certificate.freeLicenseId
                      : autoDetected?.licenseId || 'KP-FREE-XXXX-XXXX'}
                  </div>
                  <div className="text-slate-300">
                    Installed:{' '}
                    {certificate
                      ? certificate.firstInstallAtUtc.replace('T', ' ').replace('Z', ' UTC')
                      : autoDetected?.installedAt || 'Auto-detecting...'}
                  </div>
                  <div className="text-slate-300">
                    Machine: {certificate ? certificate.maskedMachineId : 'KP-MCH-********'}
                  </div>
                  <div className="text-slate-300">
                    Mobile: {certificate ? certificate.maskedMobile : '+880 18***000'}
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] font-bold text-slate-400">
                      PROTECTION STREAK
                    </span>
                    <span className="font-mono tabular-nums text-[11px] font-bold text-white">
                      {certificate
                        ? `${certificate.streak.years}y · ${certificate.streak.months}m · ${certificate.streak.weeks}w · ${certificate.streak.days}d`
                        : autoDetected?.streakLabel || '0y · 0m · 0w · 1d'}
                    </span>
                  </div>
                  <div className="font-mono tabular-nums text-[11px] text-slate-400">
                    {certificate
                      ? certificate.streak.totalDailyCheckpoints
                      : autoDetected?.checkpoints || 1}{' '}
                    Daily Checkpoints Verified
                  </div>
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {MILESTONE_BADGES.map((badge) => {
                      const unlocked = certificate
                        ? certificate.streak.unlockedBadgeIds.includes(badge.id)
                        : badge.id === 'day1';
                      return (
                        <span
                          key={badge.id}
                          className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-semibold ${
                            unlocked
                              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                              : 'border-slate-700 bg-slate-800/60 text-slate-500'
                          }`}
                        >
                          {unlocked && <Check className="h-2.5 w-2.5" aria-hidden="true" />}
                          {badge.title}
                        </span>
                      );
                    })}
                  </div>
                </div>
              </div>

              <div className="sm:col-span-4 flex flex-col items-center rounded-lg bg-white p-2.5 text-slate-900">
                {certificate ? (
                  <canvas
                    ref={qrCanvasRef}
                    width={148}
                    height={148}
                    className="h-[136px] w-[136px]"
                    aria-label="Tamper-proof signed certificate QR code"
                  />
                ) : (
                  <div className="flex h-[136px] w-[136px] flex-col items-center justify-center border border-dashed border-slate-300 text-center text-[10px] font-medium text-slate-500 p-2">
                    <QrCode className="h-7 w-7 mb-1.5 text-slate-400" aria-hidden="true" />
                    <span>Offline QR appears here</span>
                  </div>
                )}
                <span className="mt-1.5 font-mono text-[9px] font-bold tracking-wider text-slate-900">
                  SCAN TO VERIFY
                </span>
              </div>
            </div>

            <div className="flex items-center justify-between gap-2 border-t border-slate-800 pt-2.5 text-[10px] text-slate-400">
              <span>Zero-Server Cryptographic Integrity Signature</span>
              <span className="inline-flex items-center gap-1 text-emerald-400">
                <Lock className="h-3 w-3" aria-hidden="true" />
                AES-256-GCM PIN Vault
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!certificate}
              onClick={handleSavePng}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-45 transition-colors"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Save Certificate (PNG)</span>
            </button>
            <button
              type="button"
              disabled={!certificate}
              onClick={handleCopyVerifyLink}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-45 transition-colors"
            >
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Copy Verify Link</span>
            </button>
            <button
              type="button"
              disabled={!certificate}
              onClick={() => certificate && onOpenVerifyRoute(certificate.verificationQrUrl)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs font-semibold text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-45 transition-colors"
            >
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Open #verify Verifier</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

interface DigitalCertificateVerifierModalProps {
  initialVerifyInput: string;
  onClose: () => void;
}

export const DigitalCertificateVerifierModal: React.FC<
  DigitalCertificateVerifierModalProps
> = ({ initialVerifyInput, onClose }) => {
  const [urlInput, setUrlInput] = useState(initialVerifyInput);
  const [result, setResult] = useState<CertificateVerificationResult | null>(null);
  const [pinInput, setPinInput] = useState('');
  const [pinFeedback, setPinFeedback] = useState<string | null>(null);
  const [unlockedSecrets, setUnlockedSecrets] =
    useState<PrivateCertificateSecrets | null>(null);

  const runVerification = async (raw: string) => {
    setUnlockedSecrets(null);
    setPinFeedback(null);
    setPinInput('');
    const pair = extractVerifyParamsFromUrlOrHash(raw);
    if (!pair) {
      setResult({
        isValid: false,
        statusCode: 'INVALID_TAMPERED_CERTIFICATE',
        message: 'INVALID / TAMPERED CERTIFICATE — Missing ?p=...&s=... parameters.',
        payload: null,
        badgeTitles: [],
      });
      return;
    }
    const res = await verifyCertificateParameters(pair.p, pair.s);
    setResult(res);
  };

  useEffect(() => {
    setUrlInput(initialVerifyInput);
    if (initialVerifyInput) {
      void runVerification(initialVerifyInput);
    }
  }, [initialVerifyInput]);

  const handleUnlockPin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!result?.payload?.pv) return;
    const secrets = await tryUnlockPrivateVaultWithPin(result.payload.pv, pinInput);
    if (!secrets) {
      setUnlockedSecrets(null);
      setPinFeedback('Incorrect Owner PIN — Private fields remain AES-256-GCM locked.');
      return;
    }
    setUnlockedSecrets(secrets);
    setPinFeedback('Unlocked locally in your browser (zero server calls).');
  };

  const handleSimulateTamperTest = () => {
    const pair = extractVerifyParamsFromUrlOrHash(urlInput);
    if (!pair || !pair.p) return;
    const flippedChar = pair.p[0] === 'A' ? 'B' : 'A';
    const tampered = `https://fenibdnew.github.io/KIRON-PROHORI/#verify?p=${flippedChar}${pair.p.slice(1)}&s=${pair.s}`;
    setUrlInput(tampered);
    void runVerification(tampered);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="KIRON PROHORI Public QR Certificate Verifier"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-sm overflow-y-auto"
    >
      <div className="w-full max-w-2xl rounded-2xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B1320] p-6 shadow-2xl space-y-5 my-auto">
        <div className="flex items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-5 w-5 text-emerald-500" aria-hidden="true" />
            <div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">
                KIRON PROHORI Public QR Certificate Verifier
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                100% Zero-Server Local Verification · #verify
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close verifier"
            className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runVerification(urlInput);
          }}
          className="flex flex-col sm:flex-row gap-2 text-xs"
        >
          <input
            type="text"
            aria-label="Verification URL"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="Paste https://fenibdnew.github.io/KIRON-PROHORI/#verify?p=...&s=..."
            className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 font-mono text-[11px] text-slate-800 dark:text-slate-200 focus:border-emerald-500 focus:outline-none"
          />
          <button
            type="submit"
            className="rounded-lg bg-emerald-600 px-4 py-2 font-semibold text-white hover:bg-emerald-500 transition-colors whitespace-nowrap"
          >
            Verify
          </button>
          {result?.isValid && (
            <button
              type="button"
              onClick={handleSimulateTamperTest}
              title="Alter 1 byte of the signed payload to prove tamper rejection"
              className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 font-semibold text-rose-600 dark:text-rose-400 hover:bg-rose-500/20 transition-colors whitespace-nowrap"
            >
              Test Tamper
            </button>
          )}
        </form>

        {result && !result.isValid && (
          <div className="rounded-xl border-2 border-rose-500 bg-rose-500/10 p-5 space-y-2">
            <div className="flex items-center gap-2 text-rose-600 dark:text-rose-400 font-bold text-sm">
              <ShieldAlert className="h-5 w-5 shrink-0" aria-hidden="true" />
              <span>INVALID / TAMPERED CERTIFICATE</span>
            </div>
            <p className="text-xs text-slate-700 dark:text-slate-300">{result.message}</p>
          </div>
        )}

        {result && result.isValid && result.payload && (
          <div className="space-y-4">
            <div className="rounded-xl border-2 border-emerald-500 bg-[#0B1320] p-5 text-slate-100 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="font-mono text-[10px] font-bold text-emerald-400">
                    VERIFIED AUTHENTIC · DIGITAL PROTECTION CERTIFICATE
                  </div>
                  <div className="text-lg font-bold text-white">{result.payload.n}</div>
                  <div className="text-xs text-slate-400">
                    {result.payload.co} · Free Forever (MIT)
                  </div>
                </div>
                <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 font-mono text-[11px] font-bold text-emerald-300">
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  AUTHENTIC
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 font-mono tabular-nums text-[11px]">
                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3 space-y-1">
                  <div className="text-[10px] text-slate-400">FREE LICENSE ID</div>
                  <div className="text-sm font-bold text-emerald-400">{result.payload.lic}</div>
                  <div className="text-slate-300">
                    Installed: {result.payload.ins.replace('T', ' ').replace('Z', ' UTC')}
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3 space-y-1">
                  <div className="text-[10px] text-slate-400">CONTINUOUS PROTECTION STREAK</div>
                  <div className="text-sm font-bold text-white">
                    {result.payload.sy}y · {result.payload.smo}m · {result.payload.sw}w ·{' '}
                    {result.payload.sd}d
                  </div>
                  <div className="text-slate-300">
                    {result.payload.cp} Daily Checkpoints ({result.payload.td} total days)
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3 space-y-1 sm:col-span-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-slate-300">
                    <span>Masked Mobile: {result.payload.mm}</span>
                    <span>Masked Machine: {result.payload.mh}</span>
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap gap-1.5">
                {result.badgeTitles.map((title) => (
                  <span
                    key={title}
                    className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-[11px] font-semibold text-emerald-300"
                  >
                    <Check className="h-3 w-3" aria-hidden="true" />
                    {title}
                  </span>
                ))}
              </div>
            </div>

            {/* Owner-Only AES-256-GCM Private Unlock Box */}
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#111C31] p-4 space-y-3 text-xs">
              <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                {unlockedSecrets ? (
                  <Unlock className="h-4 w-4 text-emerald-500" aria-hidden="true" />
                ) : (
                  <Lock className="h-4 w-4 text-amber-500" aria-hidden="true" />
                )}
                <span>Owner-Only Private Vault (AES-256-GCM Encrypted)</span>
              </div>

              <form onSubmit={handleUnlockPin} className="flex flex-wrap items-center gap-2">
                <div className="relative flex-1 min-w-[160px]">
                  <KeyRound
                    className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400"
                    aria-hidden="true"
                  />
                  <input
                    type="password"
                    inputMode="numeric"
                    maxLength={6}
                    value={pinInput}
                    onChange={(e) =>
                      setPinInput(e.target.value.replace(/\D/g, '').slice(0, 6))
                    }
                    placeholder="Enter 4–6 digit Owner PIN"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 pl-8 pr-3 py-2 font-mono tracking-widest text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  className="rounded-lg bg-emerald-600 px-4 py-2 font-semibold text-white hover:bg-emerald-500 transition-colors"
                >
                  Unlock Locally
                </button>
              </form>

              {pinFeedback && (
                <p
                  className={`text-[11px] font-medium ${
                    unlockedSecrets
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-rose-600 dark:text-rose-400'
                  }`}
                >
                  {pinFeedback}
                </p>
              )}

              {unlockedSecrets && (
                <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 font-mono text-[11px] text-slate-800 dark:text-slate-100 space-y-1">
                  <div>Full Mobile     : {unlockedSecrets.m}</div>
                  <div>Full Address    : {unlockedSecrets.a}</div>
                  <div>Full Machine ID : {unlockedSecrets.h}</div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
