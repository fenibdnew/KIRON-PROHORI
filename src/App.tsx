/**
 * @license
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 ARIFUZZAMAN (Kiron)
 */

import React, { useEffect, useRef, useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  ScanSearch,
  Lock,
  Archive,
  Wrench,
  Download,
  Sun,
  Moon,
  Upload,
  Check,
  Trash2,
  RotateCcw,
  Usb,
  Globe,
  ClipboardCheck,
  Wifi,
  Camera,
  Cpu,
  FileWarning,
  ExternalLink,
  HardDrive,
} from 'lucide-react';

type DesktopTab = 'home' | 'scan' | 'protection' | 'quarantine' | 'tools';
type Language = 'en' | 'bn';

interface LocalFinding {
  id: string;
  fileName: string;
  path: string;
  sha256: string;
  threatName: string;
  engine: string;
  riskScore: number;
  verdict: 'Confirmed' | 'Suspicious';
  detectedAt: string;
}

interface VaultEntry {
  id: string;
  fileName: string;
  originalPath: string;
  threatName: string;
  verdict: string;
  quarantinedAt: string;
}

const EICAR_SHA256 =
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

const SAMPLE_HOSTS_DOMAINS = [
  'phishing-login-verify.kiron-test.invalid',
  'malware-payload-drop.kiron-test.invalid',
  'malvertising-redirect-chain.kiron-test.invalid',
  'c2-tracker-beacon.kiron-test.invalid',
  'fake-captcha-clickfix.kiron-test.invalid',
  'bkash-bonus-claim.kiron-test.invalid',
  'nagad-reward-verify.kiron-test.invalid',
];

const CLICKFIX_PATTERNS = [
  {
    category: 'CLICKFIX_POWERSHELL_DROPPER',
    score: 94,
    regex:
      /(powershell|pwsh)(\.exe)?\s+[^\r\n]*(-enc\b|-encodedcommand\b|-w\s+hidden\b|-windowstyle\s+hidden\b|iex\s*\(|invoke-expression\b|irm\s+http|downloadstring\s*\()/i,
    reason:
      'Hidden or encoded PowerShell payload commonly delivered via fake CAPTCHA ClickFix prompts.',
  },
  {
    category: 'CLICKFIX_MSHTA_PAYLOAD',
    score: 92,
    regex: /mshta(\.exe)?\s+[^\r\n]*(https?:\/\/|javascript:|vbscript:|\.hta\b)/i,
    reason: 'MSHTA remote script execution detected in clipboard.',
  },
  {
    category: 'CLICKFIX_LOLBIN_DOWNLOADER',
    score: 86,
    regex:
      /(cmd(\.exe)?\s+\/c\s+[^\r\n]*(curl\b|certutil\b|bitsadmin\b|powershell\b|mshta\b))|(certutil(\.exe)?\s+[^\r\n]*-urlcache\b)/i,
    reason: 'Windows LOLBin downloader detected in clipboard.',
  },
];

async function computeSha256Hex(buffer: ArrayBuffer): Promise<string> {
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(hashBuffer);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function computeShannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const counts = new Int32Array(256);
  for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / bytes.length;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 100) / 100;
}

function hasRiskyDoubleExtension(name: string): boolean {
  return /\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|zip|rar)\.(exe|scr|bat|cmd|vbs|vbe|js|jse|ps1|hta|com|pif|lnk)$/i.test(
    name.trim()
  );
}

export default function App() {
  const [darkMode, setDarkMode] = useState(true);
  const [lang, setLang] = useState<Language>('en');
  const [activeTab, setActiveTab] = useState<DesktopTab>('home');

  // Interactive 5-Tab Desktop Preview State
  const [fileGuardOn, setFileGuardOn] = useState(true);
  const [usbGuardOn, setUsbGuardOn] = useState(true);
  const [webGuardOn, setWebGuardOn] = useState(true);
  const [ransomShieldOn, setRansomShieldOn] = useState(true);
  const [autoNeutralizeOn, setAutoNeutralizeOn] = useState(true);
  const [hostsBlockerOn, setHostsBlockerOn] = useState(true);
  const [gamingSilentOn, setGamingSilentOn] = useState(false);

  const [scanStatus, setScanStatus] = useState<'idle' | 'scanning' | 'complete'>('idle');
  const [scanMessage, setScanMessage] = useState(
    'Drop any file here or run a local browser-side SHA-256 + YARA rule inspection.'
  );
  const [findings, setFindings] = useState<LocalFinding[]>([]);
  const [vault, setVault] = useState<VaultEntry[]>([]);
  const [clickFixInput, setClickFixInput] = useState('');
  const [clickFixResult, setClickFixResult] = useState<{
    suspicious: boolean;
    category: string;
    score: number;
    reason: string;
  } | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [darkMode]);

  const activeShieldCount = [
    fileGuardOn,
    usbGuardOn,
    webGuardOn,
    ransomShieldOn,
  ].filter(Boolean).length;

  const protectionScore = Math.max(
    15,
    100 - (4 - activeShieldCount) * 12 - findings.length * 18
  );

  const shieldVisualState: 'protected' | 'attention' | 'threat' =
    findings.length > 0
      ? 'threat'
      : activeShieldCount < 4
        ? 'attention'
        : 'protected';

  const inspectFileLocally = async (file: File) => {
    setScanStatus('scanning');
    setActiveTab('scan');
    setScanMessage(`Computing SHA-256 & YARA static rules for ${file.name}...`);

    const arrayBuffer = await file.arrayBuffer();
    const sha256 = await computeSha256Hex(arrayBuffer);
    const sliceBytes = new Uint8Array(
      arrayBuffer.slice(0, Math.min(arrayBuffer.byteLength, 262144))
    );
    const entropy = computeShannonEntropy(sliceBytes);
    const textView = new TextDecoder('latin1').decode(sliceBytes);

    let detected: LocalFinding | null = null;
    if (sha256 === EICAR_SHA256) {
      detected = {
        id: `KP-${Date.now().toString(36).toUpperCase()}`,
        fileName: file.name,
        path: `Local File · ${file.name} (${file.size.toLocaleString()} bytes)`,
        sha256,
        threatName: 'EICAR-Standard-Antivirus-Test-File',
        engine: 'SHA-256 Streaming Hash Engine',
        riskScore: 100,
        verdict: 'Confirmed',
        detectedAt: new Date().toLocaleTimeString(),
      };
    } else if (hasRiskyDoubleExtension(file.name)) {
      detected = {
        id: `KP-${Date.now().toString(36).toUpperCase()}`,
        fileName: file.name,
        path: `Local File · ${file.name}`,
        sha256,
        threatName: 'Heuristic.DoubleExtensionMasquerade',
        engine: 'Download & Filename Heuristic Guard',
        riskScore: 88,
        verdict: 'Suspicious',
        detectedAt: new Date().toLocaleTimeString(),
      };
    } else if (
      /powershell.*(-enc|-encodedcommand|-w\s+hidden)|mshta\s+http|certutil.*-urlcache/i.test(
        textView
      )
    ) {
      detected = {
        id: `KP-${Date.now().toString(36).toUpperCase()}`,
        fileName: file.name,
        path: `Local File · ${file.name}`,
        sha256,
        threatName: 'YaraRule.Script.ObfuscatedLolBinDropper',
        engine: 'Built-In YARA-Style Rule Engine',
        riskScore: 89,
        verdict: 'Suspicious',
        detectedAt: new Date().toLocaleTimeString(),
      };
    } else if (
      sliceBytes.length >= 2 &&
      sliceBytes[0] === 0x4d &&
      sliceBytes[1] === 0x5a &&
      entropy >= 6.85 &&
      /VirtualAllocEx|WriteProcessMemory|CreateRemoteThread/i.test(textView)
    ) {
      detected = {
        id: `KP-${Date.now().toString(36).toUpperCase()}`,
        fileName: file.name,
        path: `Local File · ${file.name}`,
        sha256,
        threatName: 'YaraRule.PE.PackedProcessInjection',
        engine: 'YARA PE Entropy & Import Inspector',
        riskScore: 93,
        verdict: 'Suspicious',
        detectedAt: new Date().toLocaleTimeString(),
      };
    }

    if (detected) {
      if (autoNeutralizeOn && detected.verdict === 'Confirmed') {
        setVault((prev) => [
          {
            id: detected!.id,
            fileName: detected!.fileName,
            originalPath: detected!.path,
            threatName: detected!.threatName,
            verdict: 'Auto-Neutralized (.kpq)',
            quarantinedAt: detected!.detectedAt,
          },
          ...prev,
        ]);
        setScanMessage(
          `Auto-Neutralized confirmed detection '${detected.threatName}' into Quarantine Vault.`
        );
      } else {
        setFindings((prev) => [detected!, ...prev]);
        setScanMessage(
          `Detection found in ${file.name}: ${detected.threatName} (Entropy ${entropy}/8.00).`
        );
      }
    } else {
      setScanMessage(
        `Clean — ${file.name} passed local SHA-256 (${sha256.slice(0, 16)}...) & YARA static rules (Entropy ${entropy}/8.00).`
      );
    }
    setScanStatus('complete');
  };

  const runEicarSelfTest = async () => {
    const eicar =
      'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' +
      'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
    const testFile = new File([eicar], 'eicar-standard-test.txt', {
      type: 'text/plain',
    });
    await inspectFileLocally(testFile);
  };

  const quarantineFinding = (finding: LocalFinding) => {
    setFindings((prev) => prev.filter((f) => f.id !== finding.id));
    setVault((prev) => [
      {
        id: finding.id,
        fileName: finding.fileName,
        originalPath: finding.path,
        threatName: finding.threatName,
        verdict: `${finding.verdict} (${finding.riskScore}/100)`,
        quarantinedAt: new Date().toLocaleTimeString(),
      },
      ...prev,
    ]);
  };

  const ignoreFinding = (id: string) => {
    setFindings((prev) => prev.filter((f) => f.id !== id));
  };

  const restoreVaultItem = (id: string) => {
    setVault((prev) => prev.filter((v) => v.id !== id));
    setScanMessage('Item restored from Quarantine Vault preview.');
  };

  const deleteVaultItem = (id: string) => {
    setVault((prev) => prev.filter((v) => v.id !== id));
    setScanMessage('Item permanently deleted from Quarantine Vault preview.');
  };

  const checkClickFixClipboard = (input: string) => {
    const trimmed = input.trim();
    if (!trimmed) {
      setClickFixResult({
        suspicious: false,
        category: 'CLEAN',
        score: 0,
        reason: 'Paste any command or text to test ClickFix detection.',
      });
      return;
    }
    for (const rule of CLICKFIX_PATTERNS) {
      if (rule.regex.test(trimmed)) {
        setClickFixResult({
          suspicious: true,
          category: rule.category,
          score: rule.score,
          reason: rule.reason,
        });
        return;
      }
    }
    setClickFixResult({
      suspicious: false,
      category: 'CLEAN',
      score: 0,
      reason: 'No ClickFix or paste-jacking command patterns detected.',
    });
  };

  const t = {
    heroTitle:
      lang === 'bn'
        ? 'উইন্ডোজের জন্য আধুনিক, বিনামূল্যে এবং শূন্য-টেলিমেট্রি অ্যান্টিভাইরাস স্যুট'
        : 'Modern Windows Antivirus & Internet Security — 100% Free Forever',
    heroSub:
      lang === 'bn'
        ? 'কোনো বিজ্ঞাপন নেই, কোনো সাইন-আপ নেই, কোনো API কী নেই। মাল্টি-লেয়ার SHA-256 + YARA স্ক্যানার, USB অটো-হিল ও ভ্যাকসিন, র‍্যানসমওয়্যার ক্যানারি শিল্ড এবং হোস্টস ফিশিং ব্লকার।'
        : 'Zero ads, zero sign-up, zero API keys, and zero telemetry by default. Built in .NET 8 and WPF for Windows 10 & 11 (x64 & x86) with safe Microsoft Defender coexistence.',
    downloadCta:
      lang === 'bn' ? 'ডাউনলোড v2.0.0 (Windows)' : 'Download v2.0.0 for Windows',
    tabs: [
      { id: 'home' as DesktopTab, label: lang === 'bn' ? '১. হোম' : '1. Home', icon: ShieldCheck },
      { id: 'scan' as DesktopTab, label: lang === 'bn' ? '২. স্ক্যান সেন্টার' : '2. Scan Center', icon: ScanSearch },
      { id: 'protection' as DesktopTab, label: lang === 'bn' ? '৩. সক্রিয় সুরক্ষা' : '3. Active Protection', icon: Lock },
      { id: 'quarantine' as DesktopTab, label: lang === 'bn' ? '৪. কোয়ারেন্টাইন' : '4. Quarantine Vault', icon: Archive },
      { id: 'tools' as DesktopTab, label: lang === 'bn' ? '৫. প্রাইভেসি ও টুলস' : '5. Privacy & Tools', icon: Wrench },
    ],
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-[#0B1120] dark:text-slate-100 transition-colors duration-200">
      {/* Strict 3-Zone Top Navigation Bar */}
      <header className="sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800/90 bg-white/90 dark:bg-[#0B1120]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-8 px-6 py-3.5">
          <a
            href="#top"
            className="flex items-center gap-2.5 text-base font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap shrink-0"
          >
            <img
              src="/assets/kp-logo-64.png"
              alt="KIRON PROHORI shield logo"
              referrerPolicy="no-referrer"
              className="h-7 w-7 object-contain"
            />
            <span>KIRON PROHORI</span>
          </a>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-600 dark:text-slate-300">
            <a href="#preview" className="hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0">
              Desktop Preview
            </a>
            <a href="#modules" className="hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0">
              Protection Modules
            </a>
            <a href="#download" className="hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0">
              Releases &amp; SHA-256
            </a>
            <a href="#license" className="hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0">
              MIT License
            </a>
          </nav>

          <a
            href="https://github.com/fenibdnew/KIRON-PROHORI/releases/latest"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Download v2.0.0</span>
          </a>
        </div>
      </header>

      <main id="top" className="mx-auto max-w-6xl px-6 pb-24 pt-12">
        {/* Hero Proposition */}
        <section className="mx-auto max-w-3xl text-center">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Version 2.0.0 · Windows 10 &amp; 11 (x64 &amp; x86) · MIT Open Source · $0 Forever · Zero Telemetry
          </p>
          <h1 className="mt-4 font-display text-4xl font-bold tracking-tight text-slate-900 dark:text-white sm:text-5xl leading-[1.12]">
            {t.heroTitle}
          </h1>
          <p className="mx-auto mt-5 max-w-2xl text-base leading-relaxed text-slate-600 dark:text-slate-300">
            {t.heroSub}
          </p>
          <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
            <a
              href="https://github.com/fenibdnew/KIRON-PROHORI/releases/latest"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-6 py-3 text-sm font-semibold text-white hover:bg-emerald-500 transition-colors"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              <span>{t.downloadCta}</span>
            </a>
            <a
              href="https://github.com/fenibdnew/KIRON-PROHORI"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-5 py-3 text-sm font-medium text-slate-800 dark:text-slate-200 hover:border-emerald-500 transition-colors"
            >
              <span>Inspect Source on GitHub</span>
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          </div>
        </section>

        {/* Interactive 5-Tab Windows Desktop Interface Preview */}
        <section id="preview" className="mt-14">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
                Interactive 5-Tab Desktop Suite Preview
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Try the exact WPF interface layout — drop a local file to compute real SHA-256 and YARA heuristics right in your browser.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setLang((prev) => (prev === 'en' ? 'bn' : 'en'))}
                className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-emerald-500 transition-colors whitespace-nowrap"
              >
                {lang === 'en' ? 'বাংলা' : 'English'}
              </button>
              <button
                type="button"
                onClick={() => setDarkMode((prev) => !prev)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-emerald-500 transition-colors whitespace-nowrap"
              >
                {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
                <span>{darkMode ? 'Light Glass' : 'Obsidian Dark'}</span>
              </button>
            </div>
          </div>

          <div className="overflow-hidden rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] shadow-sm">
            {/* Desktop Window Titlebar */}
            <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 bg-slate-100/80 dark:bg-[#080D1A] px-5 py-3">
              <div className="flex items-center gap-2.5">
                <img
                  src="/assets/kp-logo-64.png"
                  alt="KP shield"
                  referrerPolicy="no-referrer"
                  className="h-5 w-5 object-contain"
                />
                <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  KIRON PROHORI v2.0.0 — Windows Antivirus &amp; Internet Security
                </span>
              </div>
              <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                Protection Score: {protectionScore}/100 · {gamingSilentOn ? 'Silent Eco ON' : 'Eco Guard Active'}
              </span>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-[230px_1fr]">
              {/* Left 5-Tab Rail */}
              <aside className="border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B1220] p-4 flex flex-col justify-between gap-6">
                <nav aria-label="Antivirus suite tabs" className="flex flex-row lg:flex-col gap-1.5 overflow-x-auto">
                  {t.tabs.map((tab) => {
                    const Icon = tab.icon;
                    const active = activeTab === tab.id;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        onClick={() => setActiveTab(tab.id)}
                        className={`flex items-center gap-2.5 rounded-lg px-3 py-2.5 text-left text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                          active
                            ? 'bg-emerald-600 text-white'
                            : 'text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800'
                        }`}
                      >
                        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                        <span>{tab.label}</span>
                        {tab.id === 'quarantine' && vault.length > 0 && (
                          <span className="ml-auto font-mono text-[11px] opacity-90">
                            {vault.length}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </nav>

                <div className="hidden lg:block border-t border-slate-200 dark:border-slate-800 pt-4 text-xs text-slate-500 dark:text-slate-400 space-y-1">
                  <div className="font-semibold text-slate-800 dark:text-slate-200">
                    Microsoft Defender
                  </div>
                  <div>Coexisting safely in User-Mode</div>
                  <div className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                    RAM Footprint ~42 MB
                  </div>
                </div>
              </aside>

              {/* Right Active Tab Viewport */}
              <div className="p-6 lg:p-8 min-h-[470px]">
                {/* TAB 1: HOME */}
                {activeTab === 'home' && (
                  <div className="space-y-6">
                    <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 border-b border-slate-200 dark:border-slate-800 pb-6">
                      <div className="flex items-center gap-5">
                        <div
                          className={`flex h-20 w-20 shrink-0 items-center justify-center rounded-2xl border transition-colors ${
                            shieldVisualState === 'threat'
                              ? 'border-red-500/40 bg-red-500/10 text-red-600 dark:text-red-400'
                              : shieldVisualState === 'attention'
                                ? 'border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400'
                                : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                          }`}
                        >
                          {shieldVisualState === 'threat' ? (
                            <ShieldAlert className="h-10 w-10" aria-hidden="true" />
                          ) : (
                            <ShieldCheck className="h-10 w-10" aria-hidden="true" />
                          )}
                        </div>
                        <div>
                          <div className="text-xs font-semibold tracking-wide text-emerald-700 dark:text-emerald-400">
                            {shieldVisualState === 'threat'
                              ? `Threat Detected (${findings.length} pending)`
                              : shieldVisualState === 'attention'
                                ? `Attention Needed (${4 - activeShieldCount} shield paused)`
                                : `Protected · Score ${protectionScore}/100`}
                          </div>
                          <h3 className="mt-1 text-2xl font-bold text-slate-900 dark:text-white">
                            {shieldVisualState === 'threat'
                              ? 'Action required on detected file'
                              : shieldVisualState === 'attention'
                                ? 'Enable paused shields for full coverage'
                                : 'Your Windows PC is protected'}
                          </h3>
                          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                            Multi-layer SHA-256 + YARA rules, Canary Ransomware Trap, USB Auto-Heal, and MV3 Web Guard.
                          </p>
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={runEicarSelfTest}
                        className="inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-600 px-6 py-3 text-sm font-semibold text-white hover:bg-emerald-500 transition-colors whitespace-nowrap shrink-0"
                      >
                        <ScanSearch className="h-4 w-4" aria-hidden="true" />
                        <span>Smart Scan</span>
                      </button>
                    </div>

                    {/* Drag & Drop File Scanner Zone */}
                    <div
                      onDragOver={(e) => {
                        e.preventDefault();
                        setDragOver(true);
                      }}
                      onDragLeave={() => setDragOver(false)}
                      onDrop={(e) => {
                        e.preventDefault();
                        setDragOver(false);
                        const dropped = e.dataTransfer.files?.[0];
                        if (dropped) void inspectFileLocally(dropped);
                      }}
                      className={`rounded-xl border border-dashed p-5 transition-colors ${
                        dragOver
                          ? 'border-emerald-500 bg-emerald-500/10'
                          : 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1220]'
                      }`}
                    >
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                        <div className="flex items-center gap-3">
                          <Upload className="h-5 w-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                          <div>
                            <div className="text-sm font-semibold text-slate-900 dark:text-white">
                              Drag &amp; Drop File to Scan Locally
                            </div>
                            <div className="text-xs text-slate-600 dark:text-slate-400">
                              Computes SHA-256, Shannon entropy, double-extension, and LOLBin rules 100% locally in your browser (zero upload).
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <input
                            ref={fileInputRef}
                            type="file"
                            className="hidden"
                            onChange={(e) => {
                              const picked = e.target.files?.[0];
                              if (picked) void inspectFileLocally(picked);
                            }}
                          />
                          <button
                            type="button"
                            onClick={() => fileInputRef.current?.click()}
                            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-800 dark:text-slate-200 hover:border-emerald-500 transition-colors"
                          >
                            Choose File
                          </button>
                        </div>
                      </div>
                    </div>

                    {/* 4 Instant Real-Time Shield Toggle Cards */}
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                      {[
                        {
                          label: 'File Guard',
                          desc: 'Downloads, Temp & Startup',
                          on: fileGuardOn,
                          toggle: () => setFileGuardOn((v) => !v),
                        },
                        {
                          label: 'USB Guard',
                          desc: 'Auto-Heal & USB Vaccine',
                          on: usbGuardOn,
                          toggle: () => setUsbGuardOn((v) => !v),
                        },
                        {
                          label: 'Web & Phishing',
                          desc: 'MV3 + Hosts Sinkhole',
                          on: webGuardOn,
                          toggle: () => setWebGuardOn((v) => !v),
                        },
                        {
                          label: 'Ransomware Shield',
                          desc: 'Canary Decoy Traps',
                          on: ransomShieldOn,
                          toggle: () => setRansomShieldOn((v) => !v),
                        },
                      ].map((shield) => (
                        <button
                          key={shield.label}
                          type="button"
                          onClick={shield.toggle}
                          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111C31] p-4 text-left hover:border-emerald-500/60 transition-colors"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-sm font-semibold text-slate-900 dark:text-white">
                              {shield.label}
                            </span>
                            <span
                              className={`font-mono text-xs font-semibold ${
                                shield.on
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-amber-600 dark:text-amber-400'
                              }`}
                            >
                              {shield.on ? 'ON' : 'OFF'}
                            </span>
                          </div>
                          <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">
                            {shield.desc}
                          </p>
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {/* TAB 2: SCAN CENTER */}
                {activeTab === 'scan' && (
                  <div className="space-y-6">
                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-4">
                      <div>
                        <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                          Scan Center
                        </h3>
                        <p className="text-xs text-slate-600 dark:text-slate-400">
                          Quick Scan, Full System Scan, Custom File/Folder Scan, and USB Drive Deep Scan.
                        </p>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={runEicarSelfTest}
                          className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 transition-colors"
                        >
                          Run EICAR Self-Test
                        </button>
                        <button
                          type="button"
                          onClick={() => fileInputRef.current?.click()}
                          className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-800 dark:text-slate-200 hover:border-emerald-500 transition-colors"
                        >
                          Scan Custom File
                        </button>
                      </div>
                    </div>

                    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1220] p-4">
                      <div className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                        Scanner Output · Status: {scanStatus.toUpperCase()}
                      </div>
                      <p className="mt-1 font-mono text-xs text-slate-800 dark:text-slate-200">
                        {scanMessage}
                      </p>
                    </div>

                    <div>
                      <h4 className="text-sm font-semibold text-slate-900 dark:text-white mb-3">
                        Live Threat Feed ({findings.length})
                      </h4>
                      {findings.length === 0 ? (
                        <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-6 text-center text-sm text-slate-500 dark:text-slate-400">
                          No unquarantined threats. Toggle Auto-Neutralize OFF in Tab 3 and run the EICAR Self-Test to inspect manual Quarantine / Ignore actions.
                        </div>
                      ) : (
                        <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-xl border border-slate-200 dark:border-slate-800">
                          {findings.map((f) => (
                            <div
                              key={f.id}
                              className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-4"
                            >
                              <div className="space-y-1">
                                <div className="text-sm font-semibold text-red-600 dark:text-red-400">
                                  {f.threatName} · Risk {f.riskScore}/100
                                </div>
                                <div className="font-mono text-xs text-slate-600 dark:text-slate-400">
                                  {f.path} · {f.engine}
                                </div>
                              </div>
                              <div className="flex items-center gap-2 shrink-0">
                                <button
                                  type="button"
                                  onClick={() => quarantineFinding(f)}
                                  className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
                                >
                                  Quarantine
                                </button>
                                <button
                                  type="button"
                                  onClick={() => ignoreFinding(f.id)}
                                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300"
                                >
                                  Ignore
                                </button>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* TAB 3: ACTIVE PROTECTION & INTERNET SECURITY */}
                {activeTab === 'protection' && (
                  <div className="space-y-6">
                    <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
                      <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                        Active Protection &amp; Internet Security
                      </h3>
                      <p className="text-xs text-slate-600 dark:text-slate-400">
                        User-Mode Windows controls: Auto-Neutralize, USB Vaccine, Ransomware Canary, Hosts Blocker, Firewall Companion, and ClickFix Clipboard Guard.
                      </p>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                      <button
                        type="button"
                        onClick={() => setAutoNeutralizeOn((v) => !v)}
                        className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 text-left hover:border-emerald-500 transition-colors"
                      >
                        <div className="flex items-center justify-between text-xs font-semibold">
                          <span>Auto-Neutralize Mode</span>
                          <span className={autoNeutralizeOn ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-500'}>
                            {autoNeutralizeOn ? 'ON' : 'MANUAL'}
                          </span>
                        </div>
                        <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">
                          Auto-quarantines confirmed malware, EICAR &amp; USB worms. Authenticode-signed OS binaries are strictly protected.
                        </p>
                      </button>

                      <button
                        type="button"
                        onClick={() => setHostsBlockerOn((v) => !v)}
                        className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 text-left hover:border-emerald-500 transition-colors"
                      >
                        <div className="flex items-center justify-between text-xs font-semibold">
                          <span>Windows Hosts Blocker</span>
                          <span className={hostsBlockerOn ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500'}>
                            {hostsBlockerOn ? `${SAMPLE_HOSTS_DOMAINS.length} BLOCKED` : 'RESTORED'}
                          </span>
                        </div>
                        <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">
                          Reversible 0.0.0.0 sinkhole with automatic hosts.kiron_backup and 1-click restore.
                        </p>
                      </button>

                      <button
                        type="button"
                        onClick={() => setGamingSilentOn((v) => !v)}
                        className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 text-left hover:border-emerald-500 transition-colors"
                      >
                        <div className="flex items-center justify-between text-xs font-semibold">
                          <span>Gaming / Silent Eco</span>
                          <span className={gamingSilentOn ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500'}>
                            {gamingSilentOn ? 'SILENT ON' : 'AUTO'}
                          </span>
                        </div>
                        <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">
                          Detects fullscreen apps/games, defers non-critical popups, and caps CPU impact.
                        </p>
                      </button>
                    </div>

                    {/* Interactive Clipboard & ClickFix Attack Tester */}
                    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1220] p-4 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                          <ClipboardCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                          <span>Clipboard &amp; ClickFix Attack Guard (Interactive Test)</span>
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            const sample =
                              'powershell.exe -w hidden -enc SQBFAFgAIAAoAGkAcgBtACAAaAB0AHQAcAA6AC8ALwBlAHYAaQBsACkA';
                            setClickFixInput(sample);
                            checkClickFixClipboard(sample);
                          }}
                          className="text-xs font-medium text-emerald-600 dark:text-emerald-400 hover:underline"
                        >
                          Load sample ClickFix payload
                        </button>
                      </div>
                      <div className="flex flex-col sm:flex-row gap-2">
                        <input
                          type="text"
                          value={clickFixInput}
                          onChange={(e) => setClickFixInput(e.target.value)}
                          placeholder="Paste a suspicious Win+R / PowerShell / mshta command to test ClickFix detection..."
                          className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
                        />
                        <button
                          type="button"
                          onClick={() => checkClickFixClipboard(clickFixInput)}
                          className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 whitespace-nowrap"
                        >
                          Inspect Text
                        </button>
                      </div>
                      {clickFixResult && (
                        <div
                          className={`text-xs font-mono ${
                            clickFixResult.suspicious
                              ? 'text-red-600 dark:text-red-400'
                              : 'text-emerald-700 dark:text-emerald-400'
                          }`}
                        >
                          [{clickFixResult.category} · Risk {clickFixResult.score}/100] {clickFixResult.reason}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* TAB 4: QUARANTINE VAULT */}
                {activeTab === 'quarantine' && (
                  <div className="space-y-5">
                    <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
                      <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                        Encrypted Quarantine Vault (.kpq)
                      </h3>
                      <p className="text-xs text-slate-600 dark:text-slate-400">
                        Quarantine-first isolation using AES-256 / DPAPI metadata encryption. Restore false positives or permanently delete after confirmation.
                      </p>
                    </div>

                    {vault.length === 0 ? (
                      <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-8 text-center">
                        <p className="text-sm text-slate-600 dark:text-slate-400">
                          Quarantine Vault is currently empty.
                        </p>
                        <button
                          type="button"
                          onClick={runEicarSelfTest}
                          className="mt-4 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
                        >
                          Run EICAR Self-Test to Quarantine Sample
                        </button>
                      </div>
                    ) : (
                      <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-xl border border-slate-200 dark:border-slate-800">
                        {vault.map((item) => (
                          <div
                            key={item.id}
                            className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-4"
                          >
                            <div className="space-y-1">
                              <div className="text-sm font-semibold text-slate-900 dark:text-white">
                                {item.fileName} — {item.threatName}
                              </div>
                              <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
                                {item.originalPath} · {item.verdict} · {item.quarantinedAt}
                              </div>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              <button
                                type="button"
                                onClick={() => restoreVaultItem(item.id)}
                                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 hover:border-emerald-500"
                              >
                                <RotateCcw className="h-3.5 w-3.5" />
                                <span>Restore</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => deleteVaultItem(item.id)}
                                className="inline-flex items-center gap-1 rounded-lg border border-red-300 dark:border-red-900 px-3 py-1.5 text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-500/10"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                                <span>Delete</span>
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 5: PRIVACY & SYSTEM TOOLS */}
                {activeTab === 'tools' && (
                  <div className="space-y-5">
                    <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
                      <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                        Privacy &amp; System Security Tools
                      </h3>
                      <p className="text-xs text-slate-600 dark:text-slate-400">
                        Native Windows 10/11 User-Mode utilities included inside the desktop agent.
                      </p>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      {[
                        {
                          icon: Cpu,
                          title: 'Live Process & Startup/Registry Cleaner',
                          detail:
                            'Detects unsigned %TEMP%/%APPDATA% executables, Office/Browser -> PowerShell parent-child chains, and audits HKCU/HKLM Run keys & Scheduled Tasks with JSON backups.',
                        },
                        {
                          icon: Camera,
                          title: 'Live Webcam & Microphone Privacy Monitor',
                          detail:
                            'Reads Windows CapabilityAccessManager ConsentStore (LastUsedTimeStop == 0) to flag applications actively accessing your camera or microphone right now.',
                        },
                        {
                          icon: Wifi,
                          title: 'Home Wi-Fi & Router Security Auditor',
                          detail:
                            'Detects default gateway, enumerates LAN devices via ARP table, and checks risky exposed ports (FTP 21, Telnet 23, SMB 445, RDP 3389).',
                        },
                        {
                          icon: FileWarning,
                          title: 'System Hardening & 3-Pass DoD Shredder',
                          detail:
                            'Audits hidden file extensions, AutoRun, Defender coexistence, and UAC — plus 3-pass DoD 5220.22-M (0x00 / 0xFF / CSPRNG) permanent file shredding.',
                        },
                      ].map((tool) => {
                        const Icon = tool.icon;
                        return (
                          <div
                            key={tool.title}
                            className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 space-y-2"
                          >
                            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                              <Icon className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                              <span>{tool.title}</span>
                            </div>
                            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                              {tool.detail}
                            </p>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>

        {/* Core Protection Architecture (Asymmetric Bento) */}
        <section id="modules" className="mt-20">
          <div className="max-w-2xl">
            <h2 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white sm:text-3xl">
              Real Windows User-Mode Engineering
            </h2>
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
              Every module executes verifiable .NET 8 and Win32 APIs while safely coexisting with Microsoft Defender and Windows Firewall.
            </p>
          </div>

          <div className="mt-8 grid grid-cols-1 md:grid-cols-3 gap-5">
            <div className="md:col-span-2 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] p-6">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                <ScanSearch className="h-4 w-4" />
                <span>01. Multi-Layer SHA-256 &amp; YARA-Style Detection Engine</span>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Combines 64 KB incremental SHA-256 hashing with built-in byte/regex rules covering packed high-entropy PE binaries with process-injection imports (VirtualAllocEx, WriteProcessMemory, CreateRemoteThread), obfuscated PowerShell/MSHTA/CertUtil droppers, infostealer clusters, and zero-account RSA-2048/SHA-256 GitHub threat definition updates with automatic rollback.
              </p>
            </div>

            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] p-6">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                <Usb className="h-4 w-4" />
                <span>02. USB Auto-Heal &amp; Vaccine</span>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Detects USB insertion automatically, quarantines shortcut worms and malicious autorun.inf scripts, unhides user folders, and creates a read-only autorun.inf guard folder.
              </p>
            </div>

            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] p-6">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                <Globe className="h-4 w-4" />
                <span>03. Web, Hosts &amp; Firewall Companion</span>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Chrome/Edge MV3 anti-phishing &amp; double-extension (.pdf.exe / .jpg.scr) download blocker paired with a reversible Windows hosts sinkhole and live process-to-TCP firewall blocker.
              </p>
            </div>

            <div className="md:col-span-2 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] p-6">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                <HardDrive className="h-4 w-4" />
                <span>04. Authenticode OS Safety &amp; Canary Ransomware Shield</span>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Verifies WinVerifyTrust Authenticode signatures and protected Windows directories (C:\Windows\System32, Microsoft Defender) before allowing termination or quarantine, while monitoring hidden read-verified canary decoys across Desktop, Documents, and Pictures.
              </p>
            </div>
          </div>
        </section>

        {/* Direct GitHub Release Packages & SHA-256 Verification */}
        <section
          id="download"
          className="mt-20 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] p-8"
        >
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-6">
            <div>
              <h2 className="font-display text-2xl font-bold text-slate-900 dark:text-white">
                Download KIRON PROHORI v2.0.0
              </h2>
              <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
                Built via GitHub Actions on Windows (.NET 8.0 self-contained) with cryptographic SHA256SUMS.txt manifests.
              </p>
            </div>
            <a
              href="https://github.com/fenibdnew/KIRON-PROHORI/releases/latest"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-5 py-3 text-sm font-semibold text-white hover:bg-emerald-500 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-4 w-4" />
              <span>GitHub Releases (v2.0.0)</span>
            </a>
          </div>

          <div className="mt-6 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 border-t border-slate-200 dark:border-slate-800 pt-6 text-xs">
            {[
              { name: 'KIRON-PROHORI-Setup-x64.exe', meta: 'Windows 10/11 x64 Installer + Uninstaller' },
              { name: 'KIRON-PROHORI-Portable-win-x64.zip', meta: 'Self-contained x64 Portable Archive' },
              { name: 'KIRON-PROHORI-Portable-win-x86.zip', meta: 'Windows 10 32-bit Portable Archive' },
              { name: 'KIRON-PROHORI-Browser-Extension-MV3.zip', meta: 'Chrome & Edge Manifest V3 Shield' },
            ].map((pkg) => (
              <div key={pkg.name} className="space-y-1">
                <div className="flex items-center gap-1.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                  <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  <span className="truncate">{pkg.name}</span>
                </div>
                <p className="text-slate-500 dark:text-slate-400">{pkg.meta}</p>
              </div>
            ))}
          </div>
        </section>

        {/* MIT License & Quiet Footer */}
        <footer
          id="license"
          className="mt-20 border-t border-slate-200 dark:border-slate-800 pt-8 flex flex-col sm:flex-row sm:items-center justify-between gap-4 text-xs text-slate-500 dark:text-slate-400"
        >
          <div>
            <span className="font-semibold text-slate-800 dark:text-slate-200">KIRON PROHORI v2.0.0</span>
            {' · '}
            MIT License · Copyright © 2026 ARIFUZZAMAN (Kiron)
          </div>
          <div>
            Independent Open-Source Security Suite · Not affiliated with Microsoft, Kaspersky, Bitdefender, Malwarebytes, Avast, or AVG.
          </div>
        </footer>
      </main>
    </div>
  );
}
