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
  Settings,
  Download,
  Sun,
  Moon,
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
  Zap,
  FolderOpen,
  Shield,
  VolumeX,
  Clock,
  RefreshCw,
  Plus,
  X,
  Flame,
  History,
  FileCheck,
} from 'lucide-react';

type DesktopTab =
  | 'home'
  | 'scan'
  | 'protection'
  | 'quarantine'
  | 'tools'
  | 'settings';
type Language = 'en' | 'bn';
type AutoScanSchedule = 'Daily' | 'Weekly' | 'On Idle' | 'USB Auto-Scan';
type UpdateFrequency = '30m ETag' | '1h ETag' | 'Manual';
type LiveUpdateState =
  | 'Auto-Update Running'
  | 'Up to Date'
  | 'Important Update Available';

interface ThreatUpdatePackRecord {
  id: string;
  packVersion: string;
  addedAt: Date;
  trigger: 'Auto-Update (30m ETag)' | 'Manual Check' | 'Built-In Pack';
  status: LiveUpdateState;
  defeatedFamilies: string[];
}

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

interface HistoryEntry {
  id: string;
  action: string;
  result: string;
  time: string;
}

interface ToolFeedback {
  tool: string;
  message: string;
  checkedAt: string;
}

const EICAR_SHA256 =
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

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

function TogglePill({ checked }: { checked: boolean }) {
  return (
    <span
      aria-hidden="true"
      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors duration-200 ${
        checked ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
      }`}
    >
      <span
        className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow-sm transition-transform duration-200 ${
          checked ? 'translate-x-[18px]' : 'translate-x-[3px]'
        }`}
      />
    </span>
  );
}

export default function App() {
  const [darkMode, setDarkMode] = useState(true);
  const [lang, setLang] = useState<Language>('en');
  const [activeTab, setActiveTab] = useState<DesktopTab>('home');

  // Core Shield Toggles
  const [fileGuardOn, setFileGuardOn] = useState(true);
  const [webShieldOn, setWebShieldOn] = useState(true);
  const [firewallOn, setFirewallOn] = useState(true);
  const [ransomwareOn, setRansomwareOn] = useState(true);
  const [autoFixOn, setAutoFixOn] = useState(true);
  const [usbVaccineOn, setUsbVaccineOn] = useState(true);
  const [safeDnsOn, setSafeDnsOn] = useState(true);
  const [clipboardGuardOn, setClipboardGuardOn] = useState(true);
  const [gamingModeOn, setGamingModeOn] = useState(false);

  // Scan & Schedule State
  const [autoScanSchedule, setAutoScanSchedule] =
    useState<AutoScanSchedule>('Daily');
  const [updateFrequency, setUpdateFrequency] =
    useState<UpdateFrequency>('30m ETag');
  const [liveUpdateState, setLiveUpdateState] =
    useState<LiveUpdateState>('Up to Date');
  const [updateBannerMessage, setUpdateBannerMessage] = useState(
    'System is Up to Date (Auto-Update Active)'
  );
  const [appliedPackVersion, setAppliedPackVersion] =
    useState('2026.12.08-v2.0.0');
  const [lastUpdateAddedAt, setLastUpdateAddedAt] = useState<Date>(
    () => new Date(Date.now() - 12 * 60 * 1000)
  );
  const [defeatedMalwareFamilies, setDefeatedMalwareFamilies] = useState<string[]>([
    'USB Shortcut Worms (.lnk / Autorun.inf / VBScript)',
    'PowerShell ClickFix & Encoded Command Droppers',
    'Browser Credential & Cookie Infostealers',
    'File-Encrypting Ransomware & Canary-Tamper Patterns',
    'Phishing & Fake Banking / Login Domains',
    'Double-Extension Fake Invoice / PDF Executables',
  ]);
  const [updateHistory, setUpdateHistory] = useState<ThreatUpdatePackRecord[]>(() => [
    {
      id: 'upd-2026-1208',
      packVersion: '2026.12.08-v2.0.0',
      addedAt: new Date(Date.now() - 12 * 60 * 1000),
      trigger: 'Auto-Update (30m ETag)',
      status: 'Up to Date',
      defeatedFamilies: [
        'PowerShell ClickFix & Encoded Command Droppers',
        'Browser Credential & Cookie Infostealers',
      ],
    },
    {
      id: 'upd-base-200',
      packVersion: 'v2.0.0-embedded',
      addedAt: new Date(Date.now() - 3 * 60 * 60 * 1000),
      trigger: 'Built-In Pack',
      status: 'Up to Date',
      defeatedFamilies: [
        'USB Shortcut Worms (.lnk / Autorun.inf / VBScript)',
        'File-Encrypting Ransomware & Canary-Tamper Patterns',
        'Phishing & Fake Banking / Login Domains',
      ],
    },
  ]);
  const [hasAppliedLivePreviewPack, setHasAppliedLivePreviewPack] = useState(false);
  const [trayMenuOpen, setTrayMenuOpen] = useState(false);
  const [trayNotice, setTrayNotice] = useState<string | null>(null);
  const [lastScanTime, setLastScanTime] = useState('Today · Clean');
  const [scanStatus, setScanStatus] = useState<'idle' | 'scanning' | 'complete'>(
    'idle'
  );
  const [activeScanLabel, setActiveScanLabel] = useState('Ready');
  const [scanMessage, setScanMessage] = useState('Select a scan mode above.');
  const [findings, setFindings] = useState<LocalFinding[]>([]);
  const [vault, setVault] = useState<VaultEntry[]>([]);

  // Tools & History State
  const [toolFeedback, setToolFeedback] = useState<ToolFeedback | null>(null);
  const [historyLog, setHistoryLog] = useState<HistoryEntry[]>([
    {
      id: 'h-init-1',
      action: 'Database Sync',
      result: 'Up to date (30m ETag)',
      time: 'Startup',
    },
    {
      id: 'h-init-2',
      action: 'Real-Time Shields',
      result: 'All core guards active',
      time: 'Startup',
    },
  ]);

  // Settings State
  const [exclusions, setExclusions] = useState<string[]>([
    'C:\\Projects\\TrustedBuild',
  ]);
  const [newExclusionPath, setNewExclusionPath] = useState('');
  const [showDiagnostics, setShowDiagnostics] = useState(false);
  const [customPickerMenuOpen, setCustomPickerMenuOpen] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const shredInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [darkMode]);

  useEffect(() => {
    const folderInput = folderInputRef.current;
    if (folderInput) {
      folderInput.setAttribute('webkitdirectory', '');
      folderInput.setAttribute('directory', '');
    }
  }, []);

  const appendHistory = (action: string, result: string) => {
    setHistoryLog((prev) => [
      {
        id: `h-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        action,
        result,
        time: new Date().toLocaleTimeString(),
      },
      ...prev.slice(0, 14),
    ]);
  };

  const homeActiveCount = [
    fileGuardOn,
    webShieldOn,
    firewallOn,
    ransomwareOn,
  ].filter(Boolean).length;

  const shieldVisualState: 'protected' | 'attention' | 'threat' =
    findings.length > 0
      ? 'threat'
      : homeActiveCount < 4
        ? 'attention'
        : 'protected';

  const runPresetScan = (mode: 'quick' | 'full' | 'auto') => {
    setActiveTab('scan');
    setCustomPickerMenuOpen(false);
    setScanStatus('scanning');

    const map = {
      quick: {
        label: 'Quick Scan',
        running: 'Scanning startup, downloads, and active areas...',
        done: 'Quick Scan complete — 0 threats found.',
      },
      full: {
        label: 'Full Scan',
        running: 'Running background Full Scan...',
        done: 'Full Scan complete — 0 threats found.',
      },
      auto: {
        label: `Auto Scan (${autoScanSchedule})`,
        running: `Running ${autoScanSchedule} scheduled check...`,
        done: `Auto Scan (${autoScanSchedule}) complete — 0 threats found.`,
      },
    }[mode];

    setActiveScanLabel(map.label);
    setScanMessage(map.running);

    window.setTimeout(() => {
      const now = new Date().toLocaleTimeString();
      setScanStatus('complete');
      setScanMessage(map.done);
      setLastScanTime(now);
      appendHistory(map.label, 'Clean (0 threats)');
    }, 550);
  };

  const inspectFileListLocally = async (files: FileList | File[]) => {
    const list = Array.from(files);
    if (list.length === 0) return;

    setActiveTab('scan');
    setCustomPickerMenuOpen(false);
    setScanStatus('scanning');
    setActiveScanLabel(
      list.length === 1 ? 'Custom Scan (File)' : `Custom Scan (${list.length} files)`
    );
    setScanMessage(`Scanning ${list.length} item(s)...`);

    let detectedCount = 0;

    for (const file of list.slice(0, 25)) {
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
          path: file.name,
          sha256,
          threatName: 'EICAR-Test-Signature',
          engine: 'Signature Guard',
          riskScore: 100,
          verdict: 'Confirmed',
          detectedAt: new Date().toLocaleTimeString(),
        };
      } else if (hasRiskyDoubleExtension(file.name)) {
        detected = {
          id: `KP-${Date.now().toString(36).toUpperCase()}`,
          fileName: file.name,
          path: file.name,
          sha256,
          threatName: 'Suspicious.DoubleExtension',
          engine: 'Download Guard',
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
          path: file.name,
          sha256,
          threatName: 'Heuristic.ScriptDropper',
          engine: 'Behavior Guard',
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
          path: file.name,
          sha256,
          threatName: 'Heuristic.PackedBinary',
          engine: 'Deep Inspector',
          riskScore: 93,
          verdict: 'Suspicious',
          detectedAt: new Date().toLocaleTimeString(),
        };
      }

      if (detected) {
        detectedCount++;
        if (autoFixOn && detected.verdict === 'Confirmed') {
          setVault((prev) => [
            {
              id: detected!.id,
              fileName: detected!.fileName,
              originalPath: detected!.path,
              threatName: detected!.threatName,
              verdict: 'Quarantined',
              quarantinedAt: detected!.detectedAt,
            },
            ...prev,
          ]);
        } else {
          setFindings((prev) => [detected!, ...prev]);
        }
      }
    }

    const now = new Date().toLocaleTimeString();
    setLastScanTime(now);
    setScanStatus('complete');
    if (detectedCount > 0) {
      setScanMessage(
        autoFixOn
          ? `${detectedCount} threat(s) moved to Quarantine.`
          : `${detectedCount} threat(s) detected.`
      );
      appendHistory('Custom Scan', `${detectedCount} threat(s) found`);
    } else {
      setScanMessage(`Clean — ${list.length} item(s) checked.`);
      appendHistory('Custom Scan', `Clean (${list.length} items)`);
    }
  };

  const runDiagnosticSelfTest = async () => {
    const eicar =
      'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' +
      'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
    const testFile = new File([eicar], 'diagnostic-self-test.txt', {
      type: 'text/plain',
    });
    await inspectFileListLocally([testFile]);
  };

  const runToolAction = (
    toolId: 'firewall' | 'startup' | 'camera' | 'wifi' | 'shred' | 'history'
  ) => {
    const now = new Date().toLocaleTimeString();
    if (toolId === 'firewall') {
      const msg = firewallOn
        ? 'Firewall active — 0 unauthorized outbound apps.'
        : 'Firewall is currently Off.';
      setToolFeedback({ tool: 'Firewall Apps', message: msg, checkedAt: now });
      appendHistory('Firewall Apps', msg);
    } else if (toolId === 'startup') {
      const msg = 'Startup clean — Windows system items protected.';
      setToolFeedback({ tool: 'Startup Guard', message: msg, checkedAt: now });
      appendHistory('Startup Guard', msg);
    } else if (toolId === 'camera') {
      const msg = 'No apps currently accessing camera or microphone.';
      setToolFeedback({ tool: 'Camera & Mic', message: msg, checkedAt: now });
      appendHistory('Camera & Mic', msg);
    } else if (toolId === 'wifi') {
      const msg = safeDnsOn
        ? 'Home Wi-Fi safe · Safe DNS (1.1.1.2) Active.'
        : 'Home Wi-Fi audited · Safe DNS Off.';
      setToolFeedback({ tool: 'Wi-Fi Audit', message: msg, checkedAt: now });
      appendHistory('Wi-Fi Audit', msg);
    } else if (toolId === 'shred') {
      shredInputRef.current?.click();
    } else {
      setToolFeedback({
        tool: 'History',
        message: `${historyLog.length} recent security events recorded.`,
        checkedAt: now,
      });
    }
  };

  const handleShredPreviewFile = (file: File) => {
    const now = new Date().toLocaleTimeString();
    const msg = `Selected '${file.name}' for 3-pass secure erase (runs on Windows desktop app).`;
    setToolFeedback({ tool: 'File Shredder', message: msg, checkedAt: now });
    appendHistory('File Shredder', `Previewed ${file.name}`);
  };

  const formatRelativeAge = (date: Date, compact = false) => {
    const mins = Math.max(0, Math.floor((Date.now() - date.getTime()) / 60000));
    if (mins < 1) return compact ? 'just now' : 'Updated just now';
    if (mins === 1) return compact ? '1m ago' : 'Updated 1 minute ago';
    if (mins < 60) return compact ? `${mins}m ago` : `Updated ${mins} minutes ago`;
    const hours = Math.floor(mins / 60);
    if (hours === 1) return compact ? '1h ago' : 'Updated 1 hour ago';
    return compact ? `${hours}h ago` : `Updated ${hours} hours ago`;
  };

  const databaseStatus =
    liveUpdateState === 'Auto-Update Running'
      ? 'Checking...'
      : liveUpdateState === 'Important Update Available'
        ? 'Update Ready'
        : 'Up to date';

  const trayUpdateStatusLabel =
    liveUpdateState === 'Auto-Update Running'
      ? 'Auto-Update Running · Checking...'
      : liveUpdateState === 'Important Update Available'
        ? 'Important Update Available'
        : `Auto-Update Active · Last updated ${formatRelativeAge(lastUpdateAddedAt, true)}`;

  const checkLiveDatabaseNow = (fromTray = false) => {
    setTrayMenuOpen(false);
    setLiveUpdateState('Auto-Update Running');
    setUpdateBannerMessage('Auto-Update Running — Verifying GitHub SHA-256 definitions...');

    window.setTimeout(() => {
      const now = new Date();
      if (!hasAppliedLivePreviewPack) {
        const newPackVer = '2026.12.08-live-r2';
        const newlyDefeated = [
          'LummaC2 / RedLine Browser Session Stealers (Dec 2026)',
          'MSHTA Clipboard ClickFix Dropper Variants',
        ];
        setHasAppliedLivePreviewPack(true);
        setAppliedPackVersion(newPackVer);
        setLastUpdateAddedAt(now);
        setLiveUpdateState('Up to Date');
        setUpdateBannerMessage(
          `Verified SHA-256 Pack ${newPackVer} Applied Live (No Restart Required)`
        );
        setDefeatedMalwareFamilies((prev) => [
          ...newlyDefeated.filter((item) => !prev.includes(item)),
          ...prev,
        ]);
        setUpdateHistory((prev) => [
          {
            id: `upd-${now.getTime()}`,
            packVersion: newPackVer,
            addedAt: now,
            trigger: 'Manual Check',
            status: 'Up to Date',
            defeatedFamilies: newlyDefeated,
          },
          ...prev.slice(0, 5),
        ]);
        appendHistory('Live Update', `Applied ${newPackVer} live (SHA-256 verified)`);
        if (fromTray) {
          setTrayNotice(`Live Update applied (${newPackVer}) · No restart needed`);
        }
      } else {
        setLiveUpdateState('Up to Date');
        setUpdateBannerMessage('System is Up to Date (Auto-Update Active)');
        appendHistory('Live Update', `HTTP 304 · Up to Date (${updateFrequency})`);
        if (fromTray) {
          setTrayNotice('System is Up to Date (Auto-Update Active)');
        }
      }
    }, 450);
  };

  const addExclusion = () => {
    const trimmed = newExclusionPath.trim();
    if (!trimmed) return;
    if (!exclusions.includes(trimmed)) {
      setExclusions((prev) => [...prev, trimmed]);
      appendHistory('Exclusions', `Added ${trimmed}`);
    }
    setNewExclusionPath('');
  };

  const removeExclusion = (path: string) => {
    setExclusions((prev) => prev.filter((item) => item !== path));
  };

  const quarantineFinding = (finding: LocalFinding) => {
    setFindings((prev) => prev.filter((f) => f.id !== finding.id));
    setVault((prev) => [
      {
        id: finding.id,
        fileName: finding.fileName,
        originalPath: finding.path,
        threatName: finding.threatName,
        verdict: 'Quarantined',
        quarantinedAt: new Date().toLocaleTimeString(),
      },
      ...prev,
    ]);
    appendHistory('Quarantine', `Isolated ${finding.fileName}`);
  };

  const ignoreFinding = (id: string) => {
    setFindings((prev) => prev.filter((f) => f.id !== id));
  };

  const restoreVaultItem = (id: string) => {
    setVault((prev) => prev.filter((v) => v.id !== id));
    appendHistory('Quarantine', 'Restored file');
  };

  const deleteVaultItem = (id: string) => {
    setVault((prev) => prev.filter((v) => v.id !== id));
    appendHistory('Quarantine', 'Deleted file');
  };

  const navTabs = [
    { id: 'home' as DesktopTab, label: lang === 'bn' ? 'হোম' : 'Home', icon: ShieldCheck },
    { id: 'scan' as DesktopTab, label: lang === 'bn' ? 'স্ক্যান' : 'Scan', icon: ScanSearch },
    { id: 'protection' as DesktopTab, label: lang === 'bn' ? 'সুরক্ষা' : 'Protection', icon: Lock },
    { id: 'quarantine' as DesktopTab, label: lang === 'bn' ? 'কোয়ারেন্টাইন' : 'Quarantine', icon: Archive },
    { id: 'tools' as DesktopTab, label: lang === 'bn' ? 'টুলস' : 'Tools', icon: Wrench },
  ];

  const homeShields = [
    {
      title: 'File Guard',
      tooltip: 'Scans downloads, desktop, and startup files in real time',
      icon: ShieldCheck,
      on: fileGuardOn,
      toggle: () => setFileGuardOn((v) => !v),
    },
    {
      title: 'Web Shield',
      tooltip: 'Blocks phishing websites and malicious browser downloads',
      icon: Globe,
      on: webShieldOn,
      toggle: () => setWebShieldOn((v) => !v),
    },
    {
      title: 'Firewall',
      tooltip: 'Monitors outbound network apps via Windows Firewall',
      icon: Flame,
      on: firewallOn,
      toggle: () => setFirewallOn((v) => !v),
    },
    {
      title: 'Ransomware',
      tooltip: 'Protects Desktop, Documents, and Pictures from encryption attacks',
      icon: Lock,
      on: ransomwareOn,
      toggle: () => setRansomwareOn((v) => !v),
    },
  ];

  const protectionGrid = [
    {
      title: 'Auto-Fix',
      tooltip: 'Automatically quarantines confirmed threats while protecting Windows OS files',
      icon: Shield,
      on: autoFixOn,
      toggle: () => setAutoFixOn((v) => !v),
    },
    {
      title: 'Web & Download',
      tooltip: 'Blocks dangerous links, fake login sites, and risky downloads',
      icon: Globe,
      on: webShieldOn,
      toggle: () => setWebShieldOn((v) => !v),
    },
    {
      title: 'Firewall Guard',
      tooltip: 'Controls outbound app network permissions safely',
      icon: Flame,
      on: firewallOn,
      toggle: () => setFirewallOn((v) => !v),
    },
    {
      title: 'Ransomware Shield',
      tooltip: 'Guards personal folders against unauthorized file encryption',
      icon: Lock,
      on: ransomwareOn,
      toggle: () => setRansomwareOn((v) => !v),
    },
    {
      title: 'USB Vaccine',
      tooltip: 'Stops USB shortcut malware and restores hidden folders',
      icon: Usb,
      on: usbVaccineOn,
      toggle: () => setUsbVaccineOn((v) => !v),
    },
    {
      title: 'Safe DNS',
      tooltip: 'Malware-blocking DNS (1.1.1.2 / 9.9.9.9) with 1-click DHCP reset',
      icon: ShieldCheck,
      on: safeDnsOn,
      toggle: () => setSafeDnsOn((v) => !v),
    },
    {
      title: 'Clipboard Guard',
      tooltip: 'Detects hidden malicious commands copied to your clipboard',
      icon: ClipboardCheck,
      on: clipboardGuardOn,
      toggle: () => setClipboardGuardOn((v) => !v),
    },
    {
      title: 'Gaming Mode',
      tooltip: 'Silences alerts and limits CPU use during fullscreen apps',
      icon: VolumeX,
      on: gamingModeOn,
      toggle: () => setGamingModeOn((v) => !v),
    },
  ];

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-[#0B1120] dark:text-slate-100 transition-colors duration-200">
      {/* Hidden local pickers for Custom Scan (File / Folder) & File Shredder */}
      <input
        ref={fileInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          if (e.target.files?.length) void inspectFileListLocally(e.target.files);
          e.target.value = '';
        }}
      />
      <input
        ref={folderInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          if (e.target.files?.length) void inspectFileListLocally(e.target.files);
          e.target.value = '';
        }}
      />
      <input
        ref={shredInputRef}
        type="file"
        className="hidden"
        onChange={(e) => {
          const picked = e.target.files?.[0];
          if (picked) handleShredPreviewFile(picked);
          e.target.value = '';
        }}
      />

      {/* Top Navigation Bar */}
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
              Protection
            </a>
            <a href="#download" className="hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0">
              Download
            </a>
            <a href="#license" className="hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0">
              MIT License
            </a>
          </nav>

          <a
            href="https://github.com/fenibdnew/KIRON-PROHORI/releases/latest/download/KIRON-PROHORI-Setup-x64.exe"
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
        {/* Hero */}
        <section className="mx-auto max-w-3xl text-center">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Version 2.0.0 · Windows 10 &amp; 11 (x64 &amp; x86) · MIT Open Source · $0 Forever · Zero Telemetry
          </p>
          <h1 className="mt-4 font-display text-4xl font-bold tracking-tight text-slate-900 dark:text-white sm:text-5xl leading-[1.12]">
            {lang === 'bn'
              ? 'উইন্ডোজের জন্য ফ্রি ও আধুনিক অ্যান্টিভাইরাস স্যুট'
              : 'Free Windows Antivirus & Internet Security'}
          </h1>
          <p className="mx-auto mt-4 max-w-2xl text-base leading-relaxed text-slate-600 dark:text-slate-300">
            {lang === 'bn'
              ? 'কোনো বিজ্ঞাপন নেই, কোনো সাইন-আপ নেই, কোনো টেলিমেট্রি নেই। হালকা ও দ্রুত রিয়েল-টাইম সুরক্ষা।'
              : 'Zero ads, zero sign-up, and zero telemetry. Fast, quiet protection built for Windows 10 & 11.'}
          </p>
          <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
            <a
              href="https://github.com/fenibdnew/KIRON-PROHORI/releases/latest/download/KIRON-PROHORI-Setup-x64.exe"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-6 py-3 text-sm font-semibold text-white hover:bg-emerald-500 transition-colors"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              <span>{lang === 'bn' ? 'ডাউনলোড v2.0.0' : 'Download v2.0.0 for Windows'}</span>
            </a>
            <a
              href="https://github.com/fenibdnew/KIRON-PROHORI"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-5 py-3 text-sm font-medium text-slate-800 dark:text-slate-200 hover:border-emerald-500 transition-colors"
            >
              <span>GitHub Source</span>
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          </div>
        </section>

        {/* Interactive Desktop Antivirus Suite Preview */}
        <section id="preview" className="mt-14">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-4">
            <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
              Desktop Suite Preview
            </h2>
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
                <span>{darkMode ? 'Light' : 'Dark'}</span>
              </button>
            </div>
          </div>

          <div className="overflow-hidden rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] shadow-sm">
            {/* Titlebar with Windows System Tray (Show Hidden Icons) Companion */}
            <div className="relative flex items-center justify-between border-b border-slate-200 dark:border-slate-800 bg-slate-100/80 dark:bg-[#080D1A] px-5 py-3">
              <div className="flex items-center gap-2.5">
                <img
                  src="/assets/kp-logo-64.png"
                  alt="KP shield"
                  referrerPolicy="no-referrer"
                  className="h-5 w-5 object-contain"
                />
                <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  KIRON PROHORI
                </span>
              </div>

              <div className="flex items-center gap-3">
                <span className="hidden sm:inline font-mono tabular-nums text-xs text-slate-500 dark:text-slate-400">
                  {liveUpdateState} · {formatRelativeAge(lastUpdateAddedAt, true)}
                </span>
                <button
                  type="button"
                  onClick={() => setTrayMenuOpen((v) => !v)}
                  title="Windows System Tray (Show Hidden Icons) Menu"
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:border-emerald-500 transition-colors whitespace-nowrap shrink-0"
                >
                  <img
                    src="/assets/kp-logo-64.png"
                    alt=""
                    aria-hidden="true"
                    referrerPolicy="no-referrer"
                    className="h-3.5 w-3.5 object-contain"
                  />
                  <span>Tray Menu</span>
                </button>
              </div>

              {trayMenuOpen && (
                <div
                  role="menu"
                  aria-label="Windows System Tray menu"
                  className="absolute right-4 top-12 z-20 w-72 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0F172A] py-1.5 shadow-lg text-xs"
                >
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setTrayMenuOpen(false);
                      setActiveTab('home');
                      setTrayNotice(null);
                    }}
                    className="flex w-full items-center justify-between px-3.5 py-2 text-left font-medium text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <span>Open KIRON PROHORI</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setTrayMenuOpen(false);
                      setTrayNotice(null);
                      runPresetScan('quick');
                    }}
                    className="flex w-full items-center justify-between px-3.5 py-2 text-left font-medium text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <span>Quick Scan</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setTrayMenuOpen(false);
                      setActiveTab('settings');
                    }}
                    className="flex w-full items-center justify-between px-3.5 py-2 text-left font-mono text-[11px] text-emerald-700 dark:text-emerald-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <span className="truncate">{trayUpdateStatusLabel}</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => checkLiveDatabaseNow(true)}
                    className="flex w-full items-center justify-between px-3.5 py-2 text-left font-medium text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <span>Check for Updates</span>
                  </button>
                  <div className="my-1 border-t border-slate-200 dark:border-slate-800" />
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setTrayMenuOpen(false);
                      setTrayNotice('Window minimized to Windows System Tray · Background Service active.');
                    }}
                    className="flex w-full items-center justify-between px-3.5 py-2 text-left font-medium text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <span>Exit</span>
                  </button>
                </div>
              )}
            </div>

            {trayNotice && (
              <div className="flex items-center justify-between gap-3 border-b border-emerald-500/25 bg-emerald-500/5 px-5 py-2 text-xs text-emerald-800 dark:text-emerald-300">
                <span>{trayNotice}</span>
                <button
                  type="button"
                  onClick={() => setTrayNotice(null)}
                  className="text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                  aria-label="Dismiss tray message"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-[200px_1fr]">
              {/* Left Navigation Sidebar */}
              <aside className="border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B1220] p-3.5 flex flex-col justify-between gap-6">
                <nav aria-label="Antivirus suite navigation" className="flex flex-row lg:flex-col gap-1.5 overflow-x-auto">
                  {navTabs.map((tab) => {
                    const Icon = tab.icon;
                    const active = activeTab === tab.id;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        onClick={() => setActiveTab(tab.id)}
                        className={`flex items-center gap-2.5 rounded-lg px-3.5 py-2.5 text-left text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                          active
                            ? 'bg-emerald-600 text-white shadow-sm'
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

                {/* Compact Database Indicator & Settings Gear */}
                <div className="flex flex-row lg:flex-col items-center lg:items-stretch justify-between gap-2 border-t border-slate-200 dark:border-slate-800 pt-3">
                  <div className="flex items-center gap-2 px-2 py-1 text-[11px] font-medium text-slate-600 dark:text-slate-400">
                    <span className="h-2 w-2 rounded-full bg-emerald-500 shrink-0" />
                    <span className="truncate">Database: {databaseStatus}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setActiveTab('settings')}
                    className={`flex items-center gap-2.5 rounded-lg px-3.5 py-2 text-left text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                      activeTab === 'settings'
                        ? 'bg-emerald-600 text-white shadow-sm'
                        : 'text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800'
                    }`}
                  >
                    <Settings className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{lang === 'bn' ? 'সেটিংস' : 'Settings'}</span>
                  </button>
                </div>
              </aside>

              {/* Active Screen Content */}
              <div className="p-6 lg:p-8 min-h-[460px]">
                {/* ==================== HOME ==================== */}
                {activeTab === 'home' && (
                  <div className="space-y-6">
                    {/* Large Shield Hero */}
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
                          <div
                            className={`text-xs font-semibold uppercase tracking-wide ${
                              shieldVisualState === 'threat'
                                ? 'text-red-600 dark:text-red-400'
                                : shieldVisualState === 'attention'
                                  ? 'text-amber-600 dark:text-amber-400'
                                  : 'text-emerald-600 dark:text-emerald-400'
                            }`}
                          >
                            {shieldVisualState === 'threat'
                              ? 'Action Needed'
                              : shieldVisualState === 'attention'
                                ? 'Shield Paused'
                                : 'Protected'}
                          </div>
                          <h3 className="mt-1 text-2xl font-bold text-slate-900 dark:text-white">
                            {shieldVisualState === 'threat'
                              ? `${findings.length} Threat Detected`
                              : shieldVisualState === 'attention'
                                ? 'Partial Protection'
                                : 'Your PC is Protected'}
                          </h3>
                        </div>
                      </div>

                      {/* 3 Quick Action Buttons */}
                      <div className="flex flex-wrap items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => runPresetScan('quick')}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-emerald-500 transition-colors"
                        >
                          <Zap className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Quick Scan</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setActiveTab('scan');
                            setCustomPickerMenuOpen(true);
                          }}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-4 py-2.5 text-xs font-semibold text-slate-800 dark:text-slate-200 hover:border-emerald-500 transition-colors"
                        >
                          <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Custom Scan</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => runPresetScan('auto')}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-4 py-2.5 text-xs font-semibold text-slate-800 dark:text-slate-200 hover:border-emerald-500 transition-colors"
                        >
                          <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Auto Scan</span>
                        </button>
                      </div>
                    </div>

                    {/* Last Scan & Database Status Bar */}
                    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1220] px-4 py-3 text-xs">
                      <div className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
                        <FileCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                        <span>Last Scan:</span>
                        <strong className="text-slate-900 dark:text-white">{lastScanTime}</strong>
                      </div>
                      <div className="flex items-center gap-3">
                        <span className="text-emerald-600 dark:text-emerald-400 font-medium">
                          Database: {databaseStatus}
                        </span>
                        <button
                          type="button"
                          onClick={() => checkLiveDatabaseNow(false)}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:border-emerald-500 transition-colors"
                        >
                          <RefreshCw className="h-3 w-3" aria-hidden="true" />
                          <span>Update</span>
                        </button>
                      </div>
                    </div>

                    {/* 4 Compact Shield Toggle Cards (Icon + 2-word title + Toggle + 1-word status) */}
                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                      {homeShields.map((shield) => {
                        const Icon = shield.icon;
                        return (
                          <button
                            key={shield.title}
                            type="button"
                            role="switch"
                            aria-checked={shield.on}
                            title={shield.tooltip}
                            onClick={shield.toggle}
                            className={`rounded-xl border p-4 text-left transition-colors ${
                              shield.on
                                ? 'border-emerald-500/35 bg-slate-50/80 dark:bg-[#111C31] hover:border-emerald-500'
                                : 'border-slate-200 dark:border-slate-800 bg-slate-100/50 dark:bg-[#0B1220] hover:border-slate-400'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <Icon
                                className={`h-5 w-5 shrink-0 ${
                                  shield.on
                                    ? 'text-emerald-600 dark:text-emerald-400'
                                    : 'text-slate-400'
                                }`}
                                aria-hidden="true"
                              />
                              <TogglePill checked={shield.on} />
                            </div>
                            <div className="mt-3 text-sm font-semibold text-slate-900 dark:text-white">
                              {shield.title}
                            </div>
                            <div
                              className={`mt-1 text-xs font-medium ${
                                shield.on
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-slate-500 dark:text-slate-400'
                              }`}
                            >
                              {shield.on ? 'Active' : 'Off'}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* ==================== SCAN ==================== */}
                {activeTab === 'scan' && (
                  <div className="space-y-6">
                    <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-4">
                      <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                        Scan
                      </h3>
                      <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                        Last Scan: {lastScanTime}
                      </span>
                    </div>

                    {/* 4 Clean Scan Mode Icon Cards */}
                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                      <button
                        type="button"
                        title="Scans startup locations, downloads, and active areas"
                        onClick={() => runPresetScan('quick')}
                        className="group flex flex-col items-center justify-center rounded-xl border border-emerald-500/60 bg-emerald-600/10 p-5 text-center hover:bg-emerald-600/15 transition-colors"
                      >
                        <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-emerald-600 text-white">
                          <Zap className="h-5 w-5" aria-hidden="true" />
                        </div>
                        <div className="mt-3 text-sm font-semibold text-slate-900 dark:text-white">
                          Quick Scan
                        </div>
                      </button>

                      <button
                        type="button"
                        title="Checks your entire Windows drive in low-CPU background mode"
                        onClick={() => runPresetScan('full')}
                        className="group flex flex-col items-center justify-center rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111C31] p-5 text-center hover:border-emerald-500/60 transition-colors"
                      >
                        <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 group-hover:bg-emerald-600 group-hover:text-white transition-colors">
                          <HardDrive className="h-5 w-5" aria-hidden="true" />
                        </div>
                        <div className="mt-3 text-sm font-semibold text-slate-900 dark:text-white">
                          Full Scan
                        </div>
                      </button>

                      <button
                        type="button"
                        title="Choose specific files or an entire folder to scan"
                        onClick={() => setCustomPickerMenuOpen((v) => !v)}
                        className={`group flex flex-col items-center justify-center rounded-xl border p-5 text-center transition-colors ${
                          customPickerMenuOpen
                            ? 'border-emerald-500 bg-emerald-500/10'
                            : 'border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111C31] hover:border-emerald-500/60'
                        }`}
                      >
                        <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 group-hover:bg-emerald-600 group-hover:text-white transition-colors">
                          <FolderOpen className="h-5 w-5" aria-hidden="true" />
                        </div>
                        <div className="mt-3 text-sm font-semibold text-slate-900 dark:text-white">
                          Custom Scan
                        </div>
                      </button>

                      <div className="flex flex-col items-center justify-center rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111C31] p-4 text-center">
                        <button
                          type="button"
                          title="Run scheduled automatic scan now"
                          onClick={() => runPresetScan('auto')}
                          className="flex h-11 w-11 items-center justify-center rounded-xl bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-600 hover:text-white transition-colors"
                        >
                          <Clock className="h-5 w-5" aria-hidden="true" />
                        </button>
                        <div className="mt-2.5 text-sm font-semibold text-slate-900 dark:text-white">
                          Auto Scan
                        </div>
                        <select
                          aria-label="Auto Scan Schedule"
                          value={autoScanSchedule}
                          onChange={(e) =>
                            setAutoScanSchedule(e.target.value as AutoScanSchedule)
                          }
                          className="mt-2 w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-800 dark:text-slate-200 focus:border-emerald-500 focus:outline-none"
                        >
                          <option value="Daily">Daily</option>
                          <option value="Weekly">Weekly</option>
                          <option value="On Idle">On Idle</option>
                          <option value="USB Auto-Scan">USB Auto-Scan</option>
                        </select>
                      </div>
                    </div>

                    {/* Custom Scan Picker Strip (File or Folder) */}
                    {customPickerMenuOpen && (
                      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-500/40 bg-emerald-500/5 px-4 py-3 text-xs">
                        <span className="font-semibold text-slate-900 dark:text-white">
                          Custom Scan Target
                        </span>
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => fileInputRef.current?.click()}
                            className="rounded-lg bg-emerald-600 px-3.5 py-1.5 font-semibold text-white hover:bg-emerald-500 transition-colors"
                          >
                            Select Files
                          </button>
                          <button
                            type="button"
                            onClick={() => folderInputRef.current?.click()}
                            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-1.5 font-semibold text-slate-800 dark:text-slate-200 hover:border-emerald-500 transition-colors"
                          >
                            Select Folder
                          </button>
                        </div>
                      </div>
                    )}

                    {/* Scan Status Bar */}
                    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1220] p-4">
                      <div className="flex items-center justify-between text-xs font-semibold text-slate-500 dark:text-slate-400">
                        <span>{activeScanLabel}</span>
                        <span
                          className={
                            scanStatus === 'scanning'
                              ? 'text-amber-500'
                              : 'text-emerald-600 dark:text-emerald-400'
                          }
                        >
                          {scanStatus === 'scanning'
                            ? 'Scanning...'
                            : scanStatus === 'complete'
                              ? 'Complete'
                              : 'Ready'}
                        </span>
                      </div>
                      <p className="mt-1.5 text-xs text-slate-800 dark:text-slate-200">
                        {scanMessage}
                      </p>
                    </div>

                    {/* Active Findings */}
                    {findings.length > 0 && (
                      <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-xl border border-slate-200 dark:border-slate-800">
                        {findings.map((f) => (
                          <div
                            key={f.id}
                            className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-4"
                          >
                            <div className="space-y-0.5">
                              <div className="text-sm font-semibold text-red-600 dark:text-red-400">
                                {f.threatName}
                              </div>
                              <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
                                {f.fileName} · {f.engine}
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
                )}

                {/* ==================== PROTECTION ==================== */}
                {activeTab === 'protection' && (
                  <div className="space-y-5">
                    <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-4">
                      <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                        Protection
                      </h3>
                      <span className="text-xs font-medium text-emerald-600 dark:text-emerald-400">
                        {protectionGrid.filter((p) => p.on).length}/{protectionGrid.length} Active
                      </span>
                    </div>

                    <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                      {protectionGrid.map((item) => {
                        const Icon = item.icon;
                        return (
                          <button
                            key={item.title}
                            type="button"
                            role="switch"
                            aria-checked={item.on}
                            title={item.tooltip}
                            onClick={item.toggle}
                            className={`rounded-xl border p-4 text-left transition-colors ${
                              item.on
                                ? 'border-emerald-500/35 bg-slate-50/70 dark:bg-[#111C31] hover:border-emerald-500'
                                : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1220] hover:border-slate-400'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <Icon
                                className={`h-5 w-5 shrink-0 ${
                                  item.on
                                    ? 'text-emerald-600 dark:text-emerald-400'
                                    : 'text-slate-400'
                                }`}
                                aria-hidden="true"
                              />
                              <TogglePill checked={item.on} />
                            </div>
                            <div className="mt-3 text-sm font-semibold text-slate-900 dark:text-white">
                              {item.title}
                            </div>
                            <div
                              className={`mt-1 text-xs font-medium ${
                                item.on
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-slate-500 dark:text-slate-400'
                              }`}
                            >
                              {item.on ? 'Active' : 'Off'}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* ==================== QUARANTINE ==================== */}
                {activeTab === 'quarantine' && (
                  <div className="space-y-5">
                    <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-4">
                      <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                        Quarantine
                      </h3>
                      <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                        {vault.length} {vault.length === 1 ? 'Item' : 'Items'}
                      </span>
                    </div>

                    {vault.length === 0 ? (
                      <div className="flex flex-col items-center justify-center rounded-xl border border-slate-200 dark:border-slate-800 py-14 text-center">
                        <Archive className="h-8 w-8 text-slate-400" aria-hidden="true" />
                        <p className="mt-3 text-sm font-medium text-slate-700 dark:text-slate-300">
                          No quarantined items
                        </p>
                      </div>
                    ) : (
                      <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-xl border border-slate-200 dark:border-slate-800">
                        {vault.map((item) => (
                          <div
                            key={item.id}
                            className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-4"
                          >
                            <div className="space-y-0.5">
                              <div className="text-sm font-semibold text-slate-900 dark:text-white">
                                {item.fileName} — {item.threatName}
                              </div>
                              <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
                                {item.verdict} · {item.quarantinedAt}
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

                {/* ==================== TOOLS ==================== */}
                {activeTab === 'tools' && (
                  <div className="space-y-5">
                    <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
                      <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                        Tools
                      </h3>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                      {[
                        {
                          id: 'firewall' as const,
                          icon: Flame,
                          title: 'Firewall Apps',
                          cta: 'Inspect',
                          tooltip: 'Review outbound app permissions in Windows Firewall',
                        },
                        {
                          id: 'startup' as const,
                          icon: Cpu,
                          title: 'Startup Guard',
                          cta: 'Scan Now',
                          tooltip: 'Inspect startup apps and running processes',
                        },
                        {
                          id: 'camera' as const,
                          icon: Camera,
                          title: 'Camera & Mic',
                          cta: 'Check Access',
                          tooltip: 'See apps actively using your camera or microphone',
                        },
                        {
                          id: 'wifi' as const,
                          icon: Wifi,
                          title: 'Wi-Fi Audit',
                          cta: 'Audit Wi-Fi',
                          tooltip: 'Inspect router gateway and open local network ports',
                        },
                        {
                          id: 'shred' as const,
                          icon: FileWarning,
                          title: 'File Shredder',
                          cta: 'Shred File',
                          tooltip: 'Permanently overwrite sensitive files',
                        },
                        {
                          id: 'history' as const,
                          icon: History,
                          title: 'History',
                          cta: 'View Log',
                          tooltip: 'View recent scan and shield activity',
                        },
                      ].map((tool) => {
                        const Icon = tool.icon;
                        return (
                          <div
                            key={tool.id}
                            title={tool.tooltip}
                            className="flex items-center justify-between gap-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111C31] p-4"
                          >
                            <div className="flex items-center gap-3 min-w-0">
                              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
                                <Icon className="h-5 w-5" aria-hidden="true" />
                              </div>
                              <span className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                                {tool.title}
                              </span>
                            </div>
                            <button
                              type="button"
                              onClick={() => runToolAction(tool.id)}
                              className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 transition-colors whitespace-nowrap shrink-0"
                            >
                              {tool.cta}
                            </button>
                          </div>
                        );
                      })}
                    </div>

                    {toolFeedback && (
                      <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4 text-xs space-y-2">
                        <div className="flex items-center justify-between font-semibold text-emerald-700 dark:text-emerald-400">
                          <span>{toolFeedback.tool}</span>
                          <span className="font-mono text-[11px] opacity-80">
                            {toolFeedback.checkedAt}
                          </span>
                        </div>
                        <p className="text-slate-700 dark:text-slate-200">
                          {toolFeedback.message}
                        </p>
                        {toolFeedback.tool === 'History' && (
                          <div className="divide-y divide-slate-200 dark:divide-slate-800 pt-2">
                            {historyLog.slice(0, 5).map((entry) => (
                              <div
                                key={entry.id}
                                className="flex items-center justify-between py-1.5 text-[11px]"
                              >
                                <span className="font-medium text-slate-800 dark:text-slate-200">
                                  {entry.action} · {entry.result}
                                </span>
                                <span className="font-mono text-slate-500">
                                  {entry.time}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {/* ==================== SETTINGS ==================== */}
                {activeTab === 'settings' && (
                  <div className="space-y-5">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 pb-4">
                      <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                        Settings
                      </h3>
                      <span className="font-mono tabular-nums text-xs text-slate-500 dark:text-slate-400">
                        {liveUpdateState} · {formatRelativeAge(lastUpdateAddedAt)}
                      </span>
                    </div>

                    {/* Transparent Live Auto-Update Control & Defeated Threat Families */}
                    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111C31] p-5 space-y-4 text-xs">
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-slate-900 dark:text-white">
                              Live Auto-Update
                            </span>
                            <span aria-hidden="true" className="text-slate-400">
                              ·
                            </span>
                            <span
                              className={
                                liveUpdateState === 'Auto-Update Running'
                                  ? 'font-semibold text-sky-600 dark:text-sky-400'
                                  : liveUpdateState === 'Important Update Available'
                                    ? 'font-semibold text-amber-600 dark:text-amber-400'
                                    : 'font-semibold text-emerald-600 dark:text-emerald-400'
                              }
                            >
                              {liveUpdateState}
                            </span>
                          </div>
                          <div className="font-medium text-emerald-700 dark:text-emerald-400">
                            {updateBannerMessage}
                          </div>
                          <div className="font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400">
                            {formatRelativeAge(lastUpdateAddedAt)} · Local:{' '}
                            {lastUpdateAddedAt.toLocaleTimeString([], {
                              hour: '2-digit',
                              minute: '2-digit',
                            })}{' '}
                            · Pack {appliedPackVersion} · {updateFrequency}
                          </div>
                        </div>

                        <button
                          type="button"
                          disabled={liveUpdateState === 'Auto-Update Running'}
                          onClick={() => checkLiveDatabaseNow(false)}
                          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 font-semibold text-white hover:bg-emerald-500 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0"
                        >
                          <RefreshCw
                            className={`h-3.5 w-3.5 ${
                              liveUpdateState === 'Auto-Update Running' ? 'animate-spin' : ''
                            }`}
                            aria-hidden="true"
                          />
                          <span>
                            {liveUpdateState === 'Auto-Update Running'
                              ? 'Checking...'
                              : 'Check & Update Now'}
                          </span>
                        </button>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-5 border-t border-slate-200 dark:border-slate-800 pt-4">
                        <div className="space-y-2">
                          <div className="font-semibold text-slate-900 dark:text-white">
                            Defeated Malware Families (Old &amp; New)
                          </div>
                          <ul className="space-y-1.5 text-[11px] text-slate-700 dark:text-slate-300">
                            {defeatedMalwareFamilies.map((family) => (
                              <li key={family} className="flex items-start gap-2">
                                <Check
                                  className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400"
                                  aria-hidden="true"
                                />
                                <span>{family}</span>
                              </li>
                            ))}
                          </ul>
                        </div>

                        <div className="space-y-2">
                          <div className="font-semibold text-slate-900 dark:text-white">
                            Local Update History
                          </div>
                          <div className="divide-y divide-slate-200 dark:divide-slate-800">
                            {updateHistory.map((entry) => (
                              <div key={entry.id} className="py-2 first:pt-0 space-y-0.5">
                                <div className="flex items-center justify-between gap-2 font-mono tabular-nums text-[11px]">
                                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                                    {entry.packVersion}
                                  </span>
                                  <span className="text-slate-500 dark:text-slate-400">
                                    {formatRelativeAge(entry.addedAt, true)} ·{' '}
                                    {entry.addedAt.toLocaleTimeString([], {
                                      hour: '2-digit',
                                      minute: '2-digit',
                                    })}
                                  </span>
                                </div>
                                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                                  {entry.trigger} · {entry.defeatedFamilies.length} threat{' '}
                                  {entry.defeatedFamilies.length === 1 ? 'family' : 'families'}
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                      {/* Auto-Scan Schedule */}
                      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111C31] p-4 flex items-center justify-between gap-3">
                        <span className="font-semibold text-slate-900 dark:text-white">
                          Auto-Scan Schedule
                        </span>
                        <select
                          aria-label="Settings Auto-Scan Schedule"
                          value={autoScanSchedule}
                          onChange={(e) =>
                            setAutoScanSchedule(e.target.value as AutoScanSchedule)
                          }
                          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 focus:border-emerald-500 focus:outline-none"
                        >
                          <option value="Daily">Daily</option>
                          <option value="Weekly">Weekly</option>
                          <option value="On Idle">On Idle</option>
                          <option value="USB Auto-Scan">USB Auto-Scan</option>
                        </select>
                      </div>

                      {/* Live Update Frequency */}
                      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111C31] p-4 flex items-center justify-between gap-3">
                        <span className="font-semibold text-slate-900 dark:text-white">
                          Auto-Update Interval
                        </span>
                        <select
                          aria-label="Live Update Frequency"
                          value={updateFrequency}
                          onChange={(e) =>
                            setUpdateFrequency(e.target.value as UpdateFrequency)
                          }
                          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 focus:border-emerald-500 focus:outline-none"
                        >
                          <option value="30m ETag">30m ETag</option>
                          <option value="1h ETag">1h ETag</option>
                          <option value="Manual">Manual</option>
                        </select>
                      </div>

                      {/* Language */}
                      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111C31] p-4 flex items-center justify-between gap-3">
                        <span className="font-semibold text-slate-900 dark:text-white">
                          Language
                        </span>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setLang('en')}
                            className={`rounded-lg px-3 py-1.5 font-semibold transition-colors ${
                              lang === 'en'
                                ? 'bg-emerald-600 text-white'
                                : 'border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                            }`}
                          >
                            English
                          </button>
                          <button
                            type="button"
                            onClick={() => setLang('bn')}
                            className={`rounded-lg px-3 py-1.5 font-semibold transition-colors ${
                              lang === 'bn'
                                ? 'bg-emerald-600 text-white'
                                : 'border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                            }`}
                          >
                            বাংলা
                          </button>
                        </div>
                      </div>

                      {/* Theme */}
                      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111C31] p-4 flex items-center justify-between gap-3">
                        <span className="font-semibold text-slate-900 dark:text-white">
                          Theme
                        </span>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setDarkMode(true)}
                            className={`rounded-lg px-3 py-1.5 font-semibold transition-colors ${
                              darkMode
                                ? 'bg-emerald-600 text-white'
                                : 'border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                            }`}
                          >
                            Dark
                          </button>
                          <button
                            type="button"
                            onClick={() => setDarkMode(false)}
                            className={`rounded-lg px-3 py-1.5 font-semibold transition-colors ${
                              !darkMode
                                ? 'bg-emerald-600 text-white'
                                : 'border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                            }`}
                          >
                            Light
                          </button>
                        </div>
                      </div>
                    </div>

                    {/* Exclusions (Trusted Paths) */}
                    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111C31] p-4 space-y-3 text-xs">
                      <div className="font-semibold text-slate-900 dark:text-white">
                        Exclusions (Trusted Paths)
                      </div>
                      <div className="flex gap-2">
                        <input
                          type="text"
                          value={newExclusionPath}
                          onChange={(e) => setNewExclusionPath(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') addExclusion();
                          }}
                          placeholder="C:\Folder\TrustedApp"
                          className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
                        />
                        <button
                          type="button"
                          onClick={addExclusion}
                          className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500"
                        >
                          <Plus className="h-3.5 w-3.5" />
                          <span>Add</span>
                        </button>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {exclusions.map((item) => (
                          <span
                            key={item}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-slate-700 dark:text-slate-200"
                          >
                            <span>{item}</span>
                            <button
                              type="button"
                              aria-label={`Remove ${item}`}
                              onClick={() => removeExclusion(item)}
                              className="text-slate-400 hover:text-red-500"
                            >
                              <X className="h-3 w-3" />
                            </button>
                          </span>
                        ))}
                      </div>
                    </div>

                    {/* Hidden Diagnostic Self-Test */}
                    <div className="border-t border-slate-200 dark:border-slate-800 pt-3">
                      <button
                        type="button"
                        onClick={() => setShowDiagnostics((v) => !v)}
                        className="text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200"
                      >
                        {showDiagnostics ? 'Hide Diagnostics' : 'Advanced Diagnostics'}
                      </button>
                      {showDiagnostics && (
                        <div className="mt-3 flex items-center justify-between rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1220] px-4 py-3 text-xs">
                          <span className="text-slate-700 dark:text-slate-300">
                            Engine Self-Test (Harmless EICAR Check)
                          </span>
                          <button
                            type="button"
                            onClick={runDiagnosticSelfTest}
                            className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 font-semibold text-slate-800 dark:text-slate-200 hover:border-emerald-500"
                          >
                            Run Self-Test
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>

        {/* Core Protection Highlights */}
        <section id="modules" className="mt-20">
          <div className="max-w-2xl">
            <h2 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white sm:text-3xl">
              Lightweight Protection Built for Windows
            </h2>
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
              Quiet background security designed for Windows 10 &amp; 11 with zero lag and zero telemetry.
            </p>
          </div>

          <div className="mt-8 grid grid-cols-1 md:grid-cols-3 gap-5">
            <div className="md:col-span-2 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] p-6">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                <ScanSearch className="h-4 w-4" />
                <span>Zero-Lag Scanner &amp; Silent Auto-Updates</span>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Runs background scans at low CPU priority so games and fullscreen apps stay smooth, while refreshing threat definitions silently every 30 minutes with full offline protection.
              </p>
            </div>

            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] p-6">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                <Usb className="h-4 w-4" />
                <span>USB Auto-Heal &amp; Vaccine</span>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Scans newly plugged USB drives automatically, removes shortcut malware, unhides missing folders, and immunizes flash drives.
              </p>
            </div>

            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] p-6">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                <Globe className="h-4 w-4" />
                <span>Safe DNS &amp; Web Shield</span>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                One-click Safe DNS (1.1.1.2 / 9.9.9.9) with instant DHCP restore, Chrome &amp; Edge phishing protection, and a reversible malware site blocker.
              </p>
            </div>

            <div className="md:col-span-2 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] p-6">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                <HardDrive className="h-4 w-4" />
                <span>Ransomware Shield &amp; System File Safety</span>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Monitors personal folders like Desktop, Documents, and Pictures against sudden encryption attacks while strictly verifying signatures so official Windows system files stay protected.
              </p>
            </div>
          </div>
        </section>

        {/* Direct GitHub Release Packages */}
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
                Official Windows 10 &amp; 11 installers and portable editions with verified SHA-256 checksums.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <a
                href="https://github.com/fenibdnew/KIRON-PROHORI/releases/latest/download/KIRON-PROHORI-Setup-x64.exe"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-5 py-3 text-sm font-semibold text-white hover:bg-emerald-500 transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="h-4 w-4" />
                <span>Download Setup-x64.exe</span>
              </a>
              <a
                href="https://github.com/fenibdnew/KIRON-PROHORI/releases/latest"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-3 text-xs font-medium text-slate-800 dark:text-slate-200 hover:border-emerald-500 transition-colors whitespace-nowrap shrink-0"
              >
                <span>All Releases</span>
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
          </div>

          <div className="mt-6 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 border-t border-slate-200 dark:border-slate-800 pt-6 text-xs">
            {[
              { name: 'KIRON-PROHORI-Setup-x64.exe', meta: 'Windows 10/11 x64 Installer + Uninstaller' },
              { name: 'KIRON-PROHORI-Portable-win-x64.zip', meta: 'Self-contained x64 Portable Archive' },
              { name: 'KIRON-PROHORI-Portable-win-x86.zip', meta: 'Windows 10 32-bit Portable Archive' },
              { name: 'KIRON-PROHORI-Browser-Extension-MV3.zip', meta: 'Chrome & Edge Browser Shield' },
              { name: 'SHA256SUMS.txt', meta: 'Verified SHA-256 Checksum Manifest' },
              { name: 'Release-Notes.txt', meta: 'Official v2.0.0 Release Notes' },
              { name: 'User-Guide.txt', meta: 'Quick Start & Installation Guide' },
            ].map((pkg) => (
              <a
                key={pkg.name}
                href={`https://github.com/fenibdnew/KIRON-PROHORI/releases/latest/download/${pkg.name}`}
                target="_blank"
                rel="noopener noreferrer"
                className="group rounded-xl border border-slate-200 dark:border-slate-800 p-3.5 space-y-1 hover:border-emerald-500 transition-colors block"
              >
                <div className="flex items-center gap-1.5 font-mono font-semibold text-slate-900 dark:text-slate-100 group-hover:text-emerald-600 dark:group-hover:text-emerald-400">
                  <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  <span className="truncate">{pkg.name}</span>
                </div>
                <p className="text-slate-500 dark:text-slate-400">{pkg.meta}</p>
              </a>
            ))}
          </div>
        </section>

        {/* MIT License Footer */}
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
