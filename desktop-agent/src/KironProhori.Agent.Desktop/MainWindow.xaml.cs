using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Media;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using KironProhori.Agent.Core.BrowserProtection;
using KironProhori.Agent.Core.Certificates;
using KironProhori.Agent.Core.Diagnostics;
using KironProhori.Agent.Core.Exclusions;
using KironProhori.Agent.Core.Localization;
using KironProhori.Agent.Core.Models;
using KironProhori.Agent.Core.Notifications;
using KironProhori.Agent.Core.Performance;
using KironProhori.Agent.Core.Quarantine;
using KironProhori.Agent.Core.Realtime;
using KironProhori.Agent.Core.Scanning;
using KironProhori.Agent.Core.Updates;
using KironProhori.Agent.Core.WindowsSecurity;

namespace KironProhori.Agent.Desktop;

public partial class MainWindow : Window
{
    private readonly ExclusionManager _exclusionManager;
    private readonly PerformanceProtectionGuard _performanceGuard;
    private readonly SmartNotificationManager _notificationManager;
    private readonly SecureUpdateManager _updateManager;
    private readonly ErrorDiagnosticsManager _diagnosticsManager;
    private readonly ModularScanPipeline _scanPipeline;
    private readonly QuarantineManager _quarantineManager;
    private readonly WindowsSecurityMonitor _windowsSecurityMonitor;
    private readonly RealTimeFileProtectionMonitor _realTimeMonitor;
    private readonly NativeMessagingDownloadGuard _browserDownloadGuard;
    private readonly RansomwareShieldMonitor _ransomwareShield;
    private readonly PrivacyProtectionMonitor _privacyMonitor;
    private readonly SafeBankingProtectionModule _safeBankingModule;
    private readonly EmailAttachmentSecurityScanner _emailAttachmentScanner;
    private readonly PrivacyFirstCloudThreatIntelligenceService _cloudIntelService;
    private readonly LocalSecurityAuditRepository _auditRepository;
    private readonly ProcessAndMemorySecurityInspector _processInspector;
    private readonly SystemCleanupPreviewInspector _cleanupInspector;
    private readonly LiveRunningProcessGuard _liveProcessGuard;
    private readonly WindowsPersistenceAuditor _persistenceAuditor;
    private readonly ProcessNetworkConnectionMapper _networkMapper;
    private readonly HomeWifiAndRouterAuditor _wifiAuditor;
    private readonly AutoNeutralizeGuard _autoNeutralizeGuard;
    private readonly WindowsHostsMalwareBlocker _hostsBlocker;
    private readonly SystemSecurityHardeningAuditor _hardeningAuditor;
    private readonly LiveSilentAutoUpdater _silentAutoUpdater;
    private readonly SafeDnsProtectionGuard _safeDnsGuard;
    private readonly StartupImpactGuard _startupImpactGuard;
    private readonly DigitalMagicCertificateManager _certificateManager;
    private GeneratedDigitalCertificate? _lastGeneratedCertificate;
    private readonly System.Windows.Threading.DispatcherTimer _toastTimer;
    private readonly System.Windows.Threading.DispatcherTimer _trayRelativeTimeTimer;
    private bool _gamingSilentModeEnabled;
    private SafeDnsProviderProfile _selectedSafeDnsProfile = SafeDnsProviderProfile.AutomaticDhcp;

    private readonly string _localAppDataDir;
    private readonly string _uiPreferencesFilePath;
    private readonly List<ScanFinding> _currentFindings = new();
    private readonly List<ScanReport> _scanHistory = new();
    private List<QuarantineEntry> _currentQuarantineItems = new();
    private readonly HashSet<string> _knownRemovableDrives = new(StringComparer.OrdinalIgnoreCase);
    private readonly CancellationTokenSource _appShutdownCts = new();
    private CancellationTokenSource? _activeScanCts;
    private System.Windows.Forms.NotifyIcon? _systemTrayNotifyIcon;
    private System.Windows.Forms.ToolStripMenuItem? _trayUpdateStatusMenuItem;
    private System.Windows.Forms.ToolStripMenuItem? _trayPauseProtectionMenuItem;
    private System.Windows.Threading.DispatcherTimer? _protectionPauseTimer;
    private bool _isProtectionPaused15m;
    private LiveAutoUpdaterStatusSnapshot? _serviceLiveUpdateSnapshot;
    private bool _isServicePipeConnected;
    private const string ServiceIpcNamedPipeName = "KironProhori.SecurityService.Ipc.v1";

    private const int WmDeviceChange = 0x0219;
    private const int DbtDeviceArrival = 0x8000;
    private const int DbtDevNodesChanged = 0x0007;

    // Default Theme: Light Minimal Glass (#F3F8F6) with Bengal Emerald (#006A4E / #10B981) Accents
    private bool _isDarkTheme = false;
    private string _currentLanguage = "en";
    private bool _minimizeToTrayOnClose = true;
    private bool _hasCompletedFirstRunWelcome;
    private bool _isExplicitExitRequested;

    private bool IsBengaliLanguage => string.Equals(_currentLanguage, "bn", StringComparison.OrdinalIgnoreCase);

    public MainWindow()
    {
        InitializeComponent();

        // Respect Windows Taskbar work area so the window never hides behind the taskbar
        ApplyWorkAreaBounds();
        StateChanged += OnWindowStateChanged;
        Closing += OnMainWindowClosing;
        Closed += OnMainWindowClosed;

        _localAppDataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "KironProhori"
        );
        Directory.CreateDirectory(_localAppDataDir);
        _uiPreferencesFilePath = Path.Combine(_localAppDataDir, "ui-preferences.json");

        _exclusionManager = new ExclusionManager(Path.Combine(_localAppDataDir, "Exclusions"));
        _performanceGuard = new PerformanceProtectionGuard();
        _notificationManager = new SmartNotificationManager();
        _updateManager = new SecureUpdateManager(Path.Combine(_localAppDataDir, "Updates"));
        _diagnosticsManager = new ErrorDiagnosticsManager(_localAppDataDir);

        _scanPipeline = new ModularScanPipeline(
            engines: null,
            exclusionManager: _exclusionManager,
            performanceGuard: _performanceGuard,
            notificationManager: _notificationManager
        );

        _quarantineManager = new QuarantineManager(
            Path.Combine(_localAppDataDir, "Quarantine"),
            _exclusionManager
        );
        _windowsSecurityMonitor = new WindowsSecurityMonitor();
        _realTimeMonitor = new RealTimeFileProtectionMonitor(
            _scanPipeline,
            _exclusionManager,
            _notificationManager
        );
        _browserDownloadGuard = new NativeMessagingDownloadGuard(
            _scanPipeline,
            _exclusionManager,
            _quarantineManager,
            _notificationManager
        );
        _ransomwareShield = new RansomwareShieldMonitor(_notificationManager);
        _privacyMonitor = new PrivacyProtectionMonitor();
        _safeBankingModule = new SafeBankingProtectionModule(_browserDownloadGuard);
        _emailAttachmentScanner = new EmailAttachmentSecurityScanner(_scanPipeline);
        _cloudIntelService = new PrivacyFirstCloudThreatIntelligenceService(null, _updateManager);
        _auditRepository = new LocalSecurityAuditRepository(Path.Combine(_localAppDataDir, "Database", "security-audit-db.json"));
        _processInspector = new ProcessAndMemorySecurityInspector();
        _cleanupInspector = new SystemCleanupPreviewInspector();
        _liveProcessGuard = new LiveRunningProcessGuard();
        _persistenceAuditor = new WindowsPersistenceAuditor();
        _networkMapper = new ProcessNetworkConnectionMapper();
        _wifiAuditor = new HomeWifiAndRouterAuditor();
        _autoNeutralizeGuard = new AutoNeutralizeGuard();
        _hostsBlocker = new WindowsHostsMalwareBlocker();
        _hardeningAuditor = new SystemSecurityHardeningAuditor();
        _silentAutoUpdater = new LiveSilentAutoUpdater(
            _scanPipeline,
            _notificationManager,
            Path.Combine(_localAppDataDir, "Updates"));
        _safeDnsGuard = new SafeDnsProtectionGuard(Path.Combine(_localAppDataDir, "Network"));
        _startupImpactGuard = new StartupImpactGuard(_persistenceAuditor);
        _certificateManager = new DigitalMagicCertificateManager(Path.Combine(_localAppDataDir, "Certificate"));

        _toastTimer = new System.Windows.Threading.DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(3.2)
        };
        _toastTimer.Tick += (_, _) =>
        {
            _toastTimer.Stop();
            if (ActionToastBorder != null)
            {
                ActionToastBorder.Visibility = Visibility.Collapsed;
            }
        };

        _trayRelativeTimeTimer = new System.Windows.Threading.DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(60)
        };
        _trayRelativeTimeTimer.Tick += (_, _) => RefreshLiveUpdateUiAndTray();

        _silentAutoUpdater.StatusChanged += _ =>
        {
            Dispatcher.BeginInvoke(new Action(RefreshLiveUpdateUiAndTray));
        };

        LoadLocalUiPreferences();
        ApplyThemePalette();
        ApplyMinimalLabelsForCurrentLanguage();
        UpdateEcoPowerModeBadgeAndLabels();
        InitializeSystemTrayCompanion();
        RefreshLiveUpdateUiAndTray();
        ShowActiveWorkspaceView(showDashboardHero: true);

        // Show First-Run Light Minimal Glass Welcome Screen on first launch only (unless launched via Explorer Right-Click --scan-path)
        if (!_hasCompletedFirstRunWelcome && string.IsNullOrWhiteSpace(App.InitialScanTargetPath))
        {
            FirstRunWelcomeOverlayPanel.Visibility = Visibility.Visible;
        }

        SourceInitialized += OnWindowSourceInitialized;

        Loaded += async (_, _) =>
        {
            ApplyWorkAreaBounds();
            SeedInitialRemovableDrivesSnapshot();
            _trayRelativeTimeTimer.Start();
            _ = StartContextMenuScanPipeServerAsync(_appShutdownCts.Token);
            _ = MonitorUsbDriveArrivalsAsync(_appShutdownCts.Token);
            _ = RunResidentLiveAutoUpdateSyncLoopAsync(_appShutdownCts.Token);

            await RefreshWindowsSecurityPostureAsync();
            await RefreshQuarantineVaultAsync();
            try
            {
                _certificateManager.RecordDailyCheckpointAndGetStreak();
            }
            catch
            {
                // Optional certificate checkpoint ledger must never disrupt antivirus startup
            }
            UpdateHeroProtectionBannerState();
            RefreshLiveUpdateUiAndTray();

            var platformCompat = WindowsPlatformCompatibilityDetector.DetectCurrentPlatform();
            await _auditRepository.AppendAuditRecordAsync(
                moduleName: "PHASE_01_FOUNDATION_DESKTOP",
                eventType: "DESKTOP_UI_STARTUP",
                threatOrEventName: "KironProhoriDesktopStarted",
                targetPathOrSource: platformCompat.DetectedWindowsGeneration,
                sha256Hash: "N/A",
                disposition: ThreatLifecycleDisposition.Detected,
                engineUsed: "KironProhori.DesktopUI",
                details: $"OS={platformCompat.DetectedWindowsGeneration}; Arch={platformCompat.OsArchitecture}; Supported={platformCompat.IsSupportedWindowsConfiguration}");

            if (!string.IsNullOrWhiteSpace(App.InitialScanTargetPath))
            {
                await RunExplorerContextMenuScanAsync(App.InitialScanTargetPath);
            }
            else if (App.StartMinimizedToTray)
            {
                MinimizeSmoothlyToSystemTray();
            }
        };
    }

    // =========================================================================
    // 1. LOCAL UI PREFERENCES & FIRST-RUN WELCOME SCREEN PERSISTENCE
    // =========================================================================

    private sealed class LocalUiPreferences
    {
        public int ThemeSchemaVersion { get; set; } = 4;
        public bool IsDarkTheme { get; set; } = false;
        public string Language { get; set; } = "en";
        public bool MinimizeToTrayOnClose { get; set; } = true;
        public bool EcoPowerModeEnabled { get; set; } = true;
        public bool HasCompletedFirstRunWelcome { get; set; }
    }

    private void LoadLocalUiPreferences()
    {
        // Default to Light Minimal Glass (#F3F8F6) on startup
        _isDarkTheme = false;

        try
        {
            if (!File.Exists(_uiPreferencesFilePath))
            {
                return;
            }

            var json = File.ReadAllText(_uiPreferencesFilePath);
            var prefs = JsonSerializer.Deserialize<LocalUiPreferences>(json);
            if (prefs == null)
            {
                return;
            }

            // Apply saved theme if written by V4+ schema; otherwise default to Light Minimal Glass (#F3F8F6)
            _isDarkTheme = prefs.ThemeSchemaVersion >= 4 ? prefs.IsDarkTheme : false;
            _currentLanguage = string.Equals(prefs.Language, "bn", StringComparison.OrdinalIgnoreCase) ? "bn" : "en";
            _minimizeToTrayOnClose = prefs.MinimizeToTrayOnClose;
            _performanceGuard.SetEcoPowerMode(prefs.EcoPowerModeEnabled);
            _hasCompletedFirstRunWelcome = prefs.HasCompletedFirstRunWelcome;
        }
        catch
        {
            // Safe default: Light Minimal Glass (#F3F8F6), English, Eco-Power Mode enabled
            _isDarkTheme = false;
        }
    }

    private void SaveLocalUiPreferences()
    {
        try
        {
            var prefs = new LocalUiPreferences
            {
                ThemeSchemaVersion = 4,
                IsDarkTheme = _isDarkTheme,
                Language = _currentLanguage,
                MinimizeToTrayOnClose = _minimizeToTrayOnClose,
                EcoPowerModeEnabled = _performanceGuard.EcoPowerModeEnabled,
                HasCompletedFirstRunWelcome = _hasCompletedFirstRunWelcome
            };
            var json = JsonSerializer.Serialize(prefs, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_uiPreferencesFilePath, json);
        }
        catch
        {
            // Ignore non-fatal local disk write failure
        }
    }

    private void OnDismissWelcomeGetStartedClick(object sender, RoutedEventArgs e)
    {
        _hasCompletedFirstRunWelcome = true;
        FirstRunWelcomeOverlayPanel.Visibility = Visibility.Collapsed;
        SaveLocalUiPreferences();
        StatusFooterText.Text = "Welcome to KIRON PROHORI · Light Minimal Glass Dashboard ready.";
    }

    private void OnShowWelcomeScreenClick(object sender, RoutedEventArgs e)
    {
        _hasCompletedFirstRunWelcome = false;
        SaveLocalUiPreferences();
        FirstRunWelcomeOverlayPanel.Visibility = Visibility.Visible;
    }

    // =========================================================================
    // 2. CUSTOM WINDOW CHROME, WORK-AREA BOUNDS & SYSTEM TRAY INTEGRATION
    // =========================================================================

    private void ApplyWorkAreaBounds()
    {
        var workArea = SystemParameters.WorkArea;
        MaxHeight = workArea.Height;
        MaxWidth = workArea.Width;

        if (Width > workArea.Width)
        {
            Width = Math.Max(MinWidth, workArea.Width - 24);
        }

        if (Height > workArea.Height)
        {
            Height = Math.Max(MinHeight, workArea.Height - 24);
        }
    }

    private void OnTitleBarMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2)
        {
            ToggleMaximizeRestore();
            return;
        }

        if (e.LeftButton == MouseButtonState.Pressed)
        {
            try
            {
                DragMove();
            }
            catch
            {
                // Ignore transient DragMove exception if mouse button released mid-frame
            }
        }
    }

    private void OnMinimizeWindowClick(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState.Minimized;
    }

    private void OnMaximizeRestoreWindowClick(object sender, RoutedEventArgs e)
    {
        ToggleMaximizeRestore();
    }

    private void ToggleMaximizeRestore()
    {
        ApplyWorkAreaBounds();
        WindowState = WindowState == WindowState.Maximized
            ? WindowState.Normal
            : WindowState.Maximized;
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        if (MaximizeRestoreWindowBtn != null)
        {
            MaximizeRestoreWindowBtn.Content = WindowState == WindowState.Maximized ? "❐" : "□";
        }
    }

    private void OnCloseWindowClick(object sender, RoutedEventArgs e)
    {
        if (_minimizeToTrayOnClose && _systemTrayNotifyIcon != null)
        {
            MinimizeSmoothlyToSystemTray();
            return;
        }

        _isExplicitExitRequested = true;
        Close();
    }

    private void OnMainWindowClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (!_isExplicitExitRequested && _minimizeToTrayOnClose && _systemTrayNotifyIcon != null)
        {
            e.Cancel = true;
            MinimizeSmoothlyToSystemTray();
        }
    }

    private void MinimizeSmoothlyToSystemTray()
    {
        if (_systemTrayNotifyIcon == null)
        {
            WindowState = WindowState.Minimized;
            return;
        }

        Hide();
        _systemTrayNotifyIcon.Visible = true;
        _systemTrayNotifyIcon.ShowBalloonTip(
            2000,
            "KIRON PROHORI — Windows Security",
            "KIRON PROHORI is protecting quietly in the system tray. Right-click or double-click the shield icon anytime.",
            System.Windows.Forms.ToolTipIcon.Info
        );
    }

    private void OnToggleCloseToTrayBehaviorClick(object sender, RoutedEventArgs e)
    {
        _minimizeToTrayOnClose = !_minimizeToTrayOnClose;
        SaveLocalUiPreferences();
        UpdateSettingsCardLabels();
        StatusFooterText.Text = _minimizeToTrayOnClose
            ? "Close button minimizes to System Tray"
            : "Close button exits application";
        ShowActionToast(_minimizeToTrayOnClose ? "Close -> System Tray" : "Close -> Exit App");
    }

    private void InitializeSystemTrayCompanion()
    {
        try
        {
            var trayMenu = new System.Windows.Forms.ContextMenuStrip();
            trayMenu.Opening += (_, _) => RefreshLiveUpdateUiAndTray();

            trayMenu.Items.Add("Open KIRON PROHORI", null, (_, _) => RestoreFromSystemTray());
            trayMenu.Items.Add("Quick Scan", null, (_, _) =>
            {
                RestoreFromSystemTray();
                OnQuickScanClick(this, new RoutedEventArgs());
            });

            _trayUpdateStatusMenuItem = new System.Windows.Forms.ToolStripMenuItem(
                "Auto-Update On · just now",
                null,
                (_, _) =>
                {
                    RestoreFromSystemTray();
                    Dispatcher.Invoke(() => OnSettingsViewClick(this, new RoutedEventArgs()));
                }
            );
            trayMenu.Items.Add(_trayUpdateStatusMenuItem);

            trayMenu.Items.Add("Check for Updates", null, (_, _) =>
            {
                Dispatcher.Invoke(() =>
                {
                    _ = RunManualLiveUpdateCheckAsync(openSettingsView: false, triggeredFromTray: true);
                });
            });

            _trayPauseProtectionMenuItem = new System.Windows.Forms.ToolStripMenuItem(
                "Pause Protection (15m)",
                null,
                (_, _) => Dispatcher.Invoke(TogglePauseProtectionFromTray)
            );
            trayMenu.Items.Add(_trayPauseProtectionMenuItem);

            trayMenu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
            trayMenu.Items.Add("Exit", null, (_, _) =>
            {
                _isExplicitExitRequested = true;
                Dispatcher.Invoke(Close);
            });

            System.Drawing.Icon trayIcon = System.Drawing.SystemIcons.Shield;
            var icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "KironProhori.ico");
            var rootIcoPath = Path.Combine(AppContext.BaseDirectory, "KironProhori.ico");
            if (File.Exists(icoPath))
            {
                trayIcon = new System.Drawing.Icon(icoPath);
            }
            else if (File.Exists(rootIcoPath))
            {
                trayIcon = new System.Drawing.Icon(rootIcoPath);
            }
            else
            {
                var resourceStream = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/Assets/KironProhori.ico"));
                if (resourceStream?.Stream != null)
                {
                    trayIcon = new System.Drawing.Icon(resourceStream.Stream);
                }
            }

            _systemTrayNotifyIcon = new System.Windows.Forms.NotifyIcon
            {
                Text = "KIRON PROHORI • Auto-Update Active",
                Icon = trayIcon,
                ContextMenuStrip = trayMenu,
                Visible = true
            };
            _systemTrayNotifyIcon.DoubleClick += (_, _) => RestoreFromSystemTray();
        }
        catch
        {
            // Headless/CI runner fallback where Explorer shell tray is unavailable
        }
    }

    private void RestoreFromSystemTray()
    {
        Dispatcher.Invoke(() =>
        {
            Show();
            if (WindowState == WindowState.Minimized)
            {
                WindowState = WindowState.Normal;
            }
            Activate();
        });
    }

    private void TogglePauseProtectionFromTray()
    {
        if (!_isProtectionPaused15m)
        {
            _isProtectionPaused15m = true;
            if (_realTimeMonitor.IsMonitoringActive)
            {
                _realTimeMonitor.StopMonitoring();
            }

            _protectionPauseTimer?.Stop();
            _protectionPauseTimer = new System.Windows.Threading.DispatcherTimer
            {
                Interval = TimeSpan.FromMinutes(15)
            };
            _protectionPauseTimer.Tick += (_, _) =>
            {
                _protectionPauseTimer.Stop();
                if (_isProtectionPaused15m)
                {
                    TogglePauseProtectionFromTray();
                }
            };
            _protectionPauseTimer.Start();

            if (_trayPauseProtectionMenuItem != null)
            {
                _trayPauseProtectionMenuItem.Text = "Resume Protection";
            }
            UpdateHeroProtectionBannerState();
            ShowActionToast("Protection paused for 15 minutes", isWarning: true);
        }
        else
        {
            _isProtectionPaused15m = false;
            _protectionPauseTimer?.Stop();
            if (!_realTimeMonitor.IsMonitoringActive)
            {
                _realTimeMonitor.StartMonitoring();
            }
            if (_trayPauseProtectionMenuItem != null)
            {
                _trayPauseProtectionMenuItem.Text = "Pause Protection (15m)";
            }
            UpdateHeroProtectionBannerState();
            ShowActionToast("Protection resumed");
        }
    }

    private void OnMainWindowClosed(object? sender, EventArgs e)
    {
        _trayRelativeTimeTimer.Stop();
        _protectionPauseTimer?.Stop();
        _appShutdownCts.Cancel();
        _activeScanCts?.Cancel();
        _realTimeMonitor.Dispose();
        _ransomwareShield.Dispose();
        _silentAutoUpdater.Dispose();
        if (_systemTrayNotifyIcon != null)
        {
            _systemTrayNotifyIcon.Visible = false;
            _systemTrayNotifyIcon.Dispose();
            _systemTrayNotifyIcon = null;
        }
    }

    /// <summary>
    /// Silently keeps the Tray Companion and Settings screen synchronized with KironProhori.Agent.Service
    /// via local Named Pipe IPC (or runs the 30-minute BelowNormal ETag check directly in Portable mode).
    /// </summary>
    private async Task RunResidentLiveAutoUpdateSyncLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(8), cancellationToken).ConfigureAwait(false);

            while (!cancellationToken.IsCancellationRequested)
            {
                var serviceSnap = await TryQueryServiceIpcAsync<LiveAutoUpdaterStatusSnapshot>("GET_UPDATE_STATUS", cancellationToken)
                    .ConfigureAwait(false);

                if (serviceSnap != null)
                {
                    _serviceLiveUpdateSnapshot = serviceSnap;
                    _isServicePipeConnected = true;
                    _ = Dispatcher.BeginInvoke(new Action(RefreshLiveUpdateUiAndTray));
                }
                else
                {
                    _isServicePipeConnected = false;
                    try
                    {
                        await _silentAutoUpdater.RunSilentUpdateCycleAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch
                    {
                        // Offline fallback stays silent and keeps local protection active
                    }

                    _ = Dispatcher.BeginInvoke(new Action(RefreshLiveUpdateUiAndTray));
                }

                await Task.Delay(LiveSilentAutoUpdater.DefaultCheckInterval, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Normal exit
        }
    }

    private static async Task<T?> TryQueryServiceIpcAsync<T>(string command, CancellationToken cancellationToken)
        where T : class
    {
        try
        {
            using var client = new NamedPipeClientStream(".", ServiceIpcNamedPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(450, cancellationToken).ConfigureAwait(false);

            using var writer = new StreamWriter(client, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };
            using var reader = new StreamReader(client, Encoding.UTF8, leaveOpen: true);

            await writer.WriteLineAsync(command.AsMemory(), cancellationToken).ConfigureAwait(false);
            string? responseJson = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(responseJson))
            {
                return null;
            }

            return JsonSerializer.Deserialize<T>(
                responseJson,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch
        {
            return null;
        }
    }

    private LiveAutoUpdaterStatusSnapshot GetActiveLiveUpdateSnapshot() =>
        _isServicePipeConnected && _serviceLiveUpdateSnapshot != null
            ? _serviceLiveUpdateSnapshot
            : _silentAutoUpdater.GetStatusSnapshot();

    private void RefreshLiveUpdateUiAndTray()
    {
        var snap = GetActiveLiveUpdateSnapshot();
        string relativeText = LiveSilentAutoUpdater.FormatRelativeTimestamp(snap.LastDefinitionsAddedAtUtc);
        string compactAge = LiveSilentAutoUpdater.FormatCompactRelativeAge(snap.LastDefinitionsAddedAtUtc);
        string localTimeText = snap.LastDefinitionsAddedAtUtc.HasValue
            ? snap.LastDefinitionsAddedAtUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
            : DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm");

        string dynamicTrayStatus = snap.CurrentState switch
        {
            LiveAutoUpdateState.AutoUpdateRunning => "Auto-Update Running · Checking...",
            LiveAutoUpdateState.ImportantUpdateAvailable => $"Update Ready · {snap.LatestKnownAppVersion}",
            _ => $"Auto-Update On · {compactAge}"
        };

        if (_trayUpdateStatusMenuItem != null)
        {
            _trayUpdateStatusMenuItem.Text = dynamicTrayStatus;
        }
        if (_trayPauseProtectionMenuItem != null)
        {
            _trayPauseProtectionMenuItem.Text = _isProtectionPaused15m ? "Resume Protection" : "Pause Protection (15m)";
        }

        if (_systemTrayNotifyIcon != null)
        {
            string tooltip = $"KIRON PROHORI • {snap.CurrentStateLabel} ({compactAge})";
            _systemTrayNotifyIcon.Text = tooltip.Length <= 63 ? tooltip : tooltip[..63];
        }

        if (SettingsUpdateStateBadgeText != null)
        {
            SettingsUpdateStateBadgeText.Text = snap.CurrentStateLabel;
            SettingsUpdateStateBadgeText.Foreground = CreateBrush(snap.CurrentState switch
            {
                LiveAutoUpdateState.ImportantUpdateAvailable => "#F59E0B",
                LiveAutoUpdateState.AutoUpdateRunning => "#38BDF8",
                _ => "#10B981"
            });
        }

        if (SettingsUpdateBannerText != null)
        {
            SettingsUpdateBannerText.Text = snap.CurrentState switch
            {
                LiveAutoUpdateState.AutoUpdateRunning => "Auto-Update Running — Verifying GitHub threat feeds (BelowNormal priority)...",
                LiveAutoUpdateState.ImportantUpdateAvailable => $"Important Update Available ({snap.LatestKnownAppVersion}) — Verified Installer Ready",
                _ => "System is Up to Date (Auto-Update Active)"
            };
        }

        if (SettingsLastUpdatedTimeText != null)
        {
            string modeLabel = _isServicePipeConnected ? "Service Connected" : "30m ETag Silent Auto-Update";
            SettingsLastUpdatedTimeText.Text = $"{relativeText} (Local: {localTimeText}) · Pack {snap.AppliedDefinitionsVersion} · {modeLabel}";
        }

        if (SettingsDefeatedThreatsListBox != null)
        {
            SettingsDefeatedThreatsListBox.Items.Clear();
            var families = snap.DefeatedMalwareFamilies is { Count: > 0 }
                ? snap.DefeatedMalwareFamilies
                : LiveSilentAutoUpdater.BaselineDefeatedMalwareFamilies;
            foreach (var family in families)
            {
                SettingsDefeatedThreatsListBox.Items.Add($"✓ {family}");
            }
        }

        if (SettingsUpdateHistoryListBox != null)
        {
            SettingsUpdateHistoryListBox.Items.Clear();
            var history = snap.UpdateHistory;
            if (history is { Count: > 0 })
            {
                foreach (var entry in history.Take(8))
                {
                    string rel = LiveSilentAutoUpdater.FormatRelativeTimestamp(entry.AddedAtUtc);
                    string loc = entry.AddedAtUtc.ToLocalTime().ToString("HH:mm");
                    SettingsUpdateHistoryListBox.Items.Add(
                        $"{entry.PackVersion} · {rel} ({loc}) · {entry.TriggerSource} · {entry.DefeatedMalwareFamilies.Count} threat families");
                }
            }
            else
            {
                SettingsUpdateHistoryListBox.Items.Add("Built-in baseline definitions active (Auto-Update Active).");
            }
        }
    }

    // =========================================================================
    // 2B. WINDOWS EXPLORER RIGHT-CLICK (--scan-path) & AUTO USB ARRIVAL WATCHER
    // =========================================================================

    private void OnWindowSourceInitialized(object? sender, EventArgs e)
    {
        try
        {
            var handle = new WindowInteropHelper(this).Handle;
            if (handle != IntPtr.Zero)
            {
                HwndSource.FromHwnd(handle)?.AddHook(WndProc);
            }
        }
        catch
        {
            // Safe fallback on non-Win32 test host
        }
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WmDeviceChange)
        {
            int eventCode = wParam.ToInt32();
            if (eventCode == DbtDeviceArrival || eventCode == DbtDevNodesChanged)
            {
                _ = CheckForNewlyArrivedUsbDrivesAsync();
            }
        }
        return IntPtr.Zero;
    }

    private void SeedInitialRemovableDrivesSnapshot()
    {
        _knownRemovableDrives.Clear();
        foreach (var drive in ModularScanPipeline.GetRemovableUsbDrives())
        {
            _knownRemovableDrives.Add(drive.RootDirectory.FullName);
        }
    }

    private async Task MonitorUsbDriveArrivalsAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(2.5), cancellationToken);
                await CheckForNewlyArrivedUsbDrivesAsync();
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Ignore transient volume enumeration error
            }
        }
    }

    private async Task CheckForNewlyArrivedUsbDrivesAsync()
    {
        var currentDrives = ModularScanPipeline.GetRemovableUsbDrives()
            .Select(d => d.RootDirectory.FullName)
            .ToList();

        // Remove unplugged drives from tracked set
        _knownRemovableDrives.RemoveWhere(known =>
            !currentDrives.Contains(known, StringComparer.OrdinalIgnoreCase));

        foreach (var driveRoot in currentDrives)
        {
            if (_knownRemovableDrives.Add(driveRoot))
            {
                await HandleUsbDriveArrivalAsync(driveRoot);
            }
        }
    }

    /// <summary>
    /// Automatically invoked the moment a USB pendrive is plugged in:
    /// 1. Plays a soft, pleasant gentle chime.
    /// 2. Shows a tray notification: "USB Drive Detected (X:) — Scanning with KIRON PROHORI..."
    /// 3. Automatically un-hides folders hidden by USB shortcut viruses and scans the USB drive.
    /// 4. Shows a completion notification ("USB Safe" or "Threat Detected — Ready to Quarantine").
    /// </summary>
    public async Task HandleUsbDriveArrivalAsync(string driveRootPath)
    {
        string driveLabel = driveRootPath.TrimEnd('\\');
        PlayGentleChimeIfEnabled();

        ShowTrayNotification(
            "KIRON PROHORI — USB Protection",
            $"USB Drive Detected ({driveLabel}) — Scanning with KIRON PROHORI...",
            System.Windows.Forms.ToolTipIcon.Info);

        ShowActiveWorkspaceView(showScannerInspector: true, isScanTab: true);
        CurrentSectionTitle.Text = $"USB Auto-Scan ({driveLabel})";
        ActiveScanBannerTitle.Text = $"AUTOMATIC USB DRIVE SCAN — {driveLabel}";
        StatusFooterText.Text = $"USB Drive Detected ({driveLabel}) — Scanning and recovering hidden folders...";

        var recoveredFolders = ModularScanPipeline.RecoverHiddenUsbFolders(driveRootPath);
        await RunScanWorkflowAsync(ScanType.UsbDriveScan, new[] { driveRootPath });

        if (recoveredFolders.Count > 0)
        {
            foreach (var folder in recoveredFolders)
            {
                QuarantineListBox.Items.Insert(0, $"[USB FOLDER RECOVERED] Unhidden: {folder}");
            }
        }

        if (_currentFindings.Count == 0)
        {
            string recoveredNote = recoveredFolders.Count > 0
                ? $" · Recovered {recoveredFolders.Count} hidden folder(s)"
                : string.Empty;
            ShowTrayNotification(
                "KIRON PROHORI — USB Safe",
                $"USB Safe ({driveLabel}) — No malware detected{recoveredNote}.",
                System.Windows.Forms.ToolTipIcon.Info);
            StatusFooterText.Text = $"USB Safe ({driveLabel}) — Scan complete{recoveredNote}.";
        }
        else
        {
            ShowTrayNotification(
                "KIRON PROHORI — USB Threat Detected",
                $"Threat Detected on USB ({driveLabel}) — {_currentFindings.Count} item(s) ready to Quarantine.",
                System.Windows.Forms.ToolTipIcon.Warning);
        }
    }

    private void ShowTrayNotification(string title, string message, System.Windows.Forms.ToolTipIcon icon)
    {
        try
        {
            if (_systemTrayNotifyIcon != null)
            {
                _systemTrayNotifyIcon.Visible = true;
                _systemTrayNotifyIcon.ShowBalloonTip(2800, title, message, icon);
            }
        }
        catch
        {
            // Safe no-op in headless CI runner
        }
    }

    private async Task StartContextMenuScanPipeServerAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                using var server = new NamedPipeServerStream(
                    App.ScanPathNamedPipeName,
                    PipeDirection.In,
                    maxNumberOfServerInstances: 4,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);

                await server.WaitForConnectionAsync(cancellationToken);
                using var reader = new StreamReader(server, Encoding.UTF8);
                string forwardedPath = (await reader.ReadToEndAsync(cancellationToken)).Trim();

                if (!string.IsNullOrWhiteSpace(forwardedPath))
                {
                    await Dispatcher.InvokeAsync(async () =>
                    {
                        RestoreFromSystemTray();
                        await RunExplorerContextMenuScanAsync(forwardedPath);
                    });
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                await Task.Delay(400, cancellationToken);
            }
        }
    }

    /// <summary>
    /// Executes an immediate scan triggered from the Windows Explorer Right-Click Context Menu
    /// ("Scan with KIRON PROHORI" -> --scan-path "&lt;drive/folder/file&gt;").
    /// </summary>
    public async Task RunExplorerContextMenuScanAsync(string targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            return;
        }

        FirstRunWelcomeOverlayPanel.Visibility = Visibility.Collapsed;
        ShowActiveWorkspaceView(showScannerInspector: true, isScanTab: true);

        if (File.Exists(targetPath))
        {
            CurrentSectionTitle.Text = $"Explorer File Scan — {Path.GetFileName(targetPath)}";
            ActiveScanBannerTitle.Text = $"EXPLORER CONTEXT MENU FILE SCAN — {targetPath}";
            await RunSingleFileContextMenuScanAsync(targetPath);
            return;
        }

        if (Directory.Exists(targetPath))
        {
            bool isRemovableDrive = false;
            try
            {
                var root = Path.GetPathRoot(targetPath);
                if (!string.IsNullOrWhiteSpace(root))
                {
                    var di = new DriveInfo(root);
                    isRemovableDrive = di.DriveType == DriveType.Removable;
                }
            }
            catch
            {
                // Ignore DriveInfo parse error
            }

            if (isRemovableDrive)
            {
                await HandleUsbDriveArrivalAsync(targetPath);
            }
            else
            {
                CurrentSectionTitle.Text = $"Explorer Folder Scan — {targetPath}";
                ActiveScanBannerTitle.Text = $"EXPLORER CONTEXT MENU SCAN — {targetPath}";
                await RunScanWorkflowAsync(ScanType.CustomFolderScan, new[] { targetPath });
            }
            return;
        }

        ActiveScanLivePathText.Text = $"Target path not found: {targetPath}";
        StatusFooterText.Text = $"Cannot scan '{targetPath}' — path does not exist.";
    }

    private async Task RunSingleFileContextMenuScanAsync(string filePath)
    {
        _activeScanCts?.Cancel();
        _activeScanCts = new CancellationTokenSource();
        _scanPipeline.ResumeActiveScan();
        PauseResumeScanBtn.Content = "Pause Scan";

        ScanStateText.Text = " · RUNNING (Single File)";
        ScanProgressBar.IsIndeterminate = true;
        FindingsListBox.Items.Clear();
        _currentFindings.Clear();

        var progress = new Progress<ScanProgressUpdate>(report =>
        {
            ScanMetricsText.Text = $"{report.FilesScanned} scanned · {report.ThreatsFound} detections";
            ActiveScanLivePathText.Text = report.CurrentFilePath;
        });

        var summary = await _scanPipeline.ScanSingleFileAsync(filePath, progress, _activeScanCts.Token);
        _scanHistory.Insert(0, summary);
        ScanProgressBar.IsIndeterminate = false;
        ScanProgressBar.Value = 100;
        ScanStateText.Text = $" · COMPLETED ({summary.Findings.Count} detections)";
        ScanMetricsText.Text = $"{summary.TotalFilesScanned} scanned · {summary.Findings.Count} detections";
        ActiveScanLivePathText.Text = $"Completed in {summary.DurationSeconds:F2}s ({filePath})";

        foreach (var finding in summary.Findings)
        {
            _currentFindings.Add(finding);
            RenderFindingInList(finding);
        }

        if (summary.Findings.Count == 0)
        {
            FindingsListBox.Items.Add($"[CLEAN] No threats detected in '{filePath}'.");
        }
        else
        {
            PlayGentleChimeIfEnabled();
        }

        PopulateScanHistoryInInspector();
        UpdateHeroProtectionBannerState();
        StatusFooterText.Text = $"Finished scanning '{Path.GetFileName(filePath)}'.";
    }

    // =========================================================================
    // 3. VIEW SWITCHING ARCHITECTURE (HERO DASHBOARD + DEDICATED SUB-PAGES)
    // =========================================================================

    private void ShowActionToast(string message, bool isWarning = false, bool isError = false)
    {
        if (ActionToastBorder == null || ActionToastText == null)
        {
            return;
        }

        ActionToastText.Text = message;
        if (isError)
        {
            ActionToastBorder.Background = CreateBrush("#7F1D1D");
            ActionToastBorder.BorderBrush = CreateBrush("#EF4444");
        }
        else if (isWarning)
        {
            ActionToastBorder.Background = CreateBrush("#78350F");
            ActionToastBorder.BorderBrush = CreateBrush("#F59E0B");
        }
        else
        {
            ActionToastBorder.Background = CreateBrush("#064E3B");
            ActionToastBorder.BorderBrush = CreateBrush("#10B981");
        }

        ActionToastBorder.Visibility = Visibility.Visible;
        _toastTimer.Stop();
        _toastTimer.Start();
    }

    private void HighlightActiveRailButton(System.Windows.Controls.Button? activeBtn)
    {
        var allRailButtons = new[]
        {
            RailDashboardBtn,
            RailScanCenterBtn,
            RailRealtimeRansomBtn,
            RailWebGuardBtn,
            RailQuarantineBtn,
            RailPrivacyToolsBtn,
            RailUpdatesBtn,
            RailSettingsBtn
        };

        foreach (var btn in allRailButtons)
        {
            if (btn == null) continue;
            bool isSelected = ReferenceEquals(btn, activeBtn);
            btn.Background = isSelected ? CreateBrush("#1F10B981") : System.Windows.Media.Brushes.Transparent;
            btn.BorderBrush = isSelected ? CreateBrush("#4010B981") : System.Windows.Media.Brushes.Transparent;
        }
    }

    private void ShowActiveWorkspaceView(
        bool showDashboardHero = false,
        bool showScannerInspector = false,
        bool showSettings = false,
        bool showAbout = false,
        bool showCertificate = false,
        bool isScanTab = false,
        bool isWebDownloadTab = false,
        bool isQuarantineTab = false,
        bool isRealtimeTab = false,
        bool isShieldTab = false,
        bool isExclusionsFirewallTab = false,
        bool isUpdatesTab = false,
        bool isNotificationsTab = false)
    {
        DashboardHeroViewPanel.Visibility = showDashboardHero ? Visibility.Visible : Visibility.Collapsed;
        ScannerAndInspectorViewPanel.Visibility = showScannerInspector ? Visibility.Visible : Visibility.Collapsed;
        SettingsDedicatedViewPanel.Visibility = showSettings ? Visibility.Visible : Visibility.Collapsed;
        CertificateDedicatedViewPanel.Visibility = showCertificate ? Visibility.Visible : Visibility.Collapsed;
        AboutDedicatedViewPanel.Visibility = showAbout ? Visibility.Visible : Visibility.Collapsed;

        // Scan controls, progress bar, and left Detections box ONLY appear on Scan pages
        GlobalScanControlsToolbar.Visibility = isScanTab ? Visibility.Visible : Visibility.Collapsed;
        ScanProgressBar.Visibility = isScanTab ? Visibility.Visible : Visibility.Collapsed;
        ScanStateText.Visibility = isScanTab ? Visibility.Visible : Visibility.Collapsed;
        ScanMetricsText.Visibility = isScanTab ? Visibility.Visible : Visibility.Collapsed;

        if (isScanTab)
        {
            LeftScanDetectionsCardBorder.Visibility = Visibility.Visible;
            LeftDetectionsGridColumn.Width = new GridLength(1.25, GridUnitType.Star);
            RightInspectorGridColumn.Width = new GridLength(1.15, GridUnitType.Star);
            RightInspectorCardBorder.Margin = new Thickness(8, 0, 0, 0);
        }
        else
        {
            LeftScanDetectionsCardBorder.Visibility = Visibility.Collapsed;
            LeftDetectionsGridColumn.Width = new GridLength(0);
            RightInspectorGridColumn.Width = new GridLength(1, GridUnitType.Star);
            RightInspectorCardBorder.Margin = new Thickness(0);
        }

        bool showShieldStrip = isRealtimeTab || isShieldTab;
        ScanModesSubToolbar.Visibility = isScanTab ? Visibility.Visible : Visibility.Collapsed;
        WebAndDownloadSubToolbar.Visibility = isWebDownloadTab ? Visibility.Visible : Visibility.Collapsed;
        ShieldSubToolbar.Visibility = showShieldStrip ? Visibility.Visible : Visibility.Collapsed;
        ExclusionsAndFirewallSubToolbar.Visibility = isExclusionsFirewallTab ? Visibility.Visible : Visibility.Collapsed;
        UpdatesSubToolbar.Visibility = isUpdatesTab ? Visibility.Visible : Visibility.Collapsed;
        NotificationsSubToolbar.Visibility = isNotificationsTab ? Visibility.Visible : Visibility.Collapsed;

        // Restore & Permanent Delete ONLY appear inside Quarantine Vault
        QuarantineActionButtonsPanel.Visibility = isQuarantineTab ? Visibility.Visible : Visibility.Collapsed;

        // Highlight active left-rail icon button
        if (showDashboardHero) HighlightActiveRailButton(RailDashboardBtn);
        else if (isScanTab) HighlightActiveRailButton(RailScanCenterBtn);
        else if (showShieldStrip) HighlightActiveRailButton(RailRealtimeRansomBtn);
        else if (isWebDownloadTab) HighlightActiveRailButton(RailWebGuardBtn);
        else if (isQuarantineTab) HighlightActiveRailButton(RailQuarantineBtn);
        else if (isExclusionsFirewallTab) HighlightActiveRailButton(RailPrivacyToolsBtn);
        else if (isUpdatesTab) HighlightActiveRailButton(RailUpdatesBtn);
        else if (showSettings) HighlightActiveRailButton(RailSettingsBtn);
        else HighlightActiveRailButton(null);
    }

    private void UpdateHeroProtectionBannerState()
    {
        var activeThreats = _currentFindings.Count;
        if (activeThreats > 0)
        {
            HeroProtectionBannerBorder.BorderBrush = CreateBrush("#F42A41");
            HeroGradStop1.Color = ParseWpfColor(_isDarkTheme ? "#2B1218" : "#FFF1F2");
            HeroGradStop2.Color = ParseWpfColor(_isDarkTheme ? "#111827" : "#FFE4E6");
            HeroShieldIconBadge.Background = CreateBrush("#26F42A41");
            HeroShieldIconBadge.BorderBrush = CreateBrush("#66F42A41");
            HeroShieldCornerCheck.Background = CreateBrush("#F42A41");
            HeroShieldGlyphText.Text = "!";
            HeroStatusPillBorder.Background = CreateBrush("#26F42A41");
            HeroStatusPillText.Foreground = CreateBrush("#FCA5A5");
            HeroStatusPillText.Text = IsBengaliLanguage ? "সতর্কতা" : "ACTION";
            HeroHeadlineText.Text = IsBengaliLanguage
                ? $"{activeThreats}টি থ্রেট শনাক্ত"
                : $"{activeThreats} Threat(s) Found";
            HeroHeadlineText.Foreground = CreateBrush(_isDarkTheme ? "#F8FAFC" : "#0F172A");
        }
        else
        {
            HeroProtectionBannerBorder.BorderBrush = CreateBrush(_isDarkTheme ? "#1E293B" : "#A7F3D0");
            HeroGradStop1.Color = ParseWpfColor(_isDarkTheme ? "#0D192B" : "#E8F6F1");
            HeroGradStop2.Color = ParseWpfColor(_isDarkTheme ? "#111827" : "#F3F8F6");
            HeroShieldIconBadge.Background = CreateBrush(_isDarkTheme ? "#1F10B981" : "#E6F4EF");
            HeroShieldIconBadge.BorderBrush = CreateBrush(_isDarkTheme ? "#4010B981" : "#10B981");
            HeroShieldCornerCheck.Background = CreateBrush("#10B981");
            HeroShieldGlyphText.Text = "KP";
            HeroStatusPillBorder.Background = CreateBrush(_isDarkTheme ? "#1F10B981" : "#006A4E");
            HeroStatusPillText.Foreground = CreateBrush(_isDarkTheme ? "#34D399" : "#FFFFFF");
            HeroStatusPillText.Text = IsBengaliLanguage ? "সক্রিয়" : "LIVE";
            HeroHeadlineText.Text = IsBengaliLanguage ? "সুরক্ষিত" : "Protected";
            HeroHeadlineText.Foreground = CreateBrush(_isDarkTheme ? "#F8FAFC" : "#0F172A");
        }

        // Live Protection Score (0-100) + Compact RAM Eco-Gauge
        int score = 100;
        if (activeThreats > 0) score -= Math.Min(45, activeThreats * 15);
        if (!_realTimeMonitor.IsMonitoringActive) score -= 10;
        if (!_ransomwareShield.IsShieldEnabled) score -= 10;
        score = Math.Clamp(score, 10, 100);

        if (ProtectionScoreValueText != null)
        {
            ProtectionScoreValueText.Text = $"{score}/100";
            ProtectionScoreValueText.Foreground = CreateBrush(score >= 85 ? "#10B981" : score >= 65 ? "#F59E0B" : "#EF4444");
        }

        if (EcoResourceGaugeText != null)
        {
            long ramMb = Math.Max(1, System.Diagnostics.Process.GetCurrentProcess().WorkingSet64 / (1024 * 1024));
            EcoResourceGaugeText.Text = $"{ramMb} MB";
        }

        if (CanaryStatusPillText != null)
        {
            int canaries = _ransomwareShield.DeployedCanaryCount;
            CanaryStatusPillText.Text = canaries > 0 ? $"Canary: {canaries}" : "Canary: Ready";
        }

        if (DashCardRealtimeBadge != null)
        {
            DashCardRealtimeBadge.Text = _realTimeMonitor.IsMonitoringActive ? "ON" : "READY";
        }
        if (DashCardQuarantineBadge != null)
        {
            DashCardQuarantineBadge.Text = $"{_currentQuarantineItems.Count}";
        }
        if (QuickShieldFileGuardStatus != null)
        {
            QuickShieldFileGuardStatus.Text = _realTimeMonitor.IsMonitoringActive ? "ON" : "OFF";
            QuickShieldFileGuardStatus.Foreground = CreateBrush(_realTimeMonitor.IsMonitoringActive ? "#10B981" : "#F59E0B");
        }
        if (QuickShieldRansomGuardStatus != null)
        {
            QuickShieldRansomGuardStatus.Text = _ransomwareShield.DeployedCanaryCount > 0
                ? $"ARMED ({_ransomwareShield.DeployedCanaryCount})"
                : (_ransomwareShield.IsShieldEnabled ? "READY" : "OFF");
            QuickShieldRansomGuardStatus.Foreground = CreateBrush(_ransomwareShield.IsShieldEnabled ? "#10B981" : "#F59E0B");
        }
    }

    // =========================================================================
    // 4. TELEMETRY, QUARANTINE & 8 GLASS TILE SUB-PAGE HANDLERS
    // =========================================================================

    private void RenderFindingInList(ScanFinding finding)
    {
        var aiRiskScore = finding.LocalAiRiskScore0To100 > 0
            ? finding.LocalAiRiskScore0To100
            : (finding.Verdict == DetectionVerdict.ConfirmedDetection ? 95 : 78);

        FindingsListBox.Items.Insert(
            0,
            $"[{finding.Verdict}] [AI Risk: {aiRiskScore}/100] [{finding.Severity}] {finding.DetectionName} | {finding.FilePath} | Source: {finding.DetectionSourceAttribution} | Action: {finding.RecommendedAction}"
        );
    }

    private async Task RefreshWindowsSecurityPostureAsync()
    {
        var posture = _windowsSecurityMonitor.GetSecuritySnapshot();
        DefenderStatusText.Text = posture.RealTimeProtectionEnabled
            ? $"Defender: ON ({(posture.IsRunningAsAdministrator ? "Admin" : "User")})"
            : $"Defender: {posture.MicrosoftDefenderStatus}";
        SignatureVersionText.Text = $"DB: {posture.AntivirusSignatureVersion}";
        FirewallStatusText.Text = "FW: " + string.Join(
            " ",
            posture.FirewallProfiles.Select(p => $"{p.ProfileName[..Math.Min(3, p.ProfileName.Length)]}:{OnOff(p.IsEnabled)}")
        );
        UacStatusText.Text = "Telemetry: OFF";

        var diag = await _diagnosticsManager.RunSelfDiagnosticAndRepairAsync();
        DiagnosticsHealthText.Text = $"{diag.Status.ToUpperInvariant()}";
    }

    private static string OnOff(bool state) => state ? "ON" : "OFF";

    private async Task RefreshQuarantineVaultAsync()
    {
        RightPanelHeaderText.Text = "QUARANTINE VAULT (.KPQ ISOLATED ITEMS)";
        _currentQuarantineItems = (await _quarantineManager.ListQuarantineEntriesAsync())
            .Where(e => !e.IsRestored)
            .ToList();
        var exclusionsCount = _exclusionManager.GetExclusions().Count;
        QuarantineCountText.Text = $"{exclusionsCount} EXCLUDED";
        QuarantineListBox.Items.Clear();

        foreach (var item in _currentQuarantineItems)
        {
            QuarantineListBox.Items.Add(
                $"{item.QuarantineId[..8]} | {item.DetectionName} ({item.DetectionEngineId}) | Orig: {item.OriginalFilePath}"
            );
        }

        if (_currentQuarantineItems.Count == 0)
        {
            QuarantineListBox.Items.Add("Quarantine Vault is clean (0 isolated .kpq items).");
        }
    }

    private void OnNavigateOverviewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showDashboardHero: true);
        CurrentSectionTitle.Text = $"{BilingualStrings.Get("nav.overview", IsBengaliLanguage)} — Privacy-First Windows Companion";
        UpdateHeroProtectionBannerState();
        StatusFooterText.Text = "Overview ready. All scans and exclusions are stored locally without telemetry.";
    }

    private void OnOpenScanCenterTileClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isScanTab: true);
        CurrentSectionTitle.Text = BilingualStrings.Get("nav.quick_scan", IsBengaliLanguage);
        ActiveScanBannerTitle.Text = "MULTI-MODE MALWARE & HEURISTIC SCAN CENTER";
        ActiveScanLivePathText.Text = "Choose Quick Scan, Full Scan, Custom Folder, USB Scan, or Safe EICAR Self-Test.";
        RightPanelHeaderText.Text = $"RECENT SCAN SESSIONS ({_scanHistory.Count})";
        PopulateScanHistoryInInspector();
        StatusFooterText.Text = "Scan Center ready. Click Quick Scan, Full Scan, Custom Folder, or USB Drive Scan.";
    }

    private async void OnQuickScanClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isScanTab: true);
        CurrentSectionTitle.Text = BilingualStrings.Get("nav.quick_scan", IsBengaliLanguage);
        ActiveScanBannerTitle.Text = "QUICK SCAN — DOWNLOADS, DESKTOP, STARTUP & TEMP";
        RightPanelHeaderText.Text = $"RECENT SCAN SESSIONS ({_scanHistory.Count})";
        PopulateScanHistoryInInspector();
        var quickTargets = ModularScanPipeline.GetQuickScanDirectories();
        await RunScanWorkflowAsync(ScanType.QuickScan, quickTargets);
    }

    private async void OnFullScanClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isScanTab: true);
        CurrentSectionTitle.Text = BilingualStrings.Get("nav.full_scan", IsBengaliLanguage);
        ActiveScanBannerTitle.Text = "FULL SCAN — COMPLETE USER PROFILE & EXECUTABLES";
        RightPanelHeaderText.Text = $"RECENT SCAN SESSIONS ({_scanHistory.Count})";
        PopulateScanHistoryInInspector();
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        await RunScanWorkflowAsync(ScanType.FullScan, new[] { userProfile });
    }

    private async void OnCustomScanClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isScanTab: true);
        CurrentSectionTitle.Text = BilingualStrings.Get("nav.custom_scan", IsBengaliLanguage);
        ActiveScanBannerTitle.Text = "CUSTOM FOLDER SCAN — USER-SELECTED DIRECTORY";
        RightPanelHeaderText.Text = $"RECENT SCAN SESSIONS ({_scanHistory.Count})";
        PopulateScanHistoryInInspector();

        string targetFolder = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        using var dialog = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select a folder to scan with KIRON PROHORI Custom Folder Scanner",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false,
            InitialDirectory = targetFolder
        };

        if (dialog.ShowDialog() != System.Windows.Forms.DialogResult.OK || string.IsNullOrWhiteSpace(dialog.SelectedPath))
        {
            StatusFooterText.Text = "Folder scan cancelled";
            ShowActionToast("Folder selection cancelled", isWarning: true);
            return;
        }

        targetFolder = dialog.SelectedPath;
        await RunScanWorkflowAsync(ScanType.CustomFolderScan, new[] { targetFolder });
    }

    private async void OnUsbScanClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isScanTab: true);
        CurrentSectionTitle.Text = BilingualStrings.Get("nav.usb_scan", IsBengaliLanguage);
        ActiveScanBannerTitle.Text = "REMOVABLE USB DRIVE SCAN";
        RightPanelHeaderText.Text = $"RECENT SCAN SESSIONS ({_scanHistory.Count})";
        PopulateScanHistoryInInspector();
        var removableDrives = ModularScanPipeline.GetRemovableUsbDrives()
            .Select(d => d.RootDirectory.FullName)
            .ToList();

        if (removableDrives.Count == 0)
        {
            ActiveScanLivePathText.Text = "No USB drive connected";
            StatusFooterText.Text = "Connect a USB drive to scan";
            ShowActionToast("No USB drive connected", isWarning: true);
            return;
        }

        PlayGentleChimeIfEnabled();
        foreach (var drive in removableDrives)
        {
            ModularScanPipeline.RecoverHiddenUsbFolders(drive);
        }
        await RunScanWorkflowAsync(ScanType.UsbDriveScan, removableDrives);
    }

    private void OnRecoverUsbHiddenFoldersClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isScanTab: true);
        CurrentSectionTitle.Text = "Unhide USB";
        ActiveScanBannerTitle.Text = "USB FOLDER RECOVERY";
        RightPanelHeaderText.Text = "RECOVERED FOLDERS";
        QuarantineListBox.Items.Clear();

        var removableDrives = ModularScanPipeline.GetRemovableUsbDrives()
            .Select(d => d.RootDirectory.FullName)
            .ToList();

        if (removableDrives.Count == 0)
        {
            QuarantineListBox.Items.Add("No removable USB drive detected.");
            StatusFooterText.Text = "No USB drive connected";
            ShowActionToast("No USB drive connected", isWarning: true);
            return;
        }

        int totalRecovered = 0;
        foreach (var driveRoot in removableDrives)
        {
            var recovered = ModularScanPipeline.RecoverHiddenUsbFolders(driveRoot);
            totalRecovered += recovered.Count;
            foreach (var folder in recovered)
            {
                QuarantineListBox.Items.Add($"[RECOVERED] {folder}");
            }
        }

        if (totalRecovered == 0)
        {
            QuarantineListBox.Items.Add($"Checked {string.Join(", ", removableDrives)} — all folders visible.");
            StatusFooterText.Text = "All USB folders visible";
            ShowActionToast("All USB folders visible");
        }
        else
        {
            PlayGentleChimeIfEnabled();
            StatusFooterText.Text = $"Recovered {totalRecovered} hidden USB folder(s)";
            ShowActionToast($"Recovered {totalRecovered} folder(s)");
        }
    }

    private async void OnLaunchDefenderOfflineScanClick(object sender, RoutedEventArgs e)
    {
        var confirm = System.Windows.MessageBox.Show(
            "Launch Microsoft Defender Offline Scan (Start-MpWDOScan)?\n\nThis reboots Windows into a pre-boot environment to remove deep kernel/boot-sector rootkits. Save your open files before continuing.",
            "KIRON PROHORI — Deep Rootkit Offline Scan Bridge",
            MessageBoxButton.YesNo,
            MessageBoxImage.Information
        );

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        var (invoked, statusMsg) = await _windowsSecurityMonitor.TriggerWindowsDefenderOfflineScanAsync();
        QuarantineListBox.Items.Insert(0, $"[DEFENDER OFFLINE] {statusMsg}");
        StatusFooterText.Text = statusMsg;
        ShowActionToast(invoked ? "Offline rootkit scan queued" : "Run as Admin for Offline Scan", isWarning: !invoked);
    }

    private void OnPauseResumeScanClick(object sender, RoutedEventArgs e)
    {
        if (_performanceGuard.IsPaused)
        {
            _scanPipeline.ResumeActiveScan();
            PauseResumeScanBtn.Content = "Pause";
            ScanStateText.Text = " · RUNNING";
            StatusFooterText.Text = "Scan resumed";
            ShowActionToast("Scan resumed");
        }
        else
        {
            _scanPipeline.PauseActiveScan();
            PauseResumeScanBtn.Content = "Resume";
            ScanStateText.Text = " · PAUSED";
            StatusFooterText.Text = "Scan paused";
            ShowActionToast("Scan paused", isWarning: true);
        }
    }

    private void OnCancelScanClick(object sender, RoutedEventArgs e)
    {
        _activeScanCts?.Cancel();
        _scanPipeline.ResumeActiveScan();
        PauseResumeScanBtn.Content = "Pause";
        ScanStateText.Text = " · STOPPED";
        StatusFooterText.Text = "Scan stopped";
        ShowActionToast("Scan stopped", isWarning: true);
    }

    private void OnWebProtectionViewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isWebDownloadTab: true);
        CurrentSectionTitle.Text = IsBengaliLanguage ? "ওয়েব" : "Web";
        ActiveScanBannerTitle.Text = "WEB GUARD · MV3";
        ActiveScanLivePathText.Text = "Phishing & malware domain rules";
        RightPanelHeaderText.Text = "ACTIVE WEB RULES";
        QuarantineListBox.Items.Clear();
        var rules = NativeMessagingDownloadGuard.GetVerifiedWebProtectionRules();
        foreach (var rule in rules)
        {
            QuarantineListBox.Items.Add(
                $"#{rule.RuleId} [{rule.Category}] {rule.DomainPattern} | {rule.BlockReason}"
            );
        }
        foreach (var allow in _browserDownloadGuard.GetActiveTemporaryAllowlist())
        {
            QuarantineListBox.Items.Add(
                $"[ALLOWLIST] {allow.Domain} (expires {allow.ExpiresAtUtc:HH:mm:ss} UTC)"
            );
        }
        StatusFooterText.Text = $"Web Guard: {rules.Count} active rules";
    }

    private void OnDownloadProtectionViewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isWebDownloadTab: true);
        CurrentSectionTitle.Text = "Downloads";
        ActiveScanBannerTitle.Text = "DOWNLOAD GUARD";
        ActiveScanLivePathText.Text = "Clean · Suspicious · Malicious · Unknown";
        RightPanelHeaderText.Text = "DOWNLOAD VERDICTS";
        QuarantineListBox.Items.Clear();
        var history = _browserDownloadGuard.GetDownloadVerdictHistory();
        foreach (var dl in history)
        {
            QuarantineListBox.Items.Add(
                $"[{dl.StatusDisplayLabel}] {dl.FileName} ({dl.WebsiteDomain}) | {dl.ThreatName}"
            );
        }
        if (history.Count == 0)
        {
            QuarantineListBox.Items.Add("No browser downloads scanned in this session yet.");
        }
        StatusFooterText.Text = $"Downloads: {history.Count} inspected";
    }

    private void OnRealtimeGuardToggleClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isShieldTab: true, isRealtimeTab: true);
        CurrentSectionTitle.Text = IsBengaliLanguage ? "সুরক্ষা" : "Shield";
        RenderRealtimeGuardState();
    }

    private void OnToggleRealtimeEngineClick(object sender, RoutedEventArgs e)
    {
        if (_realTimeMonitor.IsMonitoringActive)
        {
            _realTimeMonitor.StopMonitoring();
            ShowActionToast("File Guard paused", isWarning: true);
        }
        else
        {
            _realTimeMonitor.StartMonitoring();
            ShowActionToast("File Guard active");
        }
        RenderRealtimeGuardState();
        UpdateHeroProtectionBannerState();
    }

    private void RenderRealtimeGuardState()
    {
        var stateLabel = _realTimeMonitor.IsMonitoringActive ? "ACTIVE" : "PAUSED";
        ActiveScanBannerTitle.Text = $"FILE GUARD · {stateLabel}";
        ActiveScanLivePathText.Text = _realTimeMonitor.IsMonitoringActive
            ? "Monitoring Downloads, Temp & Startup"
            : "Click File Guard to enable monitoring";
        if (ToggleRealtimeLabel != null)
        {
            ToggleRealtimeLabel.Text = _realTimeMonitor.IsMonitoringActive ? "Guard ON" : "Guard OFF";
        }
        RefreshLiveUpdateUiAndTray();
        RightPanelHeaderText.Text = $"USER-MODE REAL-TIME FILE PROTECTION ({(_realTimeMonitor.IsMonitoringActive ? "ACTIVE" : "READY")})";
        QuarantineListBox.Items.Clear();
        var events = _realTimeMonitor.GetEventHistory();
        foreach (var evt in events)
        {
            QuarantineListBox.Items.Add(
                $"{evt.ObservedAtUtc:HH:mm:ss} | [{evt.Category}] [{evt.ScanStatus}] {evt.FileName} | {evt.DetectionSummary}"
            );
        }
        if (events.Count == 0)
        {
            foreach (var dir in RealTimeFileProtectionMonitor.GetDefaultWatchedDirectories())
            {
                QuarantineListBox.Items.Add($"[WATCHED DIRECTORY] {dir}");
            }
        }
        StatusFooterText.Text = "User-Mode Real-Time File Protection monitors Downloads, new executables, file modifications, and Startup changes without kernel drivers.";
    }

    private void OnSecurityIntelligenceViewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true);
        CurrentSectionTitle.Text = "Security Intelligence & Multi-Engine Architecture";
        ActiveScanBannerTitle.Text = "MULTI-ENGINE PIPELINE & ZERO-COST PUBLIC THREAT INTELLIGENCE";
        ActiveScanLivePathText.Text = "64 KB IncrementalHash SHA-256 · Heuristic PE · YARA · ClamAV";
        RightPanelHeaderText.Text = "LOCAL & PUBLIC THREAT INTELLIGENCE ENGINES ($0)";
        QuarantineListBox.Items.Clear();
        QuarantineListBox.Items.Add(
            $"[Local Definitions: {_cloudIntelService.OfflineLocalDefinitionsState}] [Live Cloud Reputation: {_cloudIntelService.LiveCloudReputationState}] {PrivacyFirstCloudThreatIntelligenceService.PrivacyAndMetadataDisclosure}"
        );
        foreach (var eng in _scanPipeline.GetEngineStatuses())
        {
            QuarantineListBox.Items.Add(
                $"[{eng.Status}] {eng.DisplayName} ({eng.License}) | {eng.StatusDetail}"
            );
        }
        StatusFooterText.Text = AboutBrandMetadata.NetworkPrivacyDisclosure;
    }

    private void OnThreatHistoryClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true);
        CurrentSectionTitle.Text = BilingualStrings.Get("nav.history", IsBengaliLanguage);
        ActiveScanBannerTitle.Text = "LOCAL SCAN SESSION LEDGER & DIAGNOSTICS";
        ActiveScanLivePathText.Text = "All scan reports and threat logs are stored locally on your PC with zero cloud telemetry.";
        RightPanelHeaderText.Text = $"LOCAL SCAN HISTORY ({_scanHistory.Count} SESSIONS)";
        PopulateScanHistoryInInspector();
    }

    private void PopulateScanHistoryInInspector()
    {
        QuarantineListBox.Items.Clear();
        foreach (var session in _scanHistory)
        {
            QuarantineListBox.Items.Add(
                $"{session.StartedAtUtc:HH:mm:ss} | {session.ScanType} | Scanned: {session.TotalFilesScanned} | Threats: {session.ThreatsDetectedCount} | Excluded: {session.SkippedExcludedCount}"
            );
        }

        var auditRecords = _auditRepository.GetRecords();
        foreach (var rec in auditRecords.Take(25))
        {
            QuarantineListBox.Items.Add(
                $"{rec.TimestampUtc:yyyy-MM-dd HH:mm:ss} | [{rec.Disposition}] {rec.ThreatOrEventName} | Engine: {rec.EngineUsed} | Target: {rec.TargetPathOrSource}"
            );
        }

        if (_scanHistory.Count == 0 && auditRecords.Count == 0)
        {
            QuarantineListBox.Items.Add("No scan sessions recorded in this session yet. Click Quick Scan or Run Safe EICAR Self-Test.");
        }
    }

    private async void OnRefreshQuarantineClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isQuarantineTab: true);
        CurrentSectionTitle.Text = BilingualStrings.Get("nav.quarantine", IsBengaliLanguage);
        ActiveScanBannerTitle.Text = "ISOLATED QUARANTINE VAULT (.KPQ) — RESTORE OR PERMANENTLY DELETE";
        ActiveScanLivePathText.Text = "Select any isolated item below to Restore with SHA-256 verification or Permanently Delete.";
        await RefreshQuarantineVaultAsync();
        UpdateHeroProtectionBannerState();
    }

    private void OnExclusionsViewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isExclusionsFirewallTab: true);
        CurrentSectionTitle.Text = BilingualStrings.Get("nav.exclusions", IsBengaliLanguage);
        ActiveScanBannerTitle.Text = "CANONICAL PATH EXCLUSIONS & WINDOWS SECURITY COEXISTENCE";
        ActiveScanLivePathText.Text = "Manage trusted folders or files excluded from KIRON PROHORI scans (never modifies Microsoft Defender).";
        RightPanelHeaderText.Text = "KIRON PROHORI EXCLUSIONS (DOES NOT MODIFY DEFENDER)";
        QuarantineListBox.Items.Clear();

        var exclusions = _exclusionManager.GetExclusions();
        foreach (var exc in exclusions)
        {
            QuarantineListBox.Items.Add(
                $"[{exc.Scope}] {exc.CanonicalPath} | Reason: {exc.Reason}"
            );
        }
        if (exclusions.Count == 0)
        {
            QuarantineListBox.Items.Add("No custom path exclusions configured. Click '➕ Add Exclusion' above to exclude a folder or file.");
        }

        StatusFooterText.Text = ExclusionManager.SecurityRiskExplanation;
    }

    private async void OnAddCustomExclusionClick(object sender, RoutedEventArgs e)
    {
        using var dialog = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select a trusted folder to exclude from KIRON PROHORI scans (Does not modify Microsoft Defender)",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false
        };

        if (dialog.ShowDialog() != System.Windows.Forms.DialogResult.OK || string.IsNullOrWhiteSpace(dialog.SelectedPath))
        {
            return;
        }

        var confirm = System.Windows.MessageBox.Show(
            $"{ExclusionManager.SecurityRiskExplanation}\n\nExclude folder:\n{dialog.SelectedPath}",
            "KIRON PROHORI — Confirm Folder Exclusion",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning
        );

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        await _exclusionManager.AddExclusionAsync(
            dialog.SelectedPath,
            ExclusionScope.Folder,
            "User added via Exclusions folder picker",
            userConfirmed: true
        );

        QuarantineCountText.Text = $"{_exclusionManager.GetExclusions().Count} EXCL";
        OnExclusionsViewClick(sender, e);
        StatusFooterText.Text = $"Excluded: {Path.GetFileName(dialog.SelectedPath)}";
        ShowActionToast("Folder excluded");
    }

    private async void OnRefreshWindowsSecurityClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isShieldTab: true);
        CurrentSectionTitle.Text = "Defender";
        ActiveScanBannerTitle.Text = "DEFENDER COEXISTENCE";
        ActiveScanLivePathText.Text = "Read-only WMI status";
        await RefreshWindowsSecurityPostureAsync();
        var posture = _windowsSecurityMonitor.GetSecuritySnapshot();
        RightPanelHeaderText.Text = "MICROSOFT DEFENDER";
        QuarantineListBox.Items.Clear();
        QuarantineListBox.Items.Add($"Status: {posture.MicrosoftDefenderStatus}");
        QuarantineListBox.Items.Add($"Real-Time Protection: {OnOff(posture.RealTimeProtectionEnabled)}");
        QuarantineListBox.Items.Add($"Signature Version: {posture.AntivirusSignatureVersion}");
        QuarantineListBox.Items.Add($"Administrator: {posture.IsRunningAsAdministrator}");
        StatusFooterText.Text = $"Defender: {posture.MicrosoftDefenderStatus}";
        ShowActionToast($"Defender: {posture.MicrosoftDefenderStatus}");
    }

    private async void OnFirewallViewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isShieldTab: true);
        CurrentSectionTitle.Text = "Firewall";
        ActiveScanBannerTitle.Text = "WINDOWS FIREWALL";
        ActiveScanLivePathText.Text = "Profiles & active TCP sockets";
        await RefreshWindowsSecurityPostureAsync();
        var posture = _windowsSecurityMonitor.GetSecuritySnapshot();
        var connections = _windowsSecurityMonitor.InspectActiveNetworkConnections();
        RightPanelHeaderText.Text = $"FIREWALL & TCP ({connections.Count})";
        QuarantineListBox.Items.Clear();
        foreach (var profile in posture.FirewallProfiles)
        {
            QuarantineListBox.Items.Add($"[PROFILE] {profile.ProfileName}: {OnOff(profile.IsEnabled)}");
        }
        foreach (var conn in connections.Take(15))
        {
            var flag = conn.IsSuspiciousPortOrHost ? "SUSPICIOUS" : "OK";
            QuarantineListBox.Items.Add(
                $"[{flag}] TCP {conn.LocalEndpoint} -> {conn.RemoteEndpoint} ({conn.TcpState}) | {conn.AssessmentNote}"
            );
        }
        StatusFooterText.Text = $"Firewall checked · {connections.Count} TCP sockets";
        ShowActionToast($"Firewall checked ({connections.Count} sockets)");
    }

    private async void OnEmailAttachmentScanClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isScanTab: true);
        CurrentSectionTitle.Text = "Attachments";
        ActiveScanBannerTitle.Text = "LOCAL ATTACHMENT SCANNER";
        ActiveScanLivePathText.Text = "Inspecting Downloads attachments";
        RightPanelHeaderText.Text = "ATTACHMENT VERDICTS";
        QuarantineListBox.Items.Clear();

        var downloadsDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        int scannedCount = 0;
        if (Directory.Exists(downloadsDir))
        {
            var candidateFiles = Directory.EnumerateFiles(downloadsDir)
                .Take(8)
                .ToList();
            foreach (var file in candidateFiles)
            {
                var res = await _emailAttachmentScanner.ScanDownloadedAttachmentAsync(file);
                scannedCount++;
                QuarantineListBox.Items.Add(
                    $"[{res.ScanStatus}] [{res.FormatCategory}] {res.FileName} | {res.DetectionSummary}"
                );
            }
            if (candidateFiles.Count == 0)
            {
                QuarantineListBox.Items.Add("Downloads folder has 0 attachment files to inspect.");
            }
        }
        StatusFooterText.Text = $"Attachments scanned: {scannedCount}";
        ShowActionToast($"Scanned {scannedCount} attachment(s)");
    }

    private void OnSafeBankingViewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isWebDownloadTab: true);
        CurrentSectionTitle.Text = "Banking";
        ActiveScanBannerTitle.Text = "HTTPS BANKING VERIFIER";
        ActiveScanLivePathText.Text = $"Status: {_safeBankingModule.UrlVerificationState}";
        RightPanelHeaderText.Text = "BANKING DOMAIN CHECKS";
        QuarantineListBox.Items.Clear();

        string[] sampleUrls =
        {
            "https://www.bb.org.bd",
            "https://www.sonalibank.com.bd",
            "https://www.dutchbanglabank.com",
            "https://www.bracbank.com",
            "http://insecure-banking-login.example.com"
        };
        foreach (var url in sampleUrls)
        {
            var check = _safeBankingModule.VerifyBankingUrl(url);
            var statusTag = (check.IsHttpsEncrypted && !check.HasPhishingOrRedirectRisk) ? "VERIFIED HTTPS" : "WARNING";
            QuarantineListBox.Items.Add($"[{statusTag}] {check.InputUrl} | {check.VerdictSummary}");
        }
        StatusFooterText.Text = $"Verified {sampleUrls.Length} banking URLs";
        ShowActionToast($"Verified {sampleUrls.Length} banking URLs");
    }

    private void OnRansomwareShieldViewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isShieldTab: true);
        CurrentSectionTitle.Text = "Shield Log";
        ActiveScanBannerTitle.Text = $"RANSOMWARE SHIELD · {_ransomwareShield.FeatureState}";
        ActiveScanLivePathText.Text = $"Protected folders: {_ransomwareShield.GetProtectedFolders().Count}";
        RightPanelHeaderText.Text = "PROTECTED FOLDERS & EVENTS";
        QuarantineListBox.Items.Clear();
        foreach (var folder in _ransomwareShield.GetProtectedFolders())
        {
            QuarantineListBox.Items.Add($"[PROTECTED] {folder}");
        }
        foreach (var evt in _ransomwareShield.GetEventHistory())
        {
            QuarantineListBox.Items.Add(
                $"{evt.DetectedAtUtc:HH:mm:ss} | [{evt.AnomalyCategory}] [{evt.Severity}] {evt.Explanation}"
            );
        }
        StatusFooterText.Text = $"Ransomware Shield: {_ransomwareShield.GetEventHistory().Count} event(s)";
        ShowActionToast("Shield log loaded");
    }

    private async void OnRunHarmlessRansomwareSimulationClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isShieldTab: true);
        CurrentSectionTitle.Text = "Ransom Sim";
        ActiveScanBannerTitle.Text = "SANDBOX SIMULATION";
        var events = await _ransomwareShield.RunHarmlessRansomwareSimulationAsync();
        OnRansomwareShieldViewClick(sender, e);
        StatusFooterText.Text = $"Simulation complete: {events.Count} event(s) detected";
        ShowActionToast($"Ransomware test passed ({events.Count} detected)");
    }

    private void OnPrivacyProtectionViewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isExclusionsFirewallTab: true);
        CurrentSectionTitle.Text = "Cam / Mic";
        ActiveScanBannerTitle.Text = "CAMERA & MICROPHONE MONITOR";
        var snapshot = _privacyMonitor.GetPrivacySnapshot();
        var activeAlerts = _privacyMonitor.GetActiveWebcamAndMicAlerts(snapshot);
        ActiveScanLivePathText.Text = $"Camera: {snapshot.GlobalCameraConsent} · Mic: {snapshot.GlobalMicrophoneConsent} · Active: {activeAlerts.Count}";
        RightPanelHeaderText.Text = "WEBCAM & MIC ACCESS";
        QuarantineListBox.Items.Clear();
        foreach (var alert in activeAlerts)
        {
            QuarantineListBox.Items.Add($"[ACTIVE · {alert.AlertSeverity}] {alert.AlertMessage}");
        }
        foreach (var app in snapshot.ApplicationPermissions.Take(25))
        {
            QuarantineListBox.Items.Add(
                $"[{app.DeviceCategory}] {app.ApplicationId} | {app.ConsentValue} | Active: {app.IsCurrentlyActive}"
            );
        }
        if (snapshot.ApplicationPermissions.Count == 0 && activeAlerts.Count == 0)
        {
            QuarantineListBox.Items.Add("No active Webcam or Microphone consumers detected.");
        }
        StatusFooterText.Text = activeAlerts.Count > 0
            ? $"Privacy Alert: {activeAlerts.Count} active camera/mic app(s)"
            : "Camera & Mic idle";
        ShowActionToast(activeAlerts.Count > 0 ? $"{activeAlerts.Count} camera/mic active" : "Camera & Mic idle", isWarning: activeAlerts.Count > 0);
    }

    private async void OnSettingsCheckAndUpdateNowClick(object sender, RoutedEventArgs e)
    {
        await RunManualLiveUpdateCheckAsync(openSettingsView: true, triggeredFromTray: false);
    }

    private async void OnCheckUpdatesClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isUpdatesTab: true);
        CurrentSectionTitle.Text = IsBengaliLanguage ? "আপডেট" : "Update";
        ActiveScanBannerTitle.Text = "LIVE SILENT AUTO-UPDATER (30M ETAG)";
        ActiveScanLivePathText.Text = "Auto-Update Running — Verifying GitHub threat definitions (SHA-256)...";
        RightPanelHeaderText.Text = "UPDATE STATUS & DEFEATED THREATS";
        QuarantineListBox.Items.Clear();
        QuarantineListBox.Items.Add($"Installed Version: v{AboutBrandMetadata.ProductVersion}");
        QuarantineListBox.Items.Add("Status: Auto-Update Running (HTTP ETag If-None-Match)...");

        await RunManualLiveUpdateCheckAsync(openSettingsView: false, triggeredFromTray: false);
    }

    private async Task RunManualLiveUpdateCheckAsync(bool openSettingsView, bool triggeredFromTray)
    {
        if (openSettingsView)
        {
            ShowActiveWorkspaceView(showSettings: true);
            CurrentSectionTitle.Text = IsBengaliLanguage ? "সেটিংস" : "Settings";
        }

        if (SettingsCheckUpdateNowBtn != null)
        {
            SettingsCheckUpdateNowBtn.IsEnabled = false;
            SettingsCheckUpdateNowBtn.Content = "Checking...";
        }

        if (SettingsUpdateStateBadgeText != null)
        {
            SettingsUpdateStateBadgeText.Text = "Auto-Update Running";
            SettingsUpdateStateBadgeText.Foreground = CreateBrush("#38BDF8");
        }
        if (SettingsUpdateBannerText != null)
        {
            SettingsUpdateBannerText.Text = "Auto-Update Running — Checking verified GitHub feeds...";
        }

        try
        {
            // Prefer KironProhori.Agent.Service over local Named Pipe if installed; otherwise run directly in-process
            var serviceCycle = await TryQueryServiceIpcAsync<SilentAutoUpdateCycleReport>("CHECK_UPDATES_NOW", _appShutdownCts.Token);
            SilentAutoUpdateCycleReport cycle;
            if (serviceCycle != null)
            {
                cycle = serviceCycle;
                _isServicePipeConnected = true;
                var refreshedSnap = await TryQueryServiceIpcAsync<LiveAutoUpdaterStatusSnapshot>("GET_UPDATE_STATUS", _appShutdownCts.Token);
                if (refreshedSnap != null)
                {
                    _serviceLiveUpdateSnapshot = refreshedSnap;
                }
            }
            else
            {
                _isServicePipeConnected = false;
                cycle = await _silentAutoUpdater.CheckAndApplyManualUpdateAsync(_appShutdownCts.Token);
            }

            RefreshLiveUpdateUiAndTray();

            string relativeAdded = LiveSilentAutoUpdater.FormatRelativeTimestamp(cycle.LastDefinitionsAddedAtUtc);
            string localAdded = cycle.LastDefinitionsAddedAtUtc.HasValue
                ? cycle.LastDefinitionsAddedAtUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
                : DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm");

            if (!openSettingsView && QuarantineListBox != null)
            {
                QuarantineListBox.Items.Clear();
                QuarantineListBox.Items.Add($"Status: {cycle.StatusBannerMessage}");
                QuarantineListBox.Items.Add($"Last Definition Pack Added: {relativeAdded} (Local: {localAdded}) · Pack {cycle.AppliedDefinitionsVersion}");
                QuarantineListBox.Items.Add($"Installed App: v{cycle.CurrentAppVersion} · Latest GitHub Release: {cycle.LatestAppVersion} (HTTP {(cycle.ReleaseNotModified304 ? "304 Not Modified" : cycle.ReleaseHttpStatusCode.ToString())})");

                if (cycle.DefinitionsAppliedInMemory)
                {
                    QuarantineListBox.Items.Add($"[APPLIED LIVE WITHOUT RESTART] +{cycle.AppliedSha256Count} SHA-256 hashes, +{cycle.AppliedCustomYaraCount} YARA rules verified.");
                }

                if (cycle.IsNewAppVersionAvailable)
                {
                    QuarantineListBox.Items.Add($"[IMPORTANT UPDATE AVAILABLE] Direct installer: {cycle.DirectInstallerDownloadUrl}");
                }

                if (cycle.DefeatedMalwareFamilies is { Count: > 0 })
                {
                    QuarantineListBox.Items.Add("--- Defeated Malware Families (Old & New) ---");
                    foreach (var family in cycle.DefeatedMalwareFamilies)
                    {
                        QuarantineListBox.Items.Add($"✓ {family}");
                    }
                }
            }

            if (TileUpdateBadgeText != null)
            {
                TileUpdateBadgeText.Text = cycle.IsNewAppVersionAvailable ? cycle.LatestAppVersion : "UP TO DATE";
            }

            ActiveScanLivePathText.Text = cycle.StatusBannerMessage;
            StatusFooterText.Text = $"{cycle.StatusBannerMessage} · {relativeAdded}";

            string toastText = cycle.IsNewAppVersionAvailable
                ? $"Important Update Available: {cycle.LatestAppVersion}"
                : cycle.DefinitionsAppliedInMemory
                    ? $"Updated live ({cycle.AppliedDefinitionsVersion}) — no restart needed"
                    : "System is Up to Date (Auto-Update Active)";

            ShowActionToast(toastText, isWarning: cycle.IsNewAppVersionAvailable || cycle.IsOfflineFallback);

            if (triggeredFromTray)
            {
                ShowTrayNotification(
                    "KIRON PROHORI — Live Auto-Update",
                    $"{toastText} ({relativeAdded}).",
                    cycle.IsNewAppVersionAvailable
                        ? System.Windows.Forms.ToolTipIcon.Warning
                        : System.Windows.Forms.ToolTipIcon.Info);
            }
        }
        catch
        {
            RefreshLiveUpdateUiAndTray();
            StatusFooterText.Text = "Offline — local definitions active (Auto-Update Active)";
            ShowActionToast("Offline — local definitions active", isWarning: true);
        }
        finally
        {
            if (SettingsCheckUpdateNowBtn != null)
            {
                SettingsCheckUpdateNowBtn.IsEnabled = true;
                SettingsCheckUpdateNowBtn.Content = "Check & Update Now";
            }
        }
    }

    private void OnNotificationsViewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isNotificationsTab: true);
        CurrentSectionTitle.Text = IsBengaliLanguage ? "অ্যালার্ট" : "Alerts";
        ActiveScanBannerTitle.Text = "NOTIFICATIONS";
        ActiveScanLivePathText.Text = $"Sound: {(_notificationManager.SoundEnabled ? "ON" : "OFF")} · Volume: {_notificationManager.VolumePercent}%";
        RightPanelHeaderText.Text = "RECENT ALERTS";
        if (ToggleNotificationSoundLabel != null)
        {
            ToggleNotificationSoundLabel.Text = _notificationManager.SoundEnabled ? "Sound ON" : "Sound OFF";
        }
        QuarantineListBox.Items.Clear();
        var notifications = _notificationManager.GetNotificationHistory();
        foreach (var evt in notifications)
        {
            QuarantineListBox.Items.Add(
                $"{evt.CreatedAtUtc:HH:mm:ss} | {evt.EventHeading}: {evt.ThreatName} | Chime: {evt.SoundPlayed}"
            );
        }
        if (notifications.Count == 0)
        {
            QuarantineListBox.Items.Add("No alerts triggered in this session.");
        }
        StatusFooterText.Text = $"Alerts · Sound {(_notificationManager.SoundEnabled ? "ON" : "OFF")}";
    }

    private void OnToggleNotificationSoundClick(object sender, RoutedEventArgs e)
    {
        _notificationManager.SoundEnabled = !_notificationManager.SoundEnabled;
        if (ToggleNotificationSoundLabel != null)
        {
            ToggleNotificationSoundLabel.Text = _notificationManager.SoundEnabled ? "Sound ON" : "Sound OFF";
        }
        ActiveScanLivePathText.Text = $"Sound: {(_notificationManager.SoundEnabled ? "ON" : "OFF")} · Volume: {_notificationManager.VolumePercent}%";
        StatusFooterText.Text = _notificationManager.SoundEnabled ? "Notification sound enabled" : "Notification sound muted";
        ShowActionToast(_notificationManager.SoundEnabled ? "Sound ON" : "Sound Muted", isWarning: !_notificationManager.SoundEnabled);
    }

    private void OnSettingsViewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showSettings: true);
        CurrentSectionTitle.Text = IsBengaliLanguage ? "সেটিংস" : "Settings";
        UpdateSettingsCardLabels();
        StatusFooterText.Text = $"Eco {(_performanceGuard.EcoPowerModeEnabled ? "ON" : "OFF")} · CPU ≤ {_performanceGuard.MaxCpuLimitPercent}%";
    }

    private void OnToggleEcoPowerModeClick(object sender, RoutedEventArgs e)
    {
        _performanceGuard.SetEcoPowerMode(!_performanceGuard.EcoPowerModeEnabled);
        SaveLocalUiPreferences();
        UpdateEcoPowerModeBadgeAndLabels();
        UpdateSettingsCardLabels();
        StatusFooterText.Text = _performanceGuard.EcoPowerModeEnabled ? "Eco Mode ON" : "Balanced Mode ON";
        ShowActionToast(_performanceGuard.EcoPowerModeEnabled ? "Eco Mode ON" : "Balanced Mode ON");
    }

    private void UpdateEcoPowerModeBadgeAndLabels()
    {
        var ecoActive = _performanceGuard.EcoPowerModeEnabled;
        if (EcoPowerModeHeaderText != null)
        {
            EcoPowerModeHeaderText.Text = ecoActive ? "● Eco ON" : "● Balanced";
        }
        if (EcoModeQuickToggleBtn != null)
        {
            EcoModeQuickToggleBtn.Content = ecoActive ? "Eco: ON" : "Eco: OFF";
        }
        if (ToggleEcoPowerSettingsBtn != null)
        {
            ToggleEcoPowerSettingsBtn.Content = ecoActive ? "Eco: ON" : "Eco: OFF";
        }
    }

    private void UpdateSettingsCardLabels()
    {
        if (SettingsLanguageStatusText != null)
        {
            SettingsLanguageStatusText.Text = IsBengaliLanguage ? "বাংলা (BN)" : "English (EN)";
        }
        if (SettingsThemeStatusText != null)
        {
            SettingsThemeStatusText.Text = _isDarkTheme ? "Dark Slate" : "Light Glass";
        }
        if (SettingsCloseBehaviorText != null)
        {
            SettingsCloseBehaviorText.Text = _minimizeToTrayOnClose ? "Minimize to Tray" : "Exit on Close";
        }
        if (SettingsPerformanceProfileText != null)
        {
            SettingsPerformanceProfileText.Text =
                $"{(_performanceGuard.EcoPowerModeEnabled ? "Eco ON" : "Balanced")} · CPU ≤ {_performanceGuard.MaxCpuLimitPercent}%";
        }
        RefreshLiveUpdateUiAndTray();
    }

    private void OnAboutViewClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showAbout: true);
        CurrentSectionTitle.Text = BilingualStrings.Get("nav.about", IsBengaliLanguage);
        AboutOfficialMessageBlock.Text = BilingualStrings.Get("AboutMessage", IsBengaliLanguage);
        AboutNonAffiliationBlock.Text = BilingualStrings.Get("NonAffiliationNotice", IsBengaliLanguage);
        StatusFooterText.Text = $"Developer: {AboutBrandMetadata.DeveloperName} · Independent Windows Security Companion";
    }

    // =========================================================================
    // 5. EICAR SELF-TEST, GENTLE CHIME & SCAN PIPELINE WORKFLOW
    // =========================================================================

    private async void OnRunEicarSelfTestClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isScanTab: true);
        ActiveScanBannerTitle.Text = "SAFE EICAR STANDARD ANTIVIRUS SELF-TEST";

        var tempTestDir = Path.Combine(Path.GetTempPath(), "KironProhori_EicarSelfTest_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempTestDir);
        var eicarFilePath = Path.Combine(tempTestDir, "eicar_harmless_test.com");

        var eicarPayload = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        await File.WriteAllTextAsync(eicarFilePath, eicarPayload, Encoding.ASCII);

        await RunScanWorkflowAsync(ScanType.SingleFileScan, new[] { tempTestDir });
    }

    private void OnPlayGentleChimeClick(object sender, RoutedEventArgs e)
    {
        if (!_notificationManager.SoundEnabled)
        {
            StatusFooterText.Text = "Notification sound is currently muted";
            ShowActionToast("Sound is muted", isWarning: true);
            return;
        }
        PlayGentleChimeIfEnabled();
        StatusFooterText.Text = $"Played chime ({_notificationManager.VolumePercent}%)";
        ShowActionToast($"Chime played ({_notificationManager.VolumePercent}%)");
    }

    private void PlayGentleChimeIfEnabled()
    {
        if (!_notificationManager.SoundEnabled || _notificationManager.VolumePercent <= 0)
        {
            return;
        }

        var wavBytes = _notificationManager.SynthesizeGentleChimeWavBytes();
        if (wavBytes.Length == 0)
        {
            return;
        }

        try
        {
            using var ms = new MemoryStream(wavBytes);
            using var player = new SoundPlayer(ms);
            player.Play();
        }
        catch
        {
            // Non-blocking fallback on headless/CI audio devices
        }
    }

    private async Task RunScanWorkflowAsync(ScanType mode, IEnumerable<string> targetPaths)
    {
        _activeScanCts?.Cancel();
        _activeScanCts = new CancellationTokenSource();
        _scanPipeline.ResumeActiveScan();
        PauseResumeScanBtn.Content = "Pause Scan";

        ScanStateText.Text = $" · RUNNING ({mode})";
        RightPanelHeaderText.Text = $"RECENT SCAN SESSIONS ({_scanHistory.Count})";
        ScanProgressBar.IsIndeterminate = true;
        FindingsListBox.Items.Clear();
        _currentFindings.Clear();

        var progress = new Progress<ScanProgressUpdate>(report =>
        {
            ScanMetricsText.Text = $"{report.FilesScanned} scanned · {report.ThreatsFound} detections · {report.SkippedPermissionCount} skipped";
            ActiveScanLivePathText.Text = report.CurrentFilePath;
            StatusFooterText.Text = $"Scanning: {report.CurrentFilePath}";
        });

        try
        {
            var summary = await _scanPipeline.ScanDirectoriesAsync(
                mode,
                targetPaths,
                progress,
                _activeScanCts.Token
            );

            _scanHistory.Insert(0, summary);
            ScanProgressBar.IsIndeterminate = false;
            ScanProgressBar.Value = 100;
            ScanStateText.Text = $" · COMPLETED ({summary.Findings.Count} detections)";
            ScanMetricsText.Text =
                $"{summary.TotalFilesScanned} scanned · {summary.Findings.Count} detections · {summary.SkippedExcludedCount} excluded · {summary.SkippedUnchangedCount} cached";
            ActiveScanLivePathText.Text = $"Completed in {summary.DurationSeconds:F2}s ({summary.TotalFilesScanned} files inspected)";

            foreach (var finding in summary.Findings)
            {
                _currentFindings.Add(finding);
                RenderFindingInList(finding);
                await _auditRepository.AppendAuditRecordAsync(
                    moduleName: "MODULE_02_SCAN_ENGINE",
                    eventType: mode.ToString(),
                    threatOrEventName: finding.DetectionName,
                    targetPathOrSource: finding.FilePath,
                    sha256Hash: finding.Sha256Hash,
                    disposition: ThreatLifecycleDisposition.Detected,
                    engineUsed: finding.DetectionEngineId,
                    details: finding.Description);
            }

            if (summary.Findings.Count == 0)
            {
                FindingsListBox.Items.Add($"[CLEAN] No malware or suspicious indicators detected across {summary.TotalFilesScanned} scanned file(s).");
            }
            else
            {
                PlayGentleChimeIfEnabled();
            }

            PopulateScanHistoryInInspector();
            UpdateHeroProtectionBannerState();
            StatusFooterText.Text =
                $"Scan finished in {summary.DurationSeconds:F2}s. Select any detection to Quarantine, Ignore Once, or Add Exclusion.";
        }
        catch (OperationCanceledException)
        {
            ScanProgressBar.IsIndeterminate = false;
            ScanProgressBar.Value = 0;
            ScanStateText.Text = " · CANCELLED";
            ActiveScanLivePathText.Text = "Scan cancelled by user.";
            StatusFooterText.Text = "Scan cancelled safely by user.";
        }
        catch (Exception ex)
        {
            ScanProgressBar.IsIndeterminate = false;
            await _diagnosticsManager.LogLocalDiagnosticErrorAsync("MainWindow.RunScanWorkflowAsync", ex.Message);
            ScanStateText.Text = " · ERROR";
            StatusFooterText.Text = $"Scan error logged to local diagnostics: {ex.Message}";
        }
    }

    // =========================================================================
    // 6. QUARANTINE-FIRST REMEDIATION & CONTEXTUAL VAULT ACTIONS
    // =========================================================================

    private async void OnQuarantineSelectedFindingClick(object sender, RoutedEventArgs e)
    {
        var idx = FindingsListBox.SelectedIndex;
        if (idx < 0 || idx >= _currentFindings.Count)
        {
            StatusFooterText.Text = "Select a detection first";
            ShowActionToast("Select a detection first", isWarning: true);
            return;
        }

        var finding = _currentFindings[idx];
        if (!File.Exists(finding.FilePath))
        {
            StatusFooterText.Text = "File no longer exists on disk";
            ShowActionToast("File not found on disk", isWarning: true);
            return;
        }

        var confirm = System.Windows.MessageBox.Show(
            $"Quarantine '{finding.DetectionName}'?\n\nLocation: {finding.FilePath}\nSource: {finding.DetectionSourceAttribution}\nSeverity: {finding.Severity}\n\nFile will be isolated in the local vault and can be restored anytime.",
            "KIRON PROHORI — Confirm Quarantine (Recommended)",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning
        );

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        var qEntry = await _quarantineManager.QuarantineFileAsync(finding, userConfirmed: true);
        await _auditRepository.AppendAuditRecordAsync(
            moduleName: "MODULE_04_QUARANTINE",
            eventType: "THREAT_QUARANTINED",
            threatOrEventName: finding.DetectionName,
            targetPathOrSource: finding.FilePath,
            sha256Hash: finding.Sha256Hash,
            disposition: ThreatLifecycleDisposition.Quarantined,
            engineUsed: finding.DetectionEngineId,
            details: $"Isolated as {qEntry.VaultPayloadFileName} ({qEntry.QuarantineId})");
        _currentFindings.RemoveAt(idx);
        FindingsListBox.Items.RemoveAt(idx);
        await RefreshQuarantineVaultAsync();
        UpdateHeroProtectionBannerState();
        StatusFooterText.Text = $"Quarantined {Path.GetFileName(finding.FilePath)}";
        ShowActionToast($"Quarantined {Path.GetFileName(finding.FilePath)}");
    }

    private async void OnIgnoreSelectedFindingOnceClick(object sender, RoutedEventArgs e)
    {
        var idx = FindingsListBox.SelectedIndex;
        if (idx < 0 || idx >= _currentFindings.Count)
        {
            StatusFooterText.Text = "Select a detection first";
            ShowActionToast("Select a detection first", isWarning: true);
            return;
        }

        var finding = _currentFindings[idx];
        await _quarantineManager.IgnoreFindingOnceAsync(finding, userConfirmed: true);
        _currentFindings.RemoveAt(idx);
        FindingsListBox.Items.RemoveAt(idx);
        UpdateHeroProtectionBannerState();
        StatusFooterText.Text = $"Ignored '{finding.DetectionName}' once";
        ShowActionToast("Ignored for this session");
    }

    private async void OnExcludeSelectedFindingClick(object sender, RoutedEventArgs e)
    {
        var idx = FindingsListBox.SelectedIndex;
        if (idx < 0 || idx >= _currentFindings.Count)
        {
            StatusFooterText.Text = "Select a detection first";
            ShowActionToast("Select a detection first", isWarning: true);
            return;
        }

        var finding = _currentFindings[idx];
        var confirm = System.Windows.MessageBox.Show(
            $"{ExclusionManager.SecurityRiskExplanation}\n\nExclude path:\n{finding.FilePath}",
            "KIRON PROHORI — Confirm Exclusion",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning
        );

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        await _exclusionManager.AddExclusionAsync(
            finding.FilePath,
            ExclusionScope.IndividualFile,
            "User excluded from Detection list",
            userConfirmed: true
        );

        _currentFindings.RemoveAt(idx);
        FindingsListBox.Items.RemoveAt(idx);
        QuarantineCountText.Text = $"{_exclusionManager.GetExclusions().Count} EXCLUDED";
        UpdateHeroProtectionBannerState();
        StatusFooterText.Text = $"Excluded {Path.GetFileName(finding.FilePath)}";
        ShowActionToast("Added to Exclusions");
    }

    private async void OnRestoreSelectedQuarantineClick(object sender, RoutedEventArgs e)
    {
        var idx = QuarantineListBox.SelectedIndex;
        if (idx < 0 || idx >= _currentQuarantineItems.Count)
        {
            StatusFooterText.Text = "Select a vault item to restore";
            ShowActionToast("Select a vault item first", isWarning: true);
            return;
        }

        var item = _currentQuarantineItems[idx];
        await _quarantineManager.RestoreQuarantinedFileAsync(item.QuarantineId, userConfirmed: true);
        await _auditRepository.AppendAuditRecordAsync(
            moduleName: "MODULE_04_QUARANTINE",
            eventType: "QUARANTINE_RESTORED",
            threatOrEventName: item.DetectionName,
            targetPathOrSource: item.OriginalFilePath,
            sha256Hash: item.Sha256Hash,
            disposition: ThreatLifecycleDisposition.Unresolved,
            engineUsed: item.DetectionEngineId,
            details: $"Restored {item.OriginalFilePath} with verified SHA-256 integrity.");
        await RefreshQuarantineVaultAsync();
        UpdateHeroProtectionBannerState();
        StatusFooterText.Text = $"Restored {Path.GetFileName(item.OriginalFilePath)}";
        ShowActionToast("File restored (SHA-256 verified)");
    }

    private async void OnDeleteSelectedQuarantineClick(object sender, RoutedEventArgs e)
    {
        var idx = QuarantineListBox.SelectedIndex;
        if (idx < 0 || idx >= _currentQuarantineItems.Count)
        {
            StatusFooterText.Text = "Select a vault item to delete";
            ShowActionToast("Select a vault item first", isWarning: true);
            return;
        }

        var item = _currentQuarantineItems[idx];
        var confirm = System.Windows.MessageBox.Show(
            $"Permanently delete quarantined payload '{item.DetectionName}'?\n\nOriginal Path: {item.OriginalFilePath}\n\nThis action cannot be undone.",
            "KIRON PROHORI — Confirm Permanent Delete",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning
        );

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        await _quarantineManager.PermanentlyDeleteQuarantinedFileAsync(item.QuarantineId, userConfirmed: true);
        await _auditRepository.AppendAuditRecordAsync(
            moduleName: "MODULE_04_QUARANTINE",
            eventType: "QUARANTINE_PERMANENT_DELETE",
            threatOrEventName: item.DetectionName,
            targetPathOrSource: item.OriginalFilePath,
            sha256Hash: item.Sha256Hash,
            disposition: ThreatLifecycleDisposition.Removed,
            engineUsed: item.DetectionEngineId,
            details: $"Permanently deleted quarantined payload {item.QuarantineId} after explicit user approval.");
        await RefreshQuarantineVaultAsync();
        UpdateHeroProtectionBannerState();
        StatusFooterText.Text = $"Deleted quarantined item {item.QuarantineId[..8]}";
        ShowActionToast("Quarantined item deleted");
    }

    // =========================================================================
    // 7. BILINGUAL (EN / বাংলা) & THEME (LIGHT MINIMAL GLASS / OBSIDIAN DARK)
    // =========================================================================

    private void OnToggleLanguageClick(object sender, RoutedEventArgs e)
    {
        _currentLanguage = _currentLanguage == "en" ? "bn" : "en";
        SaveLocalUiPreferences();
        ApplyMinimalLabelsForCurrentLanguage();
        UpdateSettingsCardLabels();
        UpdateHeroProtectionBannerState();
        ShowActionToast(IsBengaliLanguage ? "ভাষা: বাংলা" : "Language: English");
    }

    private void ApplyMinimalLabelsForCurrentLanguage()
    {
        var isBn = IsBengaliLanguage;

        AppTitleBlock.Text = BilingualStrings.Get("app.title", isBn);
        AppSubtitleBlock.Text = "v2.0";
        DisclosureBannerText.Text = BilingualStrings.Get("status.honest_disclosure", isBn);

        // Crisp Left Navigation Rail labels
        if (RailHomeLabel != null) RailHomeLabel.Text = isBn ? "হোম" : "Home";
        if (RailScanLabel != null) RailScanLabel.Text = isBn ? "স্ক্যান" : "Scan";
        if (RailShieldLabel != null) RailShieldLabel.Text = isBn ? "সুরক্ষা" : "Protection";
        if (RailWebLabel != null) RailWebLabel.Text = isBn ? "ওয়েব" : "Web";
        if (RailVaultLabel != null) RailVaultLabel.Text = isBn ? "কোয়ারেন্টাইন" : "Quarantine";
        if (RailToolsLabel != null) RailToolsLabel.Text = isBn ? "টুলস" : "Tools";
        if (RailUpdateLabel != null) RailUpdateLabel.Text = isBn ? "আপডেট" : "Update";
        if (RailSettingsLabel != null) RailSettingsLabel.Text = isBn ? "সেটিংস" : "Settings";

        // Crisp 1-2 word Dashboard Tile labels
        Tile1TitleText.Text = isBn ? "স্ক্যান" : "Scan";
        Tile2TitleText.Text = isBn ? "ওয়েব" : "Web";
        Tile3TitleText.Text = isBn ? "সুরক্ষা" : "Protection";
        Tile4TitleText.Text = isBn ? "কোয়ারেন্টাইন" : "Quarantine";
        Tile5TitleText.Text = isBn ? "ইতিহাস" : "History";
        Tile6TitleText.Text = isBn ? "ইঞ্জিন" : "Engines";
        Tile7TitleText.Text = isBn ? "আপডেট" : "Update";
        Tile8TitleText.Text = isBn ? "টুলস" : "Tools";

        // Hero & quick controls
        if (HeroSmartScanLabel != null) HeroSmartScanLabel.Text = isBn ? "স্মার্ট স্ক্যান" : "Smart Scan";
        if (HeroUsbScanLabel != null) HeroUsbScanLabel.Text = isBn ? "USB স্ক্যান" : "USB Scan";
        if (DragDropStatusText != null) DragDropStatusText.Text = isBn ? "ড্রপ করে স্ক্যান" : "Drop to Scan";
        if (QuickShieldFileLabel != null) QuickShieldFileLabel.Text = isBn ? "ফাইল গার্ড" : "File Guard";
        if (QuickShieldUsbLabel != null) QuickShieldUsbLabel.Text = isBn ? "USB গার্ড" : "USB Guard";
        if (QuickShieldWebLabel != null) QuickShieldWebLabel.Text = isBn ? "ওয়েব গার্ড" : "Web Guard";
        if (QuickShieldRansomLabel != null) QuickShieldRansomLabel.Text = isBn ? "ক্যানারি" : "Canary";

        if (AboutOfficialMessageBlock != null)
        {
            AboutOfficialMessageBlock.Text = BilingualStrings.Get("AboutMessage", isBn);
        }
        if (AboutNonAffiliationBlock != null)
        {
            AboutNonAffiliationBlock.Text = BilingualStrings.Get("NonAffiliationNotice", isBn);
        }
    }

    private void OnToggleThemeClick(object sender, RoutedEventArgs e)
    {
        _isDarkTheme = !_isDarkTheme;
        SaveLocalUiPreferences();
        ApplyThemePalette();
        UpdateSettingsCardLabels();
        UpdateHeroProtectionBannerState();
        ShowActionToast(_isDarkTheme ? "Theme: Dark" : "Theme: Light");
    }

    private void ApplyThemePalette()
    {
        var res = System.Windows.Application.Current?.Resources ?? Resources;
        if (_isDarkTheme)
        {
            // Default Deep Slate (#0B1120) with #1E293B Card Borders, Translucent Emerald Icon Boxes (#1F10B981 / #4010B981), #34D399 Lucide Icons & Sleek Dark Pills (#14FFFFFF)
            res["AppCanvasBrush"] = CreateBrush("#0B1120");
            res["TitleBarBackgroundBrush"] = CreateBrush("#080D1A");
            res["UtilityBarBackgroundBrush"] = CreateBrush("#080D1A");
            res["GlassCardBrush"] = CreateBrush("#111827");
            res["GlassElevatedBrush"] = CreateBrush("#162032");
            res["GlassBorderBrush"] = CreateBrush("#1E293B");
            res["PrimaryTextBrush"] = CreateBrush("#F8FAFC");
            res["SecondaryTextBrush"] = CreateBrush("#94A3B8");
            res["MutedTextBrush"] = CreateBrush("#64748B");
            res["TileActionLinkBrush"] = CreateBrush("#34D399");
            res["TileActionLinkHoverBrush"] = CreateBrush("#6EE7B7");
            res["TileIconBoxBrush"] = CreateBrush("#1F10B981");
            res["TileIconBorderBrush"] = CreateBrush("#4010B981");
            res["TileIconGlyphBrush"] = CreateBrush("#34D399");
            res["DarkPillBackgroundBrush"] = CreateBrush("#14FFFFFF");
            res["DarkPillBorderBrush"] = CreateBrush("#24FFFFFF");
            res["DarkPillTextBrush"] = CreateBrush("#E2E8F0");
            res["DarkPillAccentTextBrush"] = CreateBrush("#34D399");
        }
        else
        {
            // Optional Light Minimal Glass Theme
            res["AppCanvasBrush"] = CreateBrush("#F3F8F6");
            res["TitleBarBackgroundBrush"] = CreateBrush("#E6F2EE");
            res["UtilityBarBackgroundBrush"] = CreateBrush("#E9F4F0");
            res["GlassCardBrush"] = CreateBrush("#FFFFFF");
            res["GlassElevatedBrush"] = CreateBrush("#F7FBF9");
            res["GlassBorderBrush"] = CreateBrush("#D1E7DD");
            res["PrimaryTextBrush"] = CreateBrush("#0F172A");
            res["SecondaryTextBrush"] = CreateBrush("#475569");
            res["MutedTextBrush"] = CreateBrush("#64748B");
            res["TileActionLinkBrush"] = CreateBrush("#047857");
            res["TileActionLinkHoverBrush"] = CreateBrush("#059669");
            res["TileIconBoxBrush"] = CreateBrush("#1F10B981");
            res["TileIconBorderBrush"] = CreateBrush("#4010B981");
            res["TileIconGlyphBrush"] = CreateBrush("#059669");
            res["DarkPillBackgroundBrush"] = CreateBrush("#E6F4EF");
            res["DarkPillBorderBrush"] = CreateBrush("#A7F3D0");
            res["DarkPillTextBrush"] = CreateBrush("#0F172A");
            res["DarkPillAccentTextBrush"] = CreateBrush("#047857");
        }

        var bgBrush = (SolidColorBrush)res["AppCanvasBrush"];
        var fgBrush = (SolidColorBrush)res["PrimaryTextBrush"];
        Background = bgBrush;
        Foreground = fgBrush;
        if (OuterWindowFrame != null)
        {
            OuterWindowFrame.Background = bgBrush;
        }
    }

    // =========================================================================
    // 8. v2.0.0 FLAGSHIP TOOLS (CANARY TRAP, PROCESS GUARD, PERSISTENCE,
    //    LIVE NETWORK/FIREWALL, HOME WI-FI AUDITOR & 3-PASS DoD SHREDDER)
    // =========================================================================

    private void OnInternetNetworkHubClick(object sender, RoutedEventArgs e)
    {
        OnWebProtectionViewClick(sender, e);
    }

    private void OnPrivacyToolsHubClick(object sender, RoutedEventArgs e)
    {
        OnPrivacyProtectionViewClick(sender, e);
    }

    private void OnDeployAndVerifyCanaryClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isShieldTab: true);
        CurrentSectionTitle.Text = "Canary Shield";
        RightPanelHeaderText.Text = "CANARY DECOY STATUS";
        QuarantineListBox.Items.Clear();

        int watchers = _ransomwareShield.StartProtectedFolderMonitoring();
        var deployed = _ransomwareShield.DeployCanaryDecoyFiles();
        var alerts = _ransomwareShield.VerifyCanaryIntegrity();

        QuarantineListBox.Items.Add($"Watchers: {watchers} | Armed Decoys: {deployed.Count} | Alerts: {alerts.Count}");

        foreach (var decoy in deployed)
        {
            QuarantineListBox.Items.Add($"[ARMED] {decoy.CanaryFilePath} ({decoy.ExpectedSha256[..16]}...)");
        }

        foreach (var alert in alerts)
        {
            QuarantineListBox.Items.Add($"[CRITICAL] {alert.AnomalyCategory}: {alert.Explanation}");
        }

        UpdateHeroProtectionBannerState();
        StatusFooterText.Text = $"Canary Shield armed ({deployed.Count} folder(s))";
        ShowActionToast(alerts.Count == 0 ? $"Canary armed ({deployed.Count} decoys)" : $"Canary alert ({alerts.Count})", isError: alerts.Count > 0);
    }

    private async void OnInspectLiveProcessesClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isExclusionsFirewallTab: true);
        CurrentSectionTitle.Text = "Processes";
        ActiveScanBannerTitle.Text = "LIVE PROCESS GUARD (BELOWNORMAL)";
        ActiveScanLivePathText.Text = "Checking running processes & digital signatures in background...";
        RightPanelHeaderText.Text = "PROCESS & MEMORY GUARD";
        QuarantineListBox.Items.Clear();
        QuarantineListBox.Items.Add("Inspecting running processes in background...");

        var findings = await PerformanceProtectionGuard.RunBelowNormalBackgroundAsync(
            () => _liveProcessGuard.InspectLiveProcesses(),
            _appShutdownCts.Token);

        QuarantineListBox.Items.Clear();
        if (findings.Count == 0)
        {
            QuarantineListBox.Items.Add("[CLEAN] No suspicious running processes detected.");
        }
        else
        {
            foreach (var p in findings)
            {
                QuarantineListBox.Items.Add(
                    $"[{p.Severity} · Risk {p.RiskScore0To100}/100] PID {p.ProcessId} ({p.ProcessName}) | Parent: {p.ParentProcessName} | Signed: {p.IsAuthenticodeSigned} | {p.Reason} | Path: {p.ExecutablePath}");
            }
        }

        ActiveScanLivePathText.Text = $"Process audit complete ({findings.Count} flagged)";
        StatusFooterText.Text = $"Process Guard: {findings.Count} flagged";
        ShowActionToast(findings.Count == 0 ? "Processes clean" : $"{findings.Count} process alert(s)", isWarning: findings.Count > 0);
    }

    private async void OnAuditPersistenceClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isExclusionsFirewallTab: true);
        CurrentSectionTitle.Text = "Startup Impact";
        ActiveScanBannerTitle.Text = "STARTUP IMPACT & PERSISTENCE GUARD";
        ActiveScanLivePathText.Text = "Analyzing startup impact & digital signatures...";
        RightPanelHeaderText.Text = "STARTUP IMPACT (HIGH / MEDIUM / LOW)";
        QuarantineListBox.Items.Clear();
        QuarantineListBox.Items.Add("Auditing Run keys, Startup folders & Scheduled Tasks off UI thread...");

        var report = await _startupImpactGuard.InspectStartupImpactAsync(_appShutdownCts.Token);
        QuarantineListBox.Items.Clear();
        QuarantineListBox.Items.Add(
            $"Startup Items: {report.TotalStartupItems} | High: {report.HighImpactCount} | Medium: {report.MediumImpactCount} | Low: {report.LowImpactCount} | OS Protected: {report.ProtectedSystemCount} | Est. Overhead: ~{report.EstimatedTotalBootOverheadMs} ms");
        QuarantineListBox.Items.Add("─────────────────────────────────────────────────────────────────────");

        foreach (var item in report.Entries.Take(60))
        {
            string osTag = item.IsProtectedSystemBinary ? "OS PROTECTED" : item.IsAuthenticodeSigned ? "SIGNED" : "UNSIGNED";
            QuarantineListBox.Items.Add(
                $"[{item.ImpactLevel.ToString().ToUpperInvariant()} · ~{item.EstimatedBootDelayMs}ms] [{osTag}] [{item.SourceType}] {item.EntryName} => {item.ResolvedExecutablePath} | {item.Recommendation}");
        }

        ActiveScanLivePathText.Text = $"Startup audit complete ({report.HighImpactCount} high-impact)";
        StatusFooterText.Text = $"Startup Impact: {report.TotalStartupItems} entries ({report.HighImpactCount} high)";
        ShowActionToast($"Startup: {report.HighImpactCount} high-impact", isWarning: report.HighImpactCount > 0);
    }

    private async void OnToggleSafeDnsClick(object sender, RoutedEventArgs e)
    {
        var nextProfile = _selectedSafeDnsProfile == SafeDnsProviderProfile.CloudflareMalwareBlocking
            ? SafeDnsProviderProfile.Quad9MalwareBlocking
            : SafeDnsProviderProfile.CloudflareMalwareBlocking;

        var endpoints = SafeDnsProtectionGuard.GetProviderEndpoints(nextProfile);
        var confirm = System.Windows.MessageBox.Show(
            $"Enable One-Click Safe DNS Protection?\n\nProvider: {endpoints.DisplayName}\nPrimary DNS: {endpoints.PrimaryIpv4}\nSecondary DNS: {endpoints.SecondaryIpv4}\n\nYour current adapter DNS settings will be backed up cleanly and can be restored to Automatic (DHCP) with one click.",
            "KIRON PROHORI — Safe DNS Protection",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        ShowActiveWorkspaceView(showScannerInspector: true, isWebDownloadTab: true);
        CurrentSectionTitle.Text = "Safe DNS";
        ActiveScanBannerTitle.Text = $"SAFE DNS · {endpoints.PrimaryIpv4}";
        RightPanelHeaderText.Text = "SAFE DNS ADAPTER STATUS";

        var result = await _safeDnsGuard.ApplySafeDnsProfileAsync(nextProfile, userConfirmed: true, _appShutdownCts.Token);
        QuarantineListBox.Items.Clear();
        QuarantineListBox.Items.Add(result.Summary);
        QuarantineListBox.Items.Add($"Backup Snapshot: {result.BackupFilePath}");
        foreach (var nic in _safeDnsGuard.GetActiveAdapterDnsSnapshots())
        {
            QuarantineListBox.Items.Add($"[{nic.DetectedProfile}] {nic.AdapterName} ({nic.InterfaceType}) -> {string.Join(", ", nic.CurrentDnsServers)}");
        }

        if (result.Success)
        {
            _selectedSafeDnsProfile = nextProfile;
            if (SafeDnsLabel != null)
            {
                SafeDnsLabel.Text = nextProfile == SafeDnsProviderProfile.CloudflareMalwareBlocking ? "1.1.1.2 ON" : "9.9.9.9 ON";
            }
            if (QuickShieldWebGuardStatus != null)
            {
                QuickShieldWebGuardStatus.Text = endpoints.PrimaryIpv4;
            }
        }

        ActiveScanLivePathText.Text = result.Summary;
        StatusFooterText.Text = result.Summary;
        ShowActionToast(
            result.Success ? $"Safe DNS ON ({endpoints.PrimaryIpv4})" : (result.RequiresAdministratorElevation ? "Run as Admin for Safe DNS" : "Safe DNS unchanged"),
            isWarning: !result.Success);
    }

    private async void OnRestoreSafeDnsDhcpClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isWebDownloadTab: true);
        CurrentSectionTitle.Text = "Safe DNS";
        ActiveScanBannerTitle.Text = "SAFE DNS · AUTOMATIC DHCP";
        RightPanelHeaderText.Text = "SAFE DNS ADAPTER STATUS";

        var result = await _safeDnsGuard.RestoreAutomaticDhcpDnsAsync(userConfirmed: true, _appShutdownCts.Token);
        QuarantineListBox.Items.Clear();
        QuarantineListBox.Items.Add(result.Summary);
        foreach (var nic in _safeDnsGuard.GetActiveAdapterDnsSnapshots())
        {
            QuarantineListBox.Items.Add($"[{nic.DetectedProfile}] {nic.AdapterName} ({nic.InterfaceType}) -> {string.Join(", ", nic.CurrentDnsServers)}");
        }

        if (result.Success)
        {
            _selectedSafeDnsProfile = SafeDnsProviderProfile.AutomaticDhcp;
            if (SafeDnsLabel != null) SafeDnsLabel.Text = "Safe DNS";
            if (QuickShieldWebGuardStatus != null) QuickShieldWebGuardStatus.Text = "MV3";
        }

        ActiveScanLivePathText.Text = result.Summary;
        StatusFooterText.Text = result.Summary;
        ShowActionToast(
            result.Success ? "DNS restored to DHCP" : (result.RequiresAdministratorElevation ? "Run as Admin to reset DNS" : "DNS unchanged"),
            isWarning: !result.Success);
    }

    private void OnInspectOutboundNetworkClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isWebDownloadTab: true);
        CurrentSectionTitle.Text = "Live Outbound Network Connections & Firewall Companion";
        RightPanelHeaderText.Text = "ACTIVE OUTBOUND TCP CONNECTIONS MAPPED TO PROCESSES";
        QuarantineListBox.Items.Clear();

        var connections = _networkMapper.GetActiveOutboundConnections();
        int suspiciousCount = connections.Count(c => c.IsSuspiciousUnsignedOutbound);
        QuarantineListBox.Items.Add($"Active Outbound Connections: {connections.Count} | Suspicious Unsigned Outbound: {suspiciousCount}");
        QuarantineListBox.Items.Add("─────────────────────────────────────────────────────────────────────");

        foreach (var conn in connections.Take(60))
        {
            string tag = conn.IsSuspiciousUnsignedOutbound ? "[SUSPICIOUS UNSIGNED]" : conn.IsAuthenticodeSigned ? "[SIGNED]" : "[UNSIGNED]";
            QuarantineListBox.Items.Add(
                $"{tag} {conn.ProcessName} (PID {conn.ProcessId}) | {conn.LocalEndpoint} -> {conn.RemoteEndpoint} ({conn.State}) | {conn.RiskAssessment}");
        }

        StatusFooterText.Text = $"Network: {connections.Count} active ({suspiciousCount} flagged)";
        ShowActionToast(suspiciousCount == 0 ? $"{connections.Count} connections mapped" : $"{suspiciousCount} suspicious outbound", isWarning: suspiciousCount > 0);
    }

    private async void OnBlockOutboundAppClick(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select Executable to Block Outbound via Windows Firewall",
            Filter = "Windows Executables (*.exe)|*.exe|All Files (*.*)|*.*"
        };

        if (dialog.ShowDialog() != true || string.IsNullOrWhiteSpace(dialog.FileName))
        {
            return;
        }

        var sig = AuthenticodeSignatureVerifier.VerifyFileSignature(dialog.FileName);
        if (sig.IsProtectedSystemBinary)
        {
            System.Windows.MessageBox.Show(
                $"Blocked for OS Safety:\n\n{sig.AssessmentNote}",
                "KIRON PROHORI — Protected System Binary",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        var confirm = System.Windows.MessageBox.Show(
            $"Create a Windows Firewall outbound block rule for:\n{dialog.FileName}\n\n(Windows Firewall stays enabled; only outbound traffic for this app will be blocked.)",
            "KIRON PROHORI — Confirm Outbound Firewall Rule",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (confirm != MessageBoxResult.Yes) return;

        try
        {
            var (applied, ruleName, output) = await ProcessNetworkConnectionMapper.BlockOutboundApplicationAsync(dialog.FileName, userConfirmed: true);
            System.Windows.MessageBox.Show(
                $"Rule: {ruleName}\nApplied: {applied}\nDetails: {output}",
                "KIRON PROHORI — Windows Firewall Companion",
                MessageBoxButton.OK,
                applied ? MessageBoxImage.Information : MessageBoxImage.Warning);
            StatusFooterText.Text = $"Firewall: {output}";
            ShowActionToast(applied ? "Outbound rule applied" : "Firewall rule skipped", isWarning: !applied);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(ex.Message, "KIRON PROHORI — Firewall Companion", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async void OnRunHomeWifiAuditClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isWebDownloadTab: true);
        CurrentSectionTitle.Text = "Home Wi-Fi & Router Security Auditor";
        RightPanelHeaderText.Text = "DEFAULT GATEWAY, ARP LAN DEVICES & RISKY PORT CHECKS";
        QuarantineListBox.Items.Clear();
        QuarantineListBox.Items.Add("Scanning default gateway, local ARP table, and risky ports (FTP 21, Telnet 23, SMB 445, RDP 3389)...");

        var report = await _wifiAuditor.RunHomeWifiAuditAsync(_appShutdownCts.Token);
        QuarantineListBox.Items.Clear();
        QuarantineListBox.Items.Add($"Default Gateway: {report.DefaultGatewayIp} ({report.LocalInterfaceName}) | Rating: {report.OverallSecurityRating}");
        QuarantineListBox.Items.Add("── RISKY ROUTER/GATEWAY PORT AUDIT ──────────────────────────────────");
        foreach (var port in report.RiskyPortResults)
        {
            QuarantineListBox.Items.Add($"[{(port.IsOpen ? "OPEN · " + port.Severity : "CLOSED · SAFE")}] Port {port.Port} ({port.ServiceName}) — {port.RemediationAdvice}");
        }
        QuarantineListBox.Items.Add($"── CONNECTED LAN DEVICES (ARP TABLE: {report.DiscoveredLanDevices.Count}) ───────────────────────");
        foreach (var dev in report.DiscoveredLanDevices)
        {
            QuarantineListBox.Items.Add($"[LAN] IP: {dev.IpAddress,-16} MAC: {dev.MacAddress,-20} Type: {dev.EntryType}");
        }

        StatusFooterText.Text = $"Wi-Fi Audit: {report.DefaultGatewayIp} ({report.DiscoveredLanDevices.Count} devices)";
        ShowActionToast($"Wi-Fi: {report.OverallSecurityRating}");
    }

    private async void OnShredFileDod3PassClick(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select Sensitive File to Shred (3-Pass DoD 5220.22-M Overwrite)",
            Filter = "All Files (*.*)|*.*"
        };

        if (dialog.ShowDialog() != true || string.IsNullOrWhiteSpace(dialog.FileName))
        {
            return;
        }

        if (AuthenticodeSignatureVerifier.IsProtectedSystemPath(dialog.FileName))
        {
            System.Windows.MessageBox.Show(
                "Refused: Protected Windows system paths cannot be shredded.",
                "KIRON PROHORI — OS Safety Guard",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        var confirm = System.Windows.MessageBox.Show(
            $"PERMANENTLY SHRED FILE?\n\n{dialog.FileName}\n\nStandard: {SecureFileShredder.Dod3PassStandard}\n\nThis file will be overwritten 3 times and CANNOT be recovered!",
            "KIRON PROHORI — Confirm 3-Pass DoD File Shredder",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm != MessageBoxResult.Yes) return;

        try
        {
            var result = await SecureFileShredder.ShredFile3PassDodAsync(dialog.FileName, userConfirmed: true, _appShutdownCts.Token);
            System.Windows.MessageBox.Show(
                result.Summary,
                "KIRON PROHORI — File Shredded",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            StatusFooterText.Text = result.Summary;
            ShowActionToast("File securely shredded (3-pass)");
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(ex.Message, "KIRON PROHORI — Shredder Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnActiveProtectionTabClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isShieldTab: true);
        CurrentSectionTitle.Text = IsBengaliLanguage ? "সুরক্ষা" : "Shield";
        ActiveScanBannerTitle.Text = "ACTIVE SHIELDS";
        ActiveScanLivePathText.Text = $"File Guard: {OnOff(_realTimeMonitor.IsMonitoringActive)} · Canary: {_ransomwareShield.DeployedCanaryCount} · Auto-Fix: {OnOff(_autoNeutralizeGuard.IsAutoNeutralizeEnabled)}";
        RightPanelHeaderText.Text = "SHIELD STATUS";
        QuarantineListBox.Items.Clear();

        var hostsStatus = _hostsBlocker.GetStatus();
        var gamingState = GamingSilentEcoDetector.EvaluateAndApply(_performanceGuard, _gamingSilentModeEnabled);
        QuarantineListBox.Items.Add($"[AUTO-FIX] {(_autoNeutralizeGuard.IsAutoNeutralizeEnabled ? "ON" : "OFF")}");
        QuarantineListBox.Items.Add($"[FILE GUARD] {(_realTimeMonitor.IsMonitoringActive ? "ACTIVE" : "READY")}");
        QuarantineListBox.Items.Add($"[CANARY] {(_ransomwareShield.IsShieldEnabled ? "ENABLED" : "PAUSED")} ({_ransomwareShield.DeployedCanaryCount} armed)");
        QuarantineListBox.Items.Add($"[HOSTS] {hostsStatus.Summary}");
        QuarantineListBox.Items.Add($"[SILENT ECO] {gamingState.ActiveStatusSummary}");
        StatusFooterText.Text = "Shield status refreshed";
    }

    private void OnDragDropZoneDragOver(object sender, System.Windows.DragEventArgs e)
    {
        if (e.Data.GetDataPresent(System.Windows.DataFormats.FileDrop))
        {
            e.Effects = System.Windows.DragDropEffects.Copy;
        }
        else
        {
            e.Effects = System.Windows.DragDropEffects.None;
        }
        e.Handled = true;
    }

    private async void OnDragDropZoneDrop(object sender, System.Windows.DragEventArgs e)
    {
        if (!e.Data.GetDataPresent(System.Windows.DataFormats.FileDrop)) return;
        if (e.Data.GetData(System.Windows.DataFormats.FileDrop) is not string[] droppedPaths || droppedPaths.Length == 0)
        {
            return;
        }

        string targetPath = droppedPaths[0];
        if (DragDropStatusText != null)
        {
            DragDropStatusText.Text = $"Scanning {Path.GetFileName(targetPath)}...";
        }

        ShowActiveWorkspaceView(showScannerInspector: true, isScanTab: true);
        CurrentSectionTitle.Text = $"Scan · {Path.GetFileName(targetPath)}";
        FindingsListBox.Items.Clear();
        _currentFindings.Clear();

        try
        {
            ScanReport report;
            if (Directory.Exists(targetPath))
            {
                report = await _scanPipeline.ScanDirectoriesAsync(ScanType.CustomFolderScan, new[] { targetPath }, cancellationToken: _appShutdownCts.Token);
            }
            else if (File.Exists(targetPath))
            {
                report = await _scanPipeline.ScanSingleFileAsync(targetPath, progress: null, cancellationToken: _appShutdownCts.Token);
            }
            else
            {
                return;
            }

            foreach (var f in report.Findings)
            {
                _currentFindings.Add(f);
                RenderFindingInList(f);
                if (_autoNeutralizeGuard.IsAutoNeutralizeEnabled && f.Verdict == DetectionVerdict.ConfirmedDetection)
                {
                    var res = await _autoNeutralizeGuard.TryNeutralizeThreatAsync(f, _quarantineManager, true, _appShutdownCts.Token);
                    FindingsListBox.Items.Add($"  ↳ [AUTO-FIX] {res.Summary}");
                }
            }

            if (report.Findings.Count == 0)
            {
                FindingsListBox.Items.Add($"[CLEAN] {report.TotalFilesScanned} file(s) scanned — 0 threats.");
            }

            if (DragDropStatusText != null)
            {
                DragDropStatusText.Text = IsBengaliLanguage ? "ড্রপ করে স্ক্যান" : "Drop to Scan";
            }

            UpdateHeroProtectionBannerState();
            StatusFooterText.Text = $"Scan done: {report.TotalFilesScanned} file(s), {report.Findings.Count} threat(s)";
            ShowActionToast(
                report.Findings.Count == 0 ? $"Clean ({report.TotalFilesScanned} scanned)" : $"{report.Findings.Count} threat(s) found",
                isError: report.Findings.Count > 0);
        }
        catch (Exception ex)
        {
            StatusFooterText.Text = $"Scan error: {ex.Message}";
            ShowActionToast("Drop scan failed", isError: true);
        }
    }

    private void OnToggleAutoNeutralizeClick(object sender, RoutedEventArgs e)
    {
        _autoNeutralizeGuard.IsAutoNeutralizeEnabled = !_autoNeutralizeGuard.IsAutoNeutralizeEnabled;
        if (AutoNeutralizeLabel != null)
        {
            AutoNeutralizeLabel.Text = _autoNeutralizeGuard.IsAutoNeutralizeEnabled ? "Auto-Fix ON" : "Auto-Fix OFF";
        }
        StatusFooterText.Text = _autoNeutralizeGuard.IsAutoNeutralizeEnabled ? "Auto-Fix ON" : "Auto-Fix OFF (Manual)";
        ShowActionToast(_autoNeutralizeGuard.IsAutoNeutralizeEnabled ? "Auto-Fix ON" : "Auto-Fix OFF", isWarning: !_autoNeutralizeGuard.IsAutoNeutralizeEnabled);
    }

    private void OnVaccinateUsbDriveClick(object sender, RoutedEventArgs e)
    {
        var removableDrives = DriveInfo.GetDrives()
            .Where(d => d.DriveType == DriveType.Removable && d.IsReady)
            .ToList();

        if (removableDrives.Count == 0)
        {
            ShowActionToast("No USB drive connected", isWarning: true);
            StatusFooterText.Text = "Connect a USB drive to vaccinate";
            return;
        }

        var results = new List<string>();
        foreach (var drive in removableDrives)
        {
            try
            {
                var res = UsbAutoHealAndVaccineGuard.VaccinateUsbDrive(drive.RootDirectory.FullName);
                results.Add(res.Summary);
            }
            catch (Exception ex)
            {
                results.Add($"Drive {drive.Name}: {ex.Message}");
            }
        }

        ShowActiveWorkspaceView(showScannerInspector: true, isShieldTab: true);
        CurrentSectionTitle.Text = "USB Vaccine";
        QuarantineListBox.Items.Clear();
        foreach (var line in results) QuarantineListBox.Items.Add(line);
        if (QuickShieldUsbGuardStatus != null) QuickShieldUsbGuardStatus.Text = "VACCINATED";
        StatusFooterText.Text = $"USB vaccinated ({removableDrives.Count} drive(s))";
        ShowActionToast($"USB vaccinated ({removableDrives.Count})");
    }

    private async void OnApplyHostsBlockerClick(object sender, RoutedEventArgs e)
    {
        var confirm = System.Windows.MessageBox.Show(
            $"Apply Reversible Malware & Phishing Hosts Blocker?\n\nTarget: {_hostsBlocker.HostsFilePath}\nBackup: {_hostsBlocker.BackupFilePath}",
            "KIRON PROHORI — Hosts Blocker",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        try
        {
            var status = await _hostsBlocker.ApplyMalwareBlockListAsync(userConfirmed: true, cancellationToken: _appShutdownCts.Token);
            if (QuickShieldWebGuardStatus != null) QuickShieldWebGuardStatus.Text = "HOSTS ON";
            StatusFooterText.Text = status.Summary;
            ShowActionToast("Hosts Blocker enabled");
        }
        catch (Exception ex)
        {
            ShowActionToast("Run as Admin to edit hosts", isWarning: true);
            System.Windows.MessageBox.Show(
                $"Run KIRON PROHORI as Administrator to update the system hosts file.\n\n{ex.Message}",
                "KIRON PROHORI — Hosts Blocker",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private async void OnRestoreHostsBackupClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var status = await _hostsBlocker.RemoveManagedBlockOrRestoreAsync(restoreOriginalBackup: true, cancellationToken: _appShutdownCts.Token);
            if (QuickShieldWebGuardStatus != null) QuickShieldWebGuardStatus.Text = "MV3";
            StatusFooterText.Text = status.Summary;
            ShowActionToast("Hosts restored");
        }
        catch (Exception ex)
        {
            ShowActionToast("Hosts restore failed", isWarning: true);
            System.Windows.MessageBox.Show($"Could not restore hosts file: {ex.Message}", "KIRON PROHORI — Hosts Blocker", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OnInspectClipboardClickFixClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isWebDownloadTab: true);
        CurrentSectionTitle.Text = "ClickFix Guard";
        RightPanelHeaderText.Text = "CLIPBOARD INSPECTION";
        QuarantineListBox.Items.Clear();

        string clipText = string.Empty;
        try
        {
            if (System.Windows.Clipboard.ContainsText())
            {
                clipText = System.Windows.Clipboard.GetText();
            }
        }
        catch
        {
            // Clipboard unavailable
        }

        var assessment = ClipboardClickFixGuard.InspectClipboardText(clipText);
        QuarantineListBox.Items.Add($"Verdict: {assessment.Severity} (Risk {assessment.RiskScore0To100}/100) | {assessment.Category}");
        QuarantineListBox.Items.Add(assessment.Explanation);
        if (assessment.IsSuspicious)
        {
            QuarantineListBox.Items.Add($"Matched: {assessment.MatchedIndicator}");
            ShowActionToast($"ClickFix Threat ({assessment.Severity})", isError: true);
            var clearConfirm = System.Windows.MessageBox.Show(
                $"CLICKFIX CLIPBOARD THREAT DETECTED!\n\n{assessment.Explanation}\n\nClear your clipboard safely now?",
                "KIRON PROHORI — ClickFix Blocked",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (clearConfirm == MessageBoxResult.Yes)
            {
                try { System.Windows.Clipboard.Clear(); } catch { }
                QuarantineListBox.Items.Add("[CLEARED] Malicious clipboard payload removed.");
                ShowActionToast("Malicious clipboard cleared");
            }
        }
        else
        {
            ShowActionToast("Clipboard clean");
        }
        StatusFooterText.Text = $"ClickFix: {assessment.Severity}";
    }

    private void OnToggleGamingSilentModeClick(object sender, RoutedEventArgs e)
    {
        _gamingSilentModeEnabled = !_gamingSilentModeEnabled;
        var state = GamingSilentEcoDetector.EvaluateAndApply(_performanceGuard, _gamingSilentModeEnabled);
        if (GamingSilentLabel != null)
        {
            GamingSilentLabel.Text = _gamingSilentModeEnabled ? "Silent ON" : "Silent AUTO";
        }
        UpdateEcoPowerModeBadgeAndLabels();
        StatusFooterText.Text = state.ActiveStatusSummary;
        ShowActionToast(_gamingSilentModeEnabled ? "Silent Mode ON" : "Silent Mode AUTO");
    }

    private void OnRunSystemHardeningAuditClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isExclusionsFirewallTab: true);
        CurrentSectionTitle.Text = "Windows System Security Hardening Auditor";
        RightPanelHeaderText.Text = "WINDOWS HARDENING CHECKS (FILE EXTENSIONS, AUTORUN, DEFENDER, UAC)";
        QuarantineListBox.Items.Clear();

        var checks = _hardeningAuditor.RunHardeningAudit(_windowsSecurityMonitor);
        int unhardened = checks.Count(c => !c.IsHardened);
        QuarantineListBox.Items.Add($"Completed {checks.Count} hardening check(s) | Hardened: {checks.Count - unhardened} | Needs Attention: {unhardened}");
        QuarantineListBox.Items.Add("─────────────────────────────────────────────────────────────────────");

        foreach (var c in checks)
        {
            QuarantineListBox.Items.Add($"[{(c.IsHardened ? "SAFE" : c.Severity)}] {c.Title} => {c.CurrentValue}");
            QuarantineListBox.Items.Add($"   ↳ {c.Recommendation}");
        }

        if (checks.Any(c => !c.IsHardened && c.SupportsOneClickSafeHardening))
        {
            var apply = System.Windows.MessageBox.Show(
                "One or more safe user-profile settings (Show Known File Extensions / Disable HKCU USB AutoRun) can be hardened safely right now.\n\nApply safe user hardening now?",
                "KIRON PROHORI — Safe Windows Hardening",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (apply == MessageBoxResult.Yes)
            {
                var (ok, summary) = SystemSecurityHardeningAuditor.ApplySafeUserHardening();
                QuarantineListBox.Items.Add($"[HARDENING RESULT] Applied={ok}: {summary}");
                StatusFooterText.Text = summary;
                ShowActionToast(ok ? "Windows hardening applied" : "Hardening partial", isWarning: !ok);
                return;
            }
        }

        StatusFooterText.Text = $"Hardening: {checks.Count - unhardened}/{checks.Count} safe";
        ShowActionToast($"Hardening: {checks.Count - unhardened}/{checks.Count} safe", isWarning: unhardened > 0);
    }

    private void OnRunSafeTempCleanupClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showScannerInspector: true, isExclusionsFirewallTab: true);
        CurrentSectionTitle.Text = "Safe Temporary Files Cleaner (Zero User Documents Touched)";
        RightPanelHeaderText.Text = "PREVIEWABLE SAFE TEMP CLEANUP (PRESERVES PASSWORDS & DOCUMENTS)";
        QuarantineListBox.Items.Clear();

        var preview = _cleanupInspector.BuildSafeTempCleanupPreview();
        double mb = Math.Round(preview.ReclaimableBytes / (1024.0 * 1024.0), 2);
        QuarantineListBox.Items.Add($"Target Directory: {preview.TargetTempDirectory}");
        QuarantineListBox.Items.Add($"Safe Candidate Files: {preview.CandidateTempFileCount} ({mb:F2} MB reclaimable)");
        QuarantineListBox.Items.Add("Guarantee: Browser passwords, cookies, bookmarks, and personal documents are strictly excluded.");
        QuarantineListBox.Items.Add("─────────────────────────────────────────────────────────────────────");

        foreach (var sample in preview.SampleCandidatePaths)
        {
            QuarantineListBox.Items.Add($"[TEMP CANDIDATE] {sample}");
        }

        if (preview.CandidateTempFileCount > 0)
        {
            var confirm = System.Windows.MessageBox.Show(
                $"Safely clean {preview.SampleCandidatePaths.Count} previewed temporary file(s) from %TEMP%?\n\nBrowser passwords, cookies, and personal documents will NOT be touched.",
                "KIRON PROHORI — Confirm Safe Temp Cleanup",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (confirm == MessageBoxResult.Yes)
            {
                int cleaned = _cleanupInspector.ExecuteUserApprovedTempCleanup(preview.SampleCandidatePaths, userApproved: true);
                QuarantineListBox.Items.Add($"[CLEANED] Removed {cleaned} temporary file(s) safely.");
                StatusFooterText.Text = $"Cleaned {cleaned} temp file(s)";
                ShowActionToast($"Cleaned {cleaned} temp file(s)");
                return;
            }
        }

        StatusFooterText.Text = $"Temp preview: {preview.CandidateTempFileCount} file(s) ({mb:F2} MB)";
        ShowActionToast($"Temp: {preview.CandidateTempFileCount} file(s) ({mb:F2} MB)");
    }

    // =========================================================================
    // OPTIONAL DIGITAL MAGIC CERTIFICATE, STREAK BADGES & TAMPER-PROOF QR STUDIO
    // =========================================================================

    private void OnOpenCertificateStudioClick(object sender, RoutedEventArgs e)
    {
        ShowActiveWorkspaceView(showCertificate: true);
        HighlightActiveRailButton(RailPrivacyToolsBtn);
        CurrentSectionTitle.Text = "Digital Magic Certificate";

        try
        {
            var (firstInstallAtUtc, fullMachineId, streak, chainValid) = _certificateManager.RecordDailyCheckpointAndGetStreak();
            string maskedMachine = DigitalMagicCertificateManager.MaskMachineId(fullMachineId);
            string freeLicenseId = DigitalMagicCertificateManager.ComputeDeterministicFreeLicenseId(fullMachineId, firstInstallAtUtc);

            CertAutoDetectedSummaryText.Text =
                $"Machine ID: {fullMachineId}\n" +
                $"Free License: {freeLicenseId}\n" +
                $"Installed: {firstInstallAtUtc.ToLocalTime():yyyy-MM-dd HH:mm}\n" +
                $"Streak: {streak.Years}y · {streak.Months}m · {streak.Weeks}w · {streak.Days}d ({streak.TotalDailyCheckpoints} Checkpoints · Chain {(chainValid ? "Verified" : "Reset")})";

            if (_lastGeneratedCertificate == null)
            {
                CertCardLicenseIdText.Text = freeLicenseId;
                CertCardInstallDateText.Text = $"Installed: {firstInstallAtUtc.ToLocalTime():yyyy-MM-dd HH:mm}";
                CertCardMaskedMachineText.Text = $"Machine: {maskedMachine}";
                CertCardStreakSummaryText.Text = $"{streak.Years}y · {streak.Months}m · {streak.Weeks}w · {streak.Days}d  ({streak.TotalDailyCheckpoints} Daily Checkpoints)";
                RenderCertificateBadgePills(streak.UnlockedBadgeTitles);
            }
        }
        catch (Exception ex)
        {
            CertAutoDetectedSummaryText.Text = $"Auto-detect notice: {ex.Message}";
        }
    }

    private void OnDetectAndGenerateCertificateClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var input = new CertificateOwnerProfileInput(
                FullName: CertFullNameTextBox.Text ?? string.Empty,
                MobileNumber: CertMobileTextBox.Text ?? string.Empty,
                Address: CertAddressTextBox.Text ?? string.Empty,
                Country: CertCountryTextBox.Text ?? string.Empty,
                OwnerPrivacyPin: CertOwnerPinBox.Password ?? string.Empty);

            GeneratedDigitalCertificate cert = _certificateManager.GenerateSignedCertificate(input);
            _lastGeneratedCertificate = cert;

            CertCardHolderNameText.Text = cert.HolderName;
            CertCardCountryText.Text = $"{cert.Country} · Free Forever (MIT)";
            CertCardLicenseIdText.Text = cert.FreeLicenseId;
            CertCardInstallDateText.Text = $"Installed: {cert.FirstInstallAtUtc.ToLocalTime():yyyy-MM-dd HH:mm}";
            CertCardMaskedMachineText.Text = $"Machine: {cert.MaskedMachineId}";
            CertCardMaskedMobileText.Text = $"Mobile: {cert.MaskedMobile}";
            CertCardStreakSummaryText.Text =
                $"{cert.Streak.Years}y · {cert.Streak.Months}m · {cert.Streak.Weeks}w · {cert.Streak.Days}d  ({cert.Streak.TotalDailyCheckpoints} Daily Checkpoints)";
            RenderCertificateBadgePills(cert.Streak.UnlockedBadgeTitles);

            CertAutoDetectedSummaryText.Text =
                $"Verified Certificate Generated!\n" +
                $"Machine ID: {cert.FullMachineId}\n" +
                $"Free License: {cert.FreeLicenseId}\n" +
                $"Private fields encrypted with AES-256-GCM Owner PIN.";

            QrMatrixResult qr = PureManagedQrCodeGenerator.EncodeText(cert.VerificationQrUrl);
            CertificateQrImage.Source = RenderQrMatrixToBitmap(qr, pixelsPerModule: 4, quietZoneModules: 3);

            StatusFooterText.Text = $"Certificate ready: {cert.FreeLicenseId}";
            ShowActionToast("Digital Magic Certificate generated");
        }
        catch (ArgumentException ex)
        {
            ShowActionToast(ex.Message, isWarning: true);
        }
        catch (Exception ex)
        {
            ShowActionToast($"Certificate error: {ex.Message}", isWarning: true);
        }
    }

    private void RenderCertificateBadgePills(IReadOnlyList<string> badgeTitles)
    {
        CertCardBadgesPanel.Children.Clear();
        foreach (string title in badgeTitles)
        {
            var badgeBorder = new System.Windows.Controls.Border
            {
                Background = CreateBrush("#1F10B981"),
                BorderBrush = CreateBrush("#4010B981"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 2, 6, 2),
                Margin = new Thickness(0, 0, 5, 4),
                Child = new System.Windows.Controls.TextBlock
                {
                    Text = title,
                    FontSize = 9.5,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = CreateBrush("#34D399")
                }
            };
            CertCardBadgesPanel.Children.Add(badgeBorder);
        }
    }

    private static WriteableBitmap RenderQrMatrixToBitmap(QrMatrixResult qr, int pixelsPerModule, int quietZoneModules)
    {
        int totalModules = qr.Size + (quietZoneModules * 2);
        int widthPx = totalModules * pixelsPerModule;
        int heightPx = widthPx;
        int stride = widthPx * 4;
        byte[] pixels = new byte[heightPx * stride];

        // Fill crisp white background
        for (int i = 0; i < pixels.Length; i += 4)
        {
            pixels[i] = 255;     // B
            pixels[i + 1] = 255; // G
            pixels[i + 2] = 255; // R
            pixels[i + 3] = 255; // A
        }

        for (int r = 0; r < qr.Size; r++)
        {
            for (int c = 0; c < qr.Size; c++)
            {
                if (!qr.Modules[r, c]) continue;
                int startY = (r + quietZoneModules) * pixelsPerModule;
                int startX = (c + quietZoneModules) * pixelsPerModule;
                for (int dy = 0; dy < pixelsPerModule; dy++)
                {
                    int rowOffset = (startY + dy) * stride;
                    for (int dx = 0; dx < pixelsPerModule; dx++)
                    {
                        int idx = rowOffset + ((startX + dx) * 4);
                        pixels[idx] = 23;      // B (#0F172A deep ink)
                        pixels[idx + 1] = 23;  // G
                        pixels[idx + 2] = 15;  // R
                        pixels[idx + 3] = 255; // A
                    }
                }
            }
        }

        var bitmap = new WriteableBitmap(widthPx, heightPx, 96, 96, PixelFormats.Bgra32, null);
        bitmap.WritePixels(new Int32Rect(0, 0, widthPx, heightPx), pixels, stride, 0);
        bitmap.Freeze();
        return bitmap;
    }

    private void OnSaveCertificatePngClick(object sender, RoutedEventArgs e)
    {
        if (_lastGeneratedCertificate == null)
        {
            ShowActionToast("Generate your certificate first", isWarning: true);
            return;
        }

        try
        {
            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Save KIRON PROHORI Digital Protection Certificate",
                Filter = "PNG Image (*.png)|*.png",
                FileName = $"KIRON-PROHORI-Certificate-{_lastGeneratedCertificate.FreeLicenseId}.png"
            };
            if (dlg.ShowDialog() != true)
            {
                return;
            }

            PrintableCertificateCardBorder.UpdateLayout();
            double actualW = Math.Max(400, PrintableCertificateCardBorder.ActualWidth);
            double actualH = Math.Max(260, PrintableCertificateCardBorder.ActualHeight);
            const double dpiScale = 2.0;
            var rtb = new RenderTargetBitmap(
                (int)Math.Ceiling(actualW * dpiScale),
                (int)Math.Ceiling(actualH * dpiScale),
                96.0 * dpiScale,
                96.0 * dpiScale,
                PixelFormats.Pbgra32);
            rtb.Render(PrintableCertificateCardBorder);

            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(rtb));
            using var fs = new FileStream(dlg.FileName, FileMode.Create, FileAccess.Write, FileShare.None);
            encoder.Save(fs);

            StatusFooterText.Text = $"Certificate saved: {Path.GetFileName(dlg.FileName)}";
            ShowActionToast("Certificate PNG saved");
        }
        catch (Exception ex)
        {
            ShowActionToast($"Save failed: {ex.Message}", isWarning: true);
        }
    }

    private void OnCopyCertificateVerifyUrlClick(object sender, RoutedEventArgs e)
    {
        if (_lastGeneratedCertificate == null)
        {
            ShowActionToast("Generate your certificate first", isWarning: true);
            return;
        }

        try
        {
            System.Windows.Clipboard.SetText(_lastGeneratedCertificate.VerificationQrUrl);
            ShowActionToast("Tamper-proof #verify link copied");
        }
        catch (Exception ex)
        {
            ShowActionToast($"Copy failed: {ex.Message}", isWarning: true);
        }
    }

    private static System.Windows.Media.Color ParseWpfColor(string hex) =>
        (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString(hex);

    private static SolidColorBrush CreateBrush(string hex) =>
        new(ParseWpfColor(hex));
}
