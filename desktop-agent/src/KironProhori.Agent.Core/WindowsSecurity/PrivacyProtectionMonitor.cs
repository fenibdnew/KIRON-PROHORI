using System;
using System.Collections.Generic;
using KironProhori.Agent.Core.Models;
using Microsoft.Win32;

namespace KironProhori.Agent.Core.WindowsSecurity;

/// <summary>
/// MODULE 7 — Webcam and Microphone Privacy Monitoring Dashboard.
/// 
/// Responsibilities:
/// - Reads Windows 10/11 CapabilityAccessManager ConsentStore registry keys read-only for "webcam" and "microphone".
/// - Displays global device consent state and per-application permission entries.
/// - Clearly explains the technical limitations of user-mode Windows permission monitoring.
/// - NEVER promises that every camera or microphone hardware access can be detected or blocked.
/// - NEVER disables hardware devices or modifies Windows privacy permissions without user approval.
/// </summary>
public sealed class PrivacyProtectionMonitor
{
    public const string LimitationDisclosure =
        "KIRON PROHORI inspects Windows CapabilityAccessManager ConsentStore registry entries read-only to display " +
        "camera and microphone consent policies and recent application access timestamps. It does not install kernel " +
        "AVStream drivers, does not promise that every direct hardware access can be detected or blocked, and never " +
        "modifies Windows privacy settings or disables devices automatically.";

    private const string ConsentStoreBaseKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    public CameraMicPrivacySnapshot GetPrivacySnapshot()
    {
        var now = DateTimeOffset.UtcNow;
        if (!OperatingSystem.IsWindows())
        {
            return new CameraMicPrivacySnapshot(
                CameraMonitoringState: SuiteFeatureState.Unavailable,
                MicrophoneMonitoringState: SuiteFeatureState.Unavailable,
                GlobalCameraConsent: "Unavailable (Non-Windows Host)",
                GlobalMicrophoneConsent: "Unavailable (Non-Windows Host)",
                ApplicationPermissions: Array.Empty<DevicePermissionAppEntry>(),
                LimitationDisclosure: LimitationDisclosure,
                CapturedAtUtc: now
            );
        }

        var appEntries = new List<DevicePermissionAppEntry>();
        string cameraGlobal = ReadDeviceCategoryConsent("webcam", "Webcam", appEntries);
        string micGlobal = ReadDeviceCategoryConsent("microphone", "Microphone", appEntries);

        return new CameraMicPrivacySnapshot(
            CameraMonitoringState: SuiteFeatureState.Enabled,
            MicrophoneMonitoringState: SuiteFeatureState.Enabled,
            GlobalCameraConsent: cameraGlobal,
            GlobalMicrophoneConsent: micGlobal,
            ApplicationPermissions: appEntries,
            LimitationDisclosure: LimitationDisclosure,
            CapturedAtUtc: now
        );
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static string ReadDeviceCategoryConsent(
        string capabilityKeyName,
        string displayCategory,
        List<DevicePermissionAppEntry> appSink)
    {
        string subKeyPath = $@"{ConsentStoreBaseKey}\{capabilityKeyName}";
        string globalConsent = "Allow (Default Windows Policy)";

        try
        {
            using var rootKey = Registry.CurrentUser.OpenSubKey(subKeyPath, writable: false)
                ?? Registry.LocalMachine.OpenSubKey(subKeyPath, writable: false);

            if (rootKey == null)
            {
                return "Managed by Windows Settings (ConsentStore key not present)";
            }

            if (rootKey.GetValue("Value") is string val && !string.IsNullOrWhiteSpace(val))
            {
                globalConsent = val;
            }

            foreach (string childName in rootKey.GetSubKeyNames())
            {
                if (childName.Equals("NonPackaged", StringComparison.OrdinalIgnoreCase))
                {
                    using var nonPkgKey = rootKey.OpenSubKey(childName, writable: false);
                    if (nonPkgKey != null)
                    {
                        foreach (string exeKeyName in nonPkgKey.GetSubKeyNames())
                        {
                            using var appKey = nonPkgKey.OpenSubKey(exeKeyName, writable: false);
                            if (appKey != null)
                            {
                                AddAppEntryFromRegistryKey(displayCategory, exeKeyName.Replace('#', '\\'), appKey, $@"{subKeyPath}\NonPackaged\{exeKeyName}", appSink);
                            }
                        }
                    }
                }
                else
                {
                    using var pkgKey = rootKey.OpenSubKey(childName, writable: false);
                    if (pkgKey != null)
                    {
                        AddAppEntryFromRegistryKey(displayCategory, childName, pkgKey, $@"{subKeyPath}\{childName}", appSink);
                    }
                }
            }
        }
        catch
        {
            globalConsent = "Read-Only Access Restricted";
        }

        return globalConsent;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void AddAppEntryFromRegistryKey(
        string displayCategory,
        string appId,
        RegistryKey appKey,
        string sourcePath,
        List<DevicePermissionAppEntry> appSink)
    {
        string consent = appKey.GetValue("Value")?.ToString() ?? "Prompt";
        long lastStart = appKey.GetValue("LastUsedTimeStart") is long s ? s : 0L;
        long lastStop = appKey.GetValue("LastUsedTimeStop") is long e ? e : 0L;
        // In Windows CapabilityAccessManager, LastUsedTimeStart > 0 and LastUsedTimeStop == 0 indicates currently active use
        bool isActive = lastStart > 0 && lastStop == 0;

        appSink.Add(new DevicePermissionAppEntry(
            DeviceCategory: displayCategory,
            ApplicationId: appId,
            ConsentValue: consent,
            IsCurrentlyActive: isActive,
            SourceRegistryPath: sourcePath
        ));
    }

    /// <summary>
    /// PHASE 6 — Builds a unified Privacy Dashboard summary combining camera/microphone consent audit,
    /// zero-telemetry privacy guarantee, and read-only user-mode limitation disclosure.
    /// </summary>
    public PrivacyDashboardSummaryReport GetPrivacyDashboardSummary()
    {
        var snap = GetPrivacySnapshot();
        int activeCameraCount = 0;
        int activeMicCount = 0;

        foreach (var entry in snap.ApplicationPermissions)
        {
            if (!entry.IsCurrentlyActive) continue;
            if (entry.DeviceCategory.Equals("Webcam", StringComparison.OrdinalIgnoreCase)) activeCameraCount++;
            if (entry.DeviceCategory.Equals("Microphone", StringComparison.OrdinalIgnoreCase)) activeMicCount++;
        }

        return new PrivacyDashboardSummaryReport(
            TelemetryCollectedByDefault: false,
            AutomaticFileUploadEnabled: false,
            CameraConsentStatus: snap.GlobalCameraConsent,
            MicrophoneConsentStatus: snap.GlobalMicrophoneConsent,
            ActiveCameraAppCount: activeCameraCount,
            ActiveMicrophoneAppCount: activeMicCount,
            TotalAuditedPermissionEntries: snap.ApplicationPermissions.Count,
            HonestUserModeDisclosure: LimitationDisclosure
        );
    }

    /// <summary>
    /// v2.0.0 — Returns applications currently accessing the webcam or microphone right now
    /// (Windows CapabilityAccessManager ConsentStore LastUsedTimeStart &gt; 0 and LastUsedTimeStop == 0).
    /// </summary>
    public IReadOnlyList<ActiveHardwarePrivacyAlert> GetActiveWebcamAndMicAlerts(CameraMicPrivacySnapshot? snapshotOverride = null)
    {
        var snap = snapshotOverride ?? GetPrivacySnapshot();
        var alerts = new List<ActiveHardwarePrivacyAlert>();

        foreach (var entry in snap.ApplicationPermissions)
        {
            if (!entry.IsCurrentlyActive) continue;
            alerts.Add(new ActiveHardwarePrivacyAlert(
                DeviceCategory: entry.DeviceCategory,
                ApplicationId: entry.ApplicationId,
                AlertSeverity: "HIGH",
                AlertMessage: $"{entry.DeviceCategory} is currently IN USE by '{entry.ApplicationId}' (Consent: {entry.ConsentValue}).",
                SourceRegistryPath: entry.SourceRegistryPath,
                DetectedAtUtc: snap.CapturedAtUtc
            ));
        }

        return alerts;
    }
}

public sealed record ActiveHardwarePrivacyAlert(
    string DeviceCategory,
    string ApplicationId,
    string AlertSeverity,
    string AlertMessage,
    string SourceRegistryPath,
    DateTimeOffset DetectedAtUtc
);

public sealed record PrivacyDashboardSummaryReport(
    bool TelemetryCollectedByDefault,
    bool AutomaticFileUploadEnabled,
    string CameraConsentStatus,
    string MicrophoneConsentStatus,
    int ActiveCameraAppCount,
    int ActiveMicrophoneAppCount,
    int TotalAuditedPermissionEntries,
    string HonestUserModeDisclosure
);
