using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using MelonLoader;
using MelonLoader.Utils;
using MLVScan.Models;
using MLVScan.Models.Rules;
using MLVScan.Services;
using UnityEngine;

[assembly: MelonInfo(typeof(MLVScan.MelonLoader.MelonLoaderPlugin), "MLVScan", MLVScan.PlatformConstants.PlatformVersion, "Bars")]
[assembly: MelonPriority(Int32.MinValue)]
[assembly: MelonColor(255, 139, 0, 0)]

namespace MLVScan.MelonLoader
{
    /// <summary>
    /// MelonLoader plugin entry point for MLVScan.
    /// Sets up services and orchestrates scanning, disabling, and reporting.
    /// </summary>
    public class MelonLoaderPlugin : MelonPlugin
    {
        private MelonLoaderServiceFactory _serviceFactory;
        private MelonConfigManager _configManager;
        private MelonPlatformEnvironment _environment;
        private MelonPluginScanner _pluginScanner;
        private MelonPluginDisabler _pluginDisabler;
        private IlDumpService _ilDumpService;
        private DeveloperReportGenerator _developerReportGenerator;
        private ReportUploadService _reportUploadService;
        private bool _initialized = false;
        private SharingConsentView _sharingConsentView;
        private string _pendingUploadPath = string.Empty;
        private string _pendingUploadModName = string.Empty;
        private string _pendingUploadVerdictKind = string.Empty;
        private string _pendingUploadScanStatus = string.Empty;
        private bool _pendingUploadWasBlocked = true;
        private List<ScanFinding> _pendingUploadFindings;

        public override void OnEarlyInitializeMelon()
        {
            try
            {
                LoggerInstance.Msg("Pre-scanning for malicious mods...");

                _serviceFactory = new MelonLoaderServiceFactory(LoggerInstance);
                _configManager = _serviceFactory.CreateConfigManager();
                _environment = _serviceFactory.CreateEnvironment();

                _pluginScanner = _serviceFactory.CreatePluginScanner();
                _pluginDisabler = _serviceFactory.CreatePluginDisabler();
                _ilDumpService = _serviceFactory.CreateIlDumpService();
                _developerReportGenerator = _serviceFactory.CreateDeveloperReportGenerator();
                _reportUploadService = _serviceFactory.CreateReportUploadService();

                if (SharingConsentPolicy.NeedsDecision(_configManager.Config))
                    _sharingConsentView = new SharingConsentView(
                        SharingConsentPolicy.InitialFileChoice(_configManager.Config), HandleUploadConsentDecision);
                _initialized = true;

                ScanAndDisableMods(true);
            }
            catch (Exception ex)
            {
                LoggerInstance.Error($"Error in pre-mod scan: {ex.Message}");
                LoggerInstance.Error(ex.StackTrace);
            }
        }

        public override void OnInitializeMelon()
        {
            try
            {
                LoggerInstance.Msg("MLVScan initialization complete");

                if (_configManager.Config.WhitelistedHashes.Length > 0)
                {
                    LoggerInstance.Msg($"{_configManager.Config.WhitelistedHashes.Length} mod(s) are whitelisted and won't be scanned");
                    LoggerInstance.Msg("To manage whitelisted mods, edit MelonPreferences.cfg");
                }
            }
            catch (Exception ex)
            {
                LoggerInstance.Error($"Error initializing MLVScan: {ex.Message}");
                LoggerInstance.Error(ex.StackTrace);
            }
        }

        public override void OnGUI() => _sharingConsentView?.Draw();

        public override void OnDeinitializeMelon() => _sharingConsentView?.Dispose();

        public Dictionary<string, ScannedPluginResult> ScanAndDisableMods(bool force = false)
        {
            try
            {
                if (!_initialized)
                {
                    LoggerInstance.Error("Cannot scan mods - MLVScan not properly initialized");
                    return new Dictionary<string, ScannedPluginResult>();
                }

                LoggerInstance.Msg("Scanning mods for threats...");
                var scanResults = _pluginScanner.ScanAllPlugins(force);

                var attentionResults = scanResults
                    .Where(kv => kv.Value != null && ScanResultFacts.RequiresAttention(kv.Value))
                    .ToDictionary(kv => kv.Key, kv => kv.Value);

                if (attentionResults.Count > 0)
                {
                    var disabledMods = _pluginDisabler.DisableSuspiciousPlugins(attentionResults, force);
                    var autoDisableActive = force || (_configManager?.Config?.EnableAutoDisable ?? false);

                    // The report header carries the blocked/review counts and the footer carries whitelist guidance.
                    GenerateDetailedReports(disabledMods, attentionResults, autoDisableActive);
                }
                else
                {
                    LoggerInstance.Msg("No mods requiring action were found");
                }

                return attentionResults;
            }
            catch (Exception ex)
            {
                LoggerInstance.Error($"Error scanning mods: {ex.Message}");
                return new Dictionary<string, ScannedPluginResult>();
            }
        }

        private void GenerateDetailedReports(
            List<DisabledPluginInfo> disabledMods,
            Dictionary<string, ScannedPluginResult> scanResults,
            bool autoDisableActive)
        {
            var config = _configManager?.Config;
            var isDeveloperMode = config?.Scan?.DeveloperMode ?? false;
            var disabledByPath = (disabledMods ?? new List<DisabledPluginInfo>())
                .ToDictionary(info => info.OriginalPath, StringComparer.OrdinalIgnoreCase);
            var reportDirectory = _environment?.ReportsDirectory
                ?? Path.Combine(MelonEnvironment.UserDataDirectory, "MLVScan", "Reports");
            var consoleOptions = new ScanConsoleReportOptions
            {
                ItemNoun = "mod",
                AutoDisableActive = autoDisableActive,
                WhitelistInstruction = "add its SHA256 hash to the MLVScan → WhitelistedHashes setting in MelonPreferences.cfg",
                ReportsDirectory = reportDirectory,
                DeveloperMode = isDeveloperMode
            };

            var orderedResults = scanResults
                .OrderBy(kv => Path.GetFileName(kv.Key), StringComparer.OrdinalIgnoreCase)
                .ToList();
            var entries = orderedResults
                .Select(kv => new ScanConsoleEntry
                {
                    FileName = Path.GetFileName(kv.Key),
                    Result = kv.Value ?? new ScannedPluginResult(),
                    WasBlocked = disabledByPath.ContainsKey(kv.Key)
                })
                .ToList();

            WriteConsoleLines(ScanConsoleReport.BuildHeader(entries, config, consoleOptions));

            for (var index = 0; index < orderedResults.Count; index++)
            {
                var scanPath = orderedResults[index].Key;
                var scanResult = orderedResults[index].Value;
                var entry = entries[index];
                disabledByPath.TryGetValue(scanPath, out var modInfo);

                var wasBlocked = modInfo != null;
                var modName = entry.FileName;
                var fileHash = modInfo?.FileHash ?? scanResult?.FileHash ?? string.Empty;
                var originalPath = modInfo?.OriginalPath ?? scanResult?.FilePath ?? string.Empty;
                var accessiblePath = wasBlocked && File.Exists(modInfo.DisabledPath)
                    ? modInfo.DisabledPath
                    : (scanResult?.FilePath ?? scanPath);
                var actualFindings = scanResult?.Findings ?? new List<ScanFinding>();
                var threatVerdict = modInfo?.ThreatVerdict ?? scanResult?.ThreatVerdict ?? new ThreatVerdictInfo();
                var scanStatus = modInfo?.ScanStatus ?? scanResult?.ScanStatus ?? new ScanStatusInfo();
                var outcomeLabel = ThreatVerdictTextFormatter.GetOutcomeLabel(scanResult);
                var outcomeSummary = ThreatVerdictTextFormatter.GetOutcomeSummary(scanResult);
                var actionText = ScanConsoleReport.GetActionText(scanResult, wasBlocked, config, autoDisableActive);
                var groupedFindings = actualFindings
                    .GroupBy(f => f.Description)
                    .ToDictionary(g => g.Key, g => g.ToList());
                var severityCounts = actualFindings
                    .GroupBy(f => f.Severity)
                    .OrderByDescending(g => (int)g.Key)
                    .ToDictionary(g => g.Key, g => g.Count());

                // Uploads keep their original condition: only after the report step completes.
                var reportStepCompleted = false;
                try
                {
                    if (!Directory.Exists(reportDirectory))
                    {
                        Directory.CreateDirectory(reportDirectory);
                    }

                    var timestamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
                    var reportPath = Path.Combine(reportDirectory, $"{modName}_{timestamp}.report.txt");
                    var promptDirectory = Path.Combine(reportDirectory, "Prompts");
                    if (!Directory.Exists(promptDirectory))
                    {
                        Directory.CreateDirectory(promptDirectory);
                    }

                    if (_configManager?.Config?.DumpFullIlReports == true &&
                        _ilDumpService != null &&
                        scanStatus.Kind == ScanStatusKind.Complete)
                    {
                        var ilDirectory = Path.Combine(reportDirectory, "IL");
                        var ilDumpPath = Path.Combine(ilDirectory, $"{modName}_{timestamp}.il.txt");
                        var dumped = _ilDumpService.TryDumpAssembly(accessiblePath, ilDumpPath);
                        entry.Notes.Add(dumped
                            ? $"Full IL dump: {ilDumpPath}"
                            : "Failed to dump IL for this mod (see logs for details).");
                    }
                    else if (_configManager?.Config?.DumpFullIlReports == true &&
                             scanStatus.Kind == ScanStatusKind.RequiresReview)
                    {
                        entry.Notes.Add("Skipped the full IL dump because this file was not fully analyzed.");
                    }

                    var promptGenerator = scanStatus.Kind == ScanStatusKind.Complete
                        ? _serviceFactory.CreatePromptGenerator()
                        : null;

                    using (var writer = new StreamWriter(reportPath))
                    {
                        if (isDeveloperMode && _developerReportGenerator != null)
                        {
                            var devReport = _developerReportGenerator.GenerateFileReport(modName, fileHash, actualFindings, threatVerdict, scanStatus);
                            writer.Write(devReport);
                        }
                        else
                        {
                            writer.WriteLine("MLVScan Security Report");
                            writer.WriteLine(PlatformConstants.GetFullVersionInfo());
                            writer.WriteLine($"Generated: {DateTime.Now}");
                            writer.WriteLine($"Mod File: {modName}");
                            writer.WriteLine($"Outcome: {outcomeLabel}");
                            if (!string.IsNullOrWhiteSpace(outcomeSummary))
                            {
                                writer.WriteLine($"Outcome Summary: {outcomeSummary}");
                            }
                            writer.WriteLine($"Action Taken: {actionText}");
                            writer.WriteLine($"SHA256 Hash: {fileHash}");
                            writer.WriteLine($"Original Path: {originalPath}");
                            writer.WriteLine($"{(wasBlocked ? "Disabled Path" : "Current Path")}: {accessiblePath}");
                            writer.WriteLine($"Path Used For Analysis: {accessiblePath}");
                            writer.WriteLine($"Total Retained Findings: {actualFindings.Count}");
                            writer.WriteLine();
                            ThreatVerdictTextFormatter.WriteThreatVerdictSection(writer, threatVerdict);
                            ThreatVerdictTextFormatter.WriteScanStatusSection(writer, scanStatus, actualFindings);
                            writer.WriteLine("\nSeverity Breakdown:");
                            foreach (var severityCount in severityCounts)
                            {
                                writer.WriteLine($"- {severityCount.Key}: {severityCount.Value} issue(s)");
                            }
                            writer.WriteLine("==============================================");

                            foreach (var group in groupedFindings)
                            {
                                writer.WriteLine($"\n== {group.Key} ==");
                                writer.WriteLine($"Severity: {group.Value[0].Severity}");
                                writer.WriteLine($"Instances: {group.Value.Count}");
                                writer.WriteLine("\nLocations & Analysis:");
                                foreach (var finding in group.Value)
                                {
                                    writer.WriteLine($"- {finding.Location}");

                                    if (finding.HasCallChain && finding.CallChain != null)
                                    {
                                        writer.WriteLine("  Call Chain Analysis:");
                                        writer.WriteLine($"  {finding.CallChain.Summary}");
                                        writer.WriteLine("  Attack Path:");
                                        foreach (var node in finding.CallChain.Nodes)
                                        {
                                            var prefix = node.NodeType switch
                                            {
                                                CallChainNodeType.EntryPoint => "[ENTRY]",
                                                CallChainNodeType.IntermediateCall => "[CALL]",
                                                CallChainNodeType.SuspiciousDeclaration => "[DECL]",
                                                _ => "[???]"
                                            };
                                            writer.WriteLine($"    {prefix} {node.Location}");
                                            if (!string.IsNullOrEmpty(node.Description))
                                            {
                                                writer.WriteLine($"         {node.Description}");
                                            }
                                        }
                                    }

                                    if (finding.HasDataFlow && finding.DataFlowChain != null)
                                    {
                                        writer.WriteLine("  Data Flow Analysis:");
                                        writer.WriteLine($"  Pattern: {finding.DataFlowChain.Pattern}");
                                        writer.WriteLine($"  {finding.DataFlowChain.Summary}");
                                        if (finding.DataFlowChain.IsCrossMethod)
                                        {
                                            writer.WriteLine($"  Cross-method flow through {finding.DataFlowChain.InvolvedMethods.Count} methods");
                                        }

                                        writer.WriteLine("  Data Flow Chain:");
                                        foreach (var node in finding.DataFlowChain.Nodes)
                                        {
                                            var prefix = node.NodeType switch
                                            {
                                                DataFlowNodeType.Source => "[SOURCE]",
                                                DataFlowNodeType.Transform => "[TRANSFORM]",
                                                DataFlowNodeType.Sink => "[SINK]",
                                                DataFlowNodeType.Intermediate => "[PASS]",
                                                _ => "[???]"
                                            };
                                            writer.WriteLine(
                                                $"    {prefix} {node.Operation} ({node.DataDescription}) @ {node.Location}");
                                        }
                                    }

                                    if (!string.IsNullOrEmpty(finding.CodeSnippet))
                                    {
                                        writer.WriteLine("  Code Snippet (IL):");
                                        foreach (var line in finding.CodeSnippet.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                                        {
                                            writer.WriteLine($"    {line}");
                                        }
                                        writer.WriteLine();
                                    }
                                }
                            }

                            WriteSecurityNoticeToReport(writer, scanResult, threatVerdict, scanStatus, wasBlocked);
                        }
                    }

                    entry.ReportPath = reportPath;

                    if (promptGenerator != null &&
                        promptGenerator.SavePromptToFile(accessiblePath, actualFindings, promptDirectory))
                    {
                        entry.PromptPath = Path.Combine(promptDirectory, $"{modName}.prompt.md");
                    }

                    reportStepCompleted = true;
                }
                catch (Exception ex)
                {
                    LoggerInstance.Error($"Failed to save detailed report: {ex.Message}");
                }

                WriteConsoleLines(ScanConsoleReport.BuildFileBlock(entry, config, consoleOptions));

                if (SharingConsentPolicy.IsReviewCandidate(threatVerdict, scanStatus))
                {
                    QueueConsentPromptIfNeeded(accessiblePath, modName, actualFindings, threatVerdict, scanStatus, wasBlocked);
                }

                if (reportStepCompleted &&
                    SharingConsentPolicy.CanUploadFiles(_configManager?.Config) &&
                    _reportUploadService != null &&
                    SharingConsentPolicy.IsReviewCandidate(threatVerdict, scanStatus))
                {
                    try
                    {
                        var apiBaseUrl = _configManager.GetReportUploadApiBaseUrl();
                        if (!string.IsNullOrWhiteSpace(apiBaseUrl) && File.Exists(accessiblePath))
                        {
                            var assemblyBytes = ReportUploadService.ReadPrivateSampleBytes(accessiblePath, _reportUploadService.RecordPreparationFailure);
                            var metadata = BuildSubmissionMetadata(modName, actualFindings);
                            metadata.OriginalVerdict = threatVerdict.Kind.ToString();
                            metadata.OriginalScanStatus = scanStatus.Kind.ToString();
                            _reportUploadService.UploadReportNonBlocking(assemblyBytes, modName, metadata, apiBaseUrl);
                        }
                    }
                    catch (Exception uploadEx)
                    {
                        LoggerInstance.Warning($"Report upload skipped for {modName}: {uploadEx.Message}");
                    }
                }
            }

            WriteConsoleLines(ScanConsoleReport.BuildFooter(entries, config, consoleOptions));
        }

        private void WriteConsoleLines(IEnumerable<ScanConsoleLine> lines)
        {
            foreach (var line in lines)
            {
                if (line.Level == ScanConsoleLineLevel.Warning)
                {
                    LoggerInstance.Warning(line.Text);
                }
                else
                {
                    LoggerInstance.Msg(line.Text);
                }
            }
        }

        private void QueueConsentPromptIfNeeded(
            string accessiblePath,
            string modName,
            List<ScanFinding> findings,
            ThreatVerdictInfo threatVerdict,
            ScanStatusInfo scanStatus,
            bool wasBlocked)
        {
            if (_configManager == null || !string.IsNullOrWhiteSpace(_pendingUploadPath))
            {
                return;
            }

            var config = _configManager.Config;
            if (!SharingConsentPolicy.NeedsDecision(config))
            {
                return;
            }

            _pendingUploadPath = accessiblePath;
            _pendingUploadModName = modName;
            _pendingUploadVerdictKind = threatVerdict?.Kind.ToString() ?? string.Empty;
            _pendingUploadScanStatus = scanStatus?.Kind.ToString() ?? string.Empty;
            _pendingUploadWasBlocked = wasBlocked;
            _pendingUploadFindings = findings;

            config.ReportUploadConsentPending = true;
            config.PendingReportUploadPath = accessiblePath ?? string.Empty;
            config.PendingReportUploadVerdictKind = _pendingUploadVerdictKind;
            config.PendingReportUploadScanStatusKind = _pendingUploadScanStatus;
            _configManager.SaveConfig(config);

            LoggerInstance.Warning("MLVScan is waiting for your upload consent decision in the in-game popup.");
        }

        private void HandleUploadConsentDecision(bool approved, bool shareFiles)
        {
            if (_configManager == null)
            {
                return;
            }

            var config = _configManager.Config;
            SharingConsentPolicy.ApplyDecision(config, approved, shareFiles, DateTimeOffset.UtcNow);
            _configManager.SaveConfig(config);

            if (!SharingConsentPolicy.CanUploadFiles(config))
            {
                LoggerInstance.Msg("MLVScan sharing preferences saved. File uploads are off.");
                _pendingUploadPath = string.Empty;
                _pendingUploadModName = string.Empty;
                _pendingUploadVerdictKind = string.Empty;
                _pendingUploadWasBlocked = true;
                _pendingUploadFindings = null;
                return;
            }

            LoggerInstance.Msg("MLVScan sharing preferences saved. File uploads are enabled.");

            try
            {
                if (_reportUploadService != null && !string.IsNullOrWhiteSpace(_pendingUploadPath) && File.Exists(_pendingUploadPath))
                {
                    var apiBaseUrl = _configManager.GetReportUploadApiBaseUrl();
                    if (!string.IsNullOrWhiteSpace(apiBaseUrl))
                    {
                        var assemblyBytes = ReportUploadService.ReadPrivateSampleBytes(_pendingUploadPath, _reportUploadService.RecordPreparationFailure);
                        var metadata = BuildSubmissionMetadata(_pendingUploadModName, _pendingUploadFindings ?? new List<ScanFinding>());
                        metadata.OriginalVerdict = _pendingUploadVerdictKind;
                        metadata.OriginalScanStatus = _pendingUploadScanStatus;
                        _reportUploadService.UploadReportNonBlocking(assemblyBytes, _pendingUploadModName, metadata, apiBaseUrl);
                    }
                }
            }
            catch (Exception uploadEx)
            {
                LoggerInstance.Warning($"Report upload skipped for {_pendingUploadModName}: {uploadEx.Message}");
            }
            finally
            {
                _pendingUploadPath = string.Empty;
                _pendingUploadModName = string.Empty;
                _pendingUploadVerdictKind = string.Empty;
                _pendingUploadWasBlocked = true;
                _pendingUploadFindings = null;
            }
        }

        private SubmissionMetadata BuildSubmissionMetadata(string modName, List<ScanFinding> findings)
        {
            var summary = findings
                .Take(20)
                .Select(f => new FindingSummaryItem
                {
                    RuleId = f.RuleId,
                    Description = f.Description,
                    Severity = f.Severity.ToString(),
                    Location = RedactionHelper.RedactLocation(f.Location)
                })
                .ToList();

            return new SubmissionMetadata
            {
                LoaderType = "MelonLoader",
                LoaderVersion = null,
                PluginVersion = PlatformConstants.PlatformVersion,
                ModName = RedactionHelper.RedactFilename(modName),
                FindingSummary = summary,
                OriginalFindings = findings,
                ConsentVersion = SharingConsentPolicy.CurrentVersion.ToString(),
                ConsentTimestamp = _configManager.Config.SharingConsentTimestamp
            };
        }

        private static void WriteSecurityNoticeToReport(
            StreamWriter writer,
            ScannedPluginResult scanResult,
            ThreatVerdictInfo threatVerdict,
            ScanStatusInfo scanStatus,
            bool wasBlocked)
        {
            writer.WriteLine("\n\n============== SECURITY NOTICE ==============\n");
            writer.WriteLine("IMPORTANT: READ THIS SECURITY INFORMATION\n");
            writer.WriteLine(wasBlocked
                ? "MLVScan detected and disabled this mod before it was loaded."
                : "MLVScan flagged this mod for review but did not block it under the current configuration.");
            if (IsKnownThreatVerdict(threatVerdict))
            {
                writer.WriteLine("This mod is likely malware because it matched previously analyzed malware intelligence.\n");
                writer.WriteLine("YOUR SYSTEM SECURITY STATUS:");
                writer.WriteLine("- If this is your FIRST TIME starting the game with this mod installed:");
                writer.WriteLine("  Your PC is likely SAFE as MLVScan prevented the mod from loading.");
                writer.WriteLine("\n- If you have PREVIOUSLY PLAYED the game with this mod loaded:");
                writer.WriteLine("  Your system MAY BE INFECTED with malware. Take action immediately.\n");
                writer.WriteLine("RECOMMENDED SECURITY STEPS:");
                writer.WriteLine("1. Check with the modding community first - no detection system is perfect");
                writer.WriteLine("   Join the modding Discord at: https://discord.gg/UD4K4chKak");
                writer.WriteLine("   Ask about this mod in the #MLVScan or #report-mods channels to confirm if it is actually malicious");
                writer.WriteLine("\n2. Run a full system scan with a reputable antivirus program");
                writer.WriteLine("   Free option: Malwarebytes (https://www.malwarebytes.com/)");
                writer.WriteLine("   Malwarebytes is recommended as a free and effective antivirus solution");
                writer.WriteLine("\n3. Run Microsoft Safety Scanner as a secondary check");
                writer.WriteLine("   Download: https://learn.microsoft.com/en-us/defender-endpoint/safety-scanner-download");
                writer.WriteLine("\n4. Update all your software from official sources");
                writer.WriteLine("\n5. Change passwords for important accounts (from a clean device if possible)");
                writer.WriteLine("\n6. Monitor your accounts for any suspicious activity");
                writer.WriteLine("\nDETAILED MALWARE REMOVAL GUIDES:");
                writer.WriteLine("- Malwarebytes Guide: https://www.malwarebytes.com/cybersecurity/basics/how-to-remove-virus-from-computer");
                writer.WriteLine("- Microsoft Safety Scanner: https://learn.microsoft.com/en-us/defender-endpoint/safety-scanner-download");
                writer.WriteLine("- XWorm (Common Modding Malware) Removal Guide: https://www.pcrisk.com/removal-guides/27436-xworm-rat");
            }
            else if (threatVerdict?.Kind == ThreatVerdictKind.Suspicious)
            {
                writer.WriteLine("This mod was flagged because it triggered suspicious correlated behavior.\n");
                writer.WriteLine("IMPORTANT:");
                writer.WriteLine("- This may still be a false positive.");
                writer.WriteLine("- Review the report details and verify the mod with trusted community sources before assuming infection.\n");
                writer.WriteLine("RECOMMENDED REVIEW STEPS:");
                writer.WriteLine("1. Check with the modding community first - no detection system is perfect");
                writer.WriteLine("   Join the modding Discord at: https://discord.gg/UD4K4chKak");
                writer.WriteLine("   Ask about this mod in the #MLVScan or #report-mods channels to confirm if it is actually malicious");
                writer.WriteLine("\n2. Review the detailed findings and call/data-flow evidence in this report");
                writer.WriteLine("\n3. Only run a full antivirus scan if you already executed the mod or still do not trust it");
                writer.WriteLine("\n4. Whitelist the SHA256 only after independent verification");
            }
            else if (scanStatus?.Kind == ScanStatusKind.RequiresReview)
            {
                writer.WriteLine("MLVScan could not finish analyzing this mod, so it cannot confirm the mod is clean.\n");
                writer.WriteLine("WHY THE SCAN IS INCOMPLETE:");
                foreach (var reason in IncompleteScanReasonFormatter.DescribeReasons(scanResult ?? new ScannedPluginResult { ScanStatus = scanStatus }))
                {
                    writer.WriteLine($"- {reason}");
                }

                writer.WriteLine("\nIMPORTANT:");
                writer.WriteLine("- MLVScan still calculated the SHA-256 hash and checked exact known-malicious sample matches.");
                writer.WriteLine("- No retained malicious verdict was produced, but the file was not fully analyzed.");
                writer.WriteLine("- Review the report details and verify the mod with trusted community sources before assuming it is safe.\n");
                writer.WriteLine("RECOMMENDED REVIEW STEPS:");
                var step = 1;
                writer.WriteLine($"{step++}. Review the report details, including why the scan is incomplete");
                writer.WriteLine($"\n{step++}. Validate the mod with the original author or trusted community sources");
                if (!wasBlocked)
                {
                    writer.WriteLine($"\n{step++}. Enable BlockIncompleteScans if you want incomplete scans blocked automatically");
                }

                writer.WriteLine($"\n{step}. Whitelist the SHA256 only after independent verification");
            }
            writer.WriteLine("\n=============================================");
        }

        private static bool IsKnownThreatVerdict(ThreatVerdictInfo threatVerdict)
        {
            return threatVerdict?.Kind == ThreatVerdictKind.KnownMaliciousSample ||
                   threatVerdict?.Kind == ThreatVerdictKind.KnownMalwareFamily;
        }

    }
}
