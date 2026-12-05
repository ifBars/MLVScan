using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using BepInEx;
using BepInEx.Logging;
using MLVScan.Models;
using MLVScan.Models.Rules;
using MLVScan.Services;

namespace MLVScan.BepInEx
{
    /// <summary>
    /// Generates detailed reports for blocked plugins and review-required plugins.
    /// </summary>
    public class BepInExReportGenerator
    {
        private readonly ManualLogSource _logger;
        private readonly MLVScanConfig _config;
        private readonly string _reportUploadApiBaseUrl;
        private readonly string _reportDirectory;
        private readonly ReportUploadService _reportUploadService;

        public BepInExReportGenerator(ManualLogSource logger, MLVScanConfig config, string reportUploadApiBaseUrl, BepInExConfigManager configManager)
        {
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));
            _config = config ?? throw new ArgumentNullException(nameof(config));
            _reportUploadApiBaseUrl = reportUploadApiBaseUrl ?? string.Empty;

            _reportUploadService = new ReportUploadService(
                configManager,
                msg => logger.LogInfo(msg),
                msg => logger.LogWarning(msg),
                msg => logger.LogError(msg));

            // Reports go to BepInEx/MLVScan/Reports/
            _reportDirectory = Path.Combine(Paths.BepInExRootPath, "MLVScan", "Reports");
        }

        public void GenerateReports(
            List<DisabledPluginInfo> disabledPlugins,
            Dictionary<string, ScannedPluginResult> scanResults)
        {
            EnsureReportDirectoryExists();

            var disabledByPath = (disabledPlugins ?? new List<DisabledPluginInfo>())
                .ToDictionary(info => info.OriginalPath, StringComparer.OrdinalIgnoreCase);
            var consoleOptions = new ScanConsoleReportOptions
            {
                ItemNoun = "plugin",
                // The BepInEx patchers disable without forcing, so EnableAutoDisable decides.
                AutoDisableActive = _config.EnableAutoDisable,
                WhitelistInstruction = "add its SHA256 hash to [Allowlist] WhitelistedHashes in BepInEx/config/MLVScan.cfg",
                ReportsDirectory = _reportDirectory,
                DeveloperMode = _config.Scan?.DeveloperMode == true
            };

            var orderedResults = (scanResults ?? new Dictionary<string, ScannedPluginResult>())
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

            WriteConsoleLines(ScanConsoleReport.BuildHeader(entries, _config, consoleOptions));

            for (var index = 0; index < orderedResults.Count; index++)
            {
                var entry = entries[index];
                disabledByPath.TryGetValue(orderedResults[index].Key, out var pluginInfo);
                var actionText = ScanConsoleReport.GetActionText(
                    entry.Result,
                    entry.WasBlocked,
                    _config,
                    consoleOptions.AutoDisableActive);

                entry.ReportPath = GenerateFileReport(entry.FileName, pluginInfo, orderedResults[index].Value, actionText);
                WriteConsoleLines(ScanConsoleReport.BuildFileBlock(entry, _config, consoleOptions));
            }

            WriteConsoleLines(ScanConsoleReport.BuildFooter(entries, _config, consoleOptions));
        }

        private void WriteConsoleLines(IEnumerable<ScanConsoleLine> lines)
        {
            foreach (var line in lines)
            {
                if (line.Level == ScanConsoleLineLevel.Warning)
                {
                    _logger.LogWarning(line.Text);
                }
                else
                {
                    _logger.LogInfo(line.Text);
                }
            }
        }

        /// <summary>Writes the detailed report file and returns its path, or an empty string if it was not saved.</summary>
        private string GenerateFileReport(
            string pluginName,
            DisabledPluginInfo pluginInfo,
            ScannedPluginResult scanResult,
            string actionText)
        {
            var savedPath = string.Empty;
            try
            {
                var findings = scanResult?.Findings ?? new List<ScanFinding>();
                var resolvedVerdict = pluginInfo?.ThreatVerdict ?? scanResult?.ThreatVerdict ?? new ThreatVerdictInfo();
                var resolvedScanStatus = pluginInfo?.ScanStatus ?? scanResult?.ScanStatus ?? new ScanStatusInfo();
                var wasBlocked = pluginInfo != null;
                var originalPath = pluginInfo?.OriginalPath ?? scanResult?.FilePath ?? string.Empty;
                var currentPath = pluginInfo?.DisabledPath ?? scanResult?.FilePath ?? string.Empty;
                var fileHash = pluginInfo?.FileHash ?? scanResult?.FileHash ?? string.Empty;
                var outcomeLabel = ThreatVerdictTextFormatter.GetOutcomeLabel(scanResult);
                var outcomeSummary = ThreatVerdictTextFormatter.GetOutcomeSummary(scanResult);
                var timestamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
                var reportPath = Path.Combine(_reportDirectory, $"{pluginName}_{timestamp}.report.txt");

                var sb = new StringBuilder();
                sb.AppendLine(new string('=', 60));
                sb.AppendLine("MLVScan Security Report (BepInEx)");
                sb.AppendLine(new string('=', 60));
                sb.AppendLine($"Generated: {DateTime.Now}");
                sb.AppendLine($"Plugin: {pluginName}");
                sb.AppendLine($"Outcome: {outcomeLabel}");
                if (!string.IsNullOrWhiteSpace(outcomeSummary))
                {
                    sb.AppendLine($"Outcome Summary: {outcomeSummary}");
                }
                sb.AppendLine($"Action Taken: {actionText}");
                sb.AppendLine($"SHA256: {fileHash}");
                sb.AppendLine($"Original Path: {originalPath}");
                sb.AppendLine($"{(wasBlocked ? "Blocked Path" : "Current Path")}: {currentPath}");
                sb.AppendLine($"Total Findings: {findings.Count}");
                sb.AppendLine();

                using (var verdictWriter = new StringWriter(sb))
                {
                    ThreatVerdictTextFormatter.WriteThreatVerdictSection(verdictWriter, resolvedVerdict);
                    ThreatVerdictTextFormatter.WriteScanStatusSection(verdictWriter, resolvedScanStatus, findings);
                }

                // Severity breakdown
                sb.AppendLine("Severity Breakdown:");
                foreach (var group in findings.GroupBy(f => f.Severity).OrderByDescending(g => (int)g.Key))
                {
                    sb.AppendLine($"  {group.Key}: {group.Count()}");
                }
                sb.AppendLine();

                // Detailed findings
                sb.AppendLine(new string('=', 60));
                sb.AppendLine("DETAILED FINDINGS");
                sb.AppendLine(new string('=', 60));

                var groupedByDescription = findings.GroupBy(f => f.Description);
                foreach (var group in groupedByDescription)
                {
                    var first = group.First();
                    sb.AppendLine();
                    sb.AppendLine($"[{first.Severity}] {first.Description}");
                    sb.AppendLine($"Occurrences: {group.Count()}");

                    if (_config.Scan?.DeveloperMode == true && first.DeveloperGuidance != null)
                    {
                        sb.AppendLine();
                        sb.AppendLine("Developer Guidance:");
                        sb.AppendLine($"  {first.DeveloperGuidance.Remediation}");

                        if (first.DeveloperGuidance.AlternativeApis?.Length > 0)
                        {
                            sb.AppendLine($"  Alternatives: {string.Join(", ", first.DeveloperGuidance.AlternativeApis)}");
                        }
                    }

                    sb.AppendLine();
                    sb.AppendLine("Locations:");
                    foreach (var finding in group.Take(10))
                    {
                        sb.AppendLine($"  - {finding.Location}");

                        if (finding.HasCallChain && finding.CallChain != null)
                        {
                            sb.AppendLine("    Call Chain Analysis:");
                            foreach (var node in finding.CallChain.Nodes)
                            {
                                var prefix = node.NodeType switch
                                {
                                    CallChainNodeType.EntryPoint => "[ENTRY]",
                                    CallChainNodeType.IntermediateCall => "[CALL]",
                                    CallChainNodeType.SuspiciousDeclaration => "[DECL]",
                                    _ => "[???]"
                                };
                                sb.AppendLine($"      {prefix} {node.Location}");
                                if (!string.IsNullOrEmpty(node.Description))
                                {
                                    sb.AppendLine($"           {node.Description}");
                                }
                            }
                        }

                        if (finding.HasDataFlow && finding.DataFlowChain != null)
                        {
                            sb.AppendLine("    Data Flow Analysis:");
                            sb.AppendLine($"      Pattern: {finding.DataFlowChain.Pattern}");
                            if (finding.DataFlowChain.IsCrossMethod)
                            {
                                sb.AppendLine($"      Cross-method flow through {finding.DataFlowChain.InvolvedMethods.Count} methods");
                            }

                            sb.AppendLine("      Data Flow Chain:");
                            foreach (var node in finding.DataFlowChain.Nodes)
                            {
                                var nodePrefix = node.NodeType switch
                                {
                                    DataFlowNodeType.Source => "[SOURCE]",
                                    DataFlowNodeType.Transform => "[TRANSFORM]",
                                    DataFlowNodeType.Sink => "[SINK]",
                                    DataFlowNodeType.Intermediate => "[PASS]",
                                    _ => "[???]"
                                };

                                sb.AppendLine(
                                    $"        {nodePrefix} {node.Operation} ({node.DataDescription}) @ {node.Location}");
                            }
                        }

                        if (!string.IsNullOrEmpty(finding.CodeSnippet))
                        {
                            foreach (var line in finding.CodeSnippet.Split('\n').Take(5))
                            {
                                sb.AppendLine($"      {line.Trim()}");
                            }
                        }
                    }

                    if (group.Count() > 10)
                    {
                        sb.AppendLine($"  ... and {group.Count() - 10} more");
                    }
                }

                // Security notice
                sb.AppendLine();
                sb.AppendLine(new string('=', 60));
                sb.AppendLine("SECURITY RECOMMENDATIONS");
                sb.AppendLine(new string('=', 60));
                if (IsKnownThreatVerdict(resolvedVerdict))
                {
                    sb.AppendLine("1. Verify with the modding community if this is a known mod");
                    sb.AppendLine("2. Run a full system scan with Malwarebytes or similar");
                    sb.AppendLine("3. Check the Discord for guidance: https://discord.gg/UD4K4chKak");
                }
                else if (resolvedVerdict?.Kind == ThreatVerdictKind.Suspicious)
                {
                    sb.AppendLine("1. Verify with the modding community if this is a known mod");
                    sb.AppendLine("2. Review the detailed report before assuming infection");
                    sb.AppendLine("3. Only run a full system scan if you have already executed this plugin");
                    sb.AppendLine("4. Check the Discord for guidance: https://discord.gg/UD4K4chKak");
                }
                else if (resolvedScanStatus?.Kind == ScanStatusKind.RequiresReview)
                {
                    var step = 1;
                    sb.AppendLine($"{step++}. Review the detailed report, including why the scan is incomplete, before assuming the plugin is safe");
                    sb.AppendLine($"{step++}. Validate the plugin with the original author or trusted community sources");
                    if (!wasBlocked)
                    {
                        sb.AppendLine($"{step++}. Enable BlockIncompleteScans if you want incomplete scans blocked automatically");
                    }

                    sb.AppendLine($"{step}. Check the Discord for guidance: https://discord.gg/UD4K4chKak");
                }
                else
                {
                    sb.AppendLine("1. Verify with the modding community if this is a known mod");
                    sb.AppendLine("2. Review the detailed report before assuming infection");
                    sb.AppendLine("3. Only run a full system scan if you have already executed this plugin");
                    sb.AppendLine("4. Check the Discord for guidance: https://discord.gg/UD4K4chKak");
                }
                sb.AppendLine();
                sb.AppendLine("To whitelist (if false positive):");
                sb.AppendLine($"  Add this hash to BepInEx/config/MLVScan.cfg:");
                sb.AppendLine($"  \"{fileHash}\"");

                File.WriteAllText(reportPath, sb.ToString());
                savedPath = reportPath;

                if (SharingConsentPolicy.CanUploadFiles(_config) &&
                    !string.IsNullOrWhiteSpace(_reportUploadApiBaseUrl) &&
                    SharingConsentPolicy.IsReviewCandidate(resolvedVerdict, resolvedScanStatus))
                {
                    try
                    {
                        var accessiblePath = pluginInfo != null && File.Exists(pluginInfo.DisabledPath)
                            ? pluginInfo.DisabledPath
                            : (scanResult?.FilePath ?? string.Empty);
                        if (File.Exists(accessiblePath))
                        {
                            var assemblyBytes = ReportUploadService.ReadPrivateSampleBytes(accessiblePath, _reportUploadService.RecordPreparationFailure);
                            var metadata = BuildSubmissionMetadata(pluginName, findings);
                            metadata.OriginalVerdict = scanResult?.ThreatVerdict?.Kind.ToString();
                            metadata.OriginalScanStatus = scanResult?.ScanStatus?.Kind.ToString();
                            _reportUploadService.UploadReportNonBlocking(assemblyBytes, pluginName, metadata, _reportUploadApiBaseUrl);
                        }
                    }
                    catch (Exception uploadEx)
                    {
                        _logger.LogWarning($"Report upload skipped for {pluginName}: {uploadEx.Message}");
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogError($"Failed to generate report: {ex.Message}");
            }

            return savedPath;
        }

        private SubmissionMetadata BuildSubmissionMetadata(string pluginName, List<ScanFinding> findings)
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
                LoaderType = PlatformConstants.PlatformName,
                LoaderVersion = null,
                PluginVersion = PlatformConstants.PlatformVersion,
                ModName = RedactionHelper.RedactFilename(pluginName),
                FindingSummary = summary,
                OriginalFindings = findings,
                ConsentVersion = SharingConsentPolicy.CurrentVersion.ToString(),
                ConsentTimestamp = _config.SharingConsentTimestamp
            };
        }

        private void EnsureReportDirectoryExists()
        {
            try
            {
                if (!Directory.Exists(_reportDirectory))
                {
                    Directory.CreateDirectory(_reportDirectory);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError($"Failed to create report directory: {ex.Message}");
            }
        }

        private static bool IsKnownThreatVerdict(ThreatVerdictInfo threatVerdict)
        {
            return threatVerdict?.Kind == ThreatVerdictKind.KnownMaliciousSample ||
                   threatVerdict?.Kind == ThreatVerdictKind.KnownMalwareFamily;
        }
    }
}
