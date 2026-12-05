using System;
using System.Collections.Generic;
using System.Linq;
using MLVScan.Models;

namespace MLVScan.Services
{
    /// <summary>Console level for a line produced by <see cref="ScanConsoleReport"/>.</summary>
    public enum ScanConsoleLineLevel
    {
        Info,
        Warning
    }

    /// <summary>One console line produced by <see cref="ScanConsoleReport"/>.</summary>
    public sealed class ScanConsoleLine
    {
        public ScanConsoleLine(ScanConsoleLineLevel level, string text)
        {
            Level = level;
            Text = text ?? string.Empty;
        }

        public ScanConsoleLineLevel Level { get; }

        public string Text { get; }

        public override string ToString() => Text;
    }

    /// <summary>Console-facing state for one file that requires attention.</summary>
    public sealed class ScanConsoleEntry
    {
        public string FileName { get; set; } = string.Empty;

        public ScannedPluginResult Result { get; set; } = new ScannedPluginResult();

        public bool WasBlocked { get; set; }

        /// <summary>Saved report path, or empty when no report was written.</summary>
        public string ReportPath { get; set; } = string.Empty;

        /// <summary>Saved LLM prompt path, or empty when none was written.</summary>
        public string PromptPath { get; set; } = string.Empty;

        /// <summary>Extra per-file lines, such as an IL dump location or a report write failure.</summary>
        public List<string> Notes { get; } = new List<string>();
    }

    /// <summary>Loader-specific wording for <see cref="ScanConsoleReport"/>.</summary>
    public sealed class ScanConsoleReportOptions
    {
        /// <summary>Singular noun for a scanned file, such as "mod" or "plugin".</summary>
        public string ItemNoun { get; set; } = "mod";

        /// <summary>
        /// False when the loader skipped disabling because automatic disabling is turned off.
        /// </summary>
        public bool AutoDisableActive { get; set; } = true;

        /// <summary>How to whitelist a verified false positive on this loader.</summary>
        public string WhitelistInstruction { get; set; } = string.Empty;

        /// <summary>Folder that holds the saved reports.</summary>
        public string ReportsDirectory { get; set; } = string.Empty;

        public bool DeveloperMode { get; set; }
    }

    /// <summary>
    /// Builds the compact console scan report shared by every loader: a short summary, one block
    /// per file, and the safety guidance once at the end. Saved report files keep the full detail.
    /// </summary>
    /// <remarks>
    /// Presentation only. Blocking is decided by <see cref="PluginDisablerBase"/>; this class
    /// explains the decision that was already made and never changes it.
    /// </remarks>
    public static class ScanConsoleReport
    {
        public const string CommunityDiscordUrl = "https://discord.gg/UD4K4chKak";
        public const int MaxTopSignals = 3;
        public const int MaxReasonsShown = 2;
        private const int MaxNamesListed = 5;

        /// <summary>Returns the report title, version line, and outcome counts.</summary>
        public static IReadOnlyList<ScanConsoleLine> BuildHeader(
            IReadOnlyCollection<ScanConsoleEntry> entries,
            MLVScanConfig config,
            ScanConsoleReportOptions options)
        {
            options = options ?? new ScanConsoleReportOptions();
            var lines = new List<ScanConsoleLine>
            {
                Warn("======= MLVScan SCAN REPORT ======="),
                Info(PlatformConstants.GetFullVersionInfo()),
                Warn(BuildSummary(entries, config, options))
            };

            if (options.DeveloperMode)
            {
                lines.Add(Info("Developer mode is on. Saved reports include remediation guidance."));
            }

            return lines;
        }

        /// <summary>Returns the one-line outcome counts, such as "Summary: 3 mods need attention. 1 blocked, 2 need manual review (not blocked)."</summary>
        public static string BuildSummary(
            IReadOnlyCollection<ScanConsoleEntry> entries,
            MLVScanConfig config,
            ScanConsoleReportOptions options)
        {
            var list = (entries ?? Array.Empty<ScanConsoleEntry>()).Where(e => e != null).ToList();
            var noun = (options ?? new ScanConsoleReportOptions()).ItemNoun;
            var parts = new List<string>();
            var blocked = list.Count(e => GetEntryKind(e, config) == EntryKind.Blocked);
            var notBlocked = list.Count(e => GetEntryKind(e, config) == EntryKind.NotBlocked);
            var flagged = list.Count(e => GetEntryKind(e, config) == EntryKind.Flagged);
            var review = list.Count(e => GetEntryKind(e, config) == EntryKind.Review);

            if (blocked > 0) parts.Add($"{blocked} blocked");
            if (notBlocked > 0) parts.Add($"{notBlocked} that should be blocked but {(notBlocked == 1 ? "is" : "are")} NOT");
            if (flagged > 0) parts.Add($"{flagged} flagged (not blocked)");
            if (review > 0) parts.Add($"{review} need{(review == 1 ? "s" : string.Empty)} manual review (not blocked)");

            return parts.Count == 0
                ? $"Summary: no {noun}s require action."
                : $"Summary: {list.Count} {noun}{Plural(list.Count)} need attention. {string.Join(", ", parts)}.";
        }

        /// <summary>Returns the compact block for one file.</summary>
        public static IReadOnlyList<ScanConsoleLine> BuildFileBlock(
            ScanConsoleEntry entry,
            MLVScanConfig config,
            ScanConsoleReportOptions options)
        {
            options = options ?? new ScanConsoleReportOptions();
            var lines = new List<ScanConsoleLine>();
            if (entry == null)
            {
                return lines;
            }

            var result = entry.Result ?? new ScannedPluginResult();
            var findings = result.Findings ?? new List<ScanFinding>();

            lines.Add(Warn($"{GetEntryLabel(entry, config)}: {entry.FileName} - {GetOutcomeHeadline(result)}"));
            lines.Add(Info($"  {GetActionText(result, entry.WasBlocked, config, options.AutoDisableActive)}"));

            var reasons = IncompleteScanReasonFormatter.DescribeReasons(result);
            for (var i = 0; i < reasons.Count && i < MaxReasonsShown; i++)
            {
                lines.Add(Info($"  {(i == 0 ? "Scan incomplete" : "Also")}: {reasons[i]}"));
            }

            if (reasons.Count > MaxReasonsShown)
            {
                var more = reasons.Count - MaxReasonsShown;
                lines.Add(Info($"  (+{more} more reason{Plural(more)} in the saved report)"));
            }

            var retainedSignals = findings.Count(f => !IsIncompleteReasonFinding(f));
            if (retainedSignals > 0)
            {
                lines.Add(Info($"  Findings: {findings.Count} retained ({FormatSeverityCounts(findings)})"));
            }

            if (ScanResultFacts.HasThreatVerdict(result))
            {
                var signals = ThreatVerdictTextFormatter.GetTopFindingSummaries(
                    findings,
                    MaxTopSignals,
                    ThreatVerdictTextFormatter.ConsoleDescriptionMaxLength);
                if (signals.Count > 0)
                {
                    lines.Add(Info("  Top signals:"));
                    foreach (var signal in signals)
                    {
                        lines.Add(Info($"    - {signal}"));
                    }

                    if (AnyTopSignalTruncated(findings))
                    {
                        lines.Add(Info("    (Long signals are shortened here. The saved report has the full text.)"));
                    }
                }
            }

            if (!string.IsNullOrWhiteSpace(result.FileHash))
            {
                lines.Add(Info($"  SHA256: {result.FileHash}"));
            }

            lines.Add(Info(string.IsNullOrWhiteSpace(entry.ReportPath)
                ? "  Report: not saved"
                : $"  Report: {entry.ReportPath}"));

            if (!string.IsNullOrWhiteSpace(entry.PromptPath))
            {
                lines.Add(Info($"  LLM prompt: {entry.PromptPath}"));
            }

            foreach (var note in entry.Notes.Where(n => !string.IsNullOrWhiteSpace(n)))
            {
                lines.Add(Info($"  {note}"));
            }

            return lines;
        }

        /// <summary>Returns the guidance shown once after all file blocks, plus the closing line.</summary>
        public static IReadOnlyList<ScanConsoleLine> BuildFooter(
            IReadOnlyCollection<ScanConsoleEntry> entries,
            MLVScanConfig config,
            ScanConsoleReportOptions options)
        {
            options = options ?? new ScanConsoleReportOptions();
            var list = (entries ?? Array.Empty<ScanConsoleEntry>()).Where(e => e != null).ToList();
            var lines = new List<ScanConsoleLine> { Warn("------- What to do next -------") };

            var known = list.Where(e => IsKnownThreat(e.Result?.ThreatVerdict)).ToList();
            if (known.Count > 0)
            {
                lines.Add(Warn($"Known malware matches ({FormatNames(known)}):"));
                lines.Add(Info("  These files matched previously analyzed malware."));
                lines.Add(Info("  If this is the first time you started the game with them, your PC is likely safe."));
                lines.Add(Info("  If you have run the game with them before, your system MAY be infected:"));
                lines.Add(Info($"  1. Confirm with the modding community first, since no detection is perfect: {CommunityDiscordUrl} (MLVScan thread in #mod-releases)"));
                lines.Add(Info("  2. Run a full system scan with a trusted antivirus such as Malwarebytes (free)"));
                lines.Add(Info("  3. Run Microsoft Safety Scanner as a second check"));
                lines.Add(Info("  4. Change important passwords if a scan finds a threat"));
                lines.Add(Info("  Removal guides: https://www.malwarebytes.com/cybersecurity/basics/how-to-remove-virus-from-computer"));
                lines.Add(Info("                  https://learn.microsoft.com/en-us/defender-endpoint/safety-scanner-download"));
            }

            var suspicious = list.Where(e => e.Result?.ThreatVerdict?.Kind == ThreatVerdictKind.Suspicious).ToList();
            if (suspicious.Count > 0)
            {
                lines.Add(Warn($"Suspicious behavior ({FormatNames(suspicious)}):"));
                lines.Add(Info("  This may be a false positive. Read the saved report for the exact behavior that triggered it."));
                lines.Add(Info($"  Ask in the modding Discord before assuming infection: {CommunityDiscordUrl}"));
                lines.Add(Info($"  Only run a full antivirus scan if you already ran this {options.ItemNoun} or still do not trust it."));
            }

            var review = list.Where(e => ScanResultFacts.RequiresManualReview(e.Result)).ToList();
            if (review.Count > 0)
            {
                lines.Add(Warn($"Manual review ({FormatNames(review)}):"));
                lines.Add(Info("  MLVScan could not finish analyzing these files, so it cannot confirm they are clean."));
                lines.Add(Info("  It still hashed them and checked exact known-malware matches."));
                lines.Add(Info("  Check them with the original author or trusted community sources before trusting them."));
                if (review.Any(e => !e.WasBlocked) && config != null && !config.BlockIncompleteScans)
                {
                    lines.Add(Info("  Enable BlockIncompleteScans if you want incomplete scans blocked automatically."));
                }
            }

            if (list.Any(e => !string.IsNullOrWhiteSpace(e.PromptPath)))
            {
                lines.Add(Info("LLM prompts can help you review a file, but do not treat an AI answer as proof either way."));
            }

            if (!string.IsNullOrWhiteSpace(options.WhitelistInstruction))
            {
                lines.Add(Info($"Whitelist a file only after you verify it is safe: {options.WhitelistInstruction}"));
            }

            if (!string.IsNullOrWhiteSpace(options.ReportsDirectory))
            {
                lines.Add(Info($"Reports folder: {options.ReportsDirectory}"));
            }

            lines.Add(Warn("====== END OF SCAN REPORT ======"));
            return lines;
        }

        /// <summary>
        /// Explains in one sentence whether the file was blocked and why. <paramref name="wasBlocked"/>
        /// is the decision the disabler already made; the configuration only explains it.
        /// </summary>
        public static string GetActionText(
            ScannedPluginResult result,
            bool wasBlocked,
            MLVScanConfig config,
            bool autoDisableActive)
        {
            var verdict = result?.ThreatVerdict ?? new ThreatVerdictInfo();
            var incomplete = ScanResultFacts.RequiresManualReview(result);
            config = config ?? new MLVScanConfig();
            var knownThreat = IsKnownThreat(verdict);
            var suspicious = verdict.Kind == ThreatVerdictKind.Suspicious;

            if (wasBlocked)
            {
                if (knownThreat && config.BlockKnownThreats)
                {
                    return "Blocked: matched known malware intelligence (BlockKnownThreats is on).";
                }

                if (suspicious && verdict.BlockingRecommended && config.BlockSuspicious)
                {
                    return "Blocked: correlated suspicious behavior with blocking recommended (BlockSuspicious is on). It may still be a false positive.";
                }

                if (incomplete && config.BlockIncompleteScans)
                {
                    return "Blocked: the scan was incomplete (BlockIncompleteScans is on).";
                }

                return "Blocked by the active blocking policy.";
            }

            if (PolicyBlocks(result, config))
            {
                return autoDisableActive
                    ? "NOT blocked: the blocking policy applies, but MLVScan could not disable this file. See the error above."
                    : "NOT blocked: automatic disabling is off (EnableAutoDisable).";
            }

            if (knownThreat)
            {
                return "NOT blocked: BlockKnownThreats is off. Remove this file unless you have verified it is safe.";
            }

            if (suspicious && !verdict.BlockingRecommended)
            {
                return "Not blocked: flagged for review, blocking not recommended for this result.";
            }

            if (suspicious)
            {
                return "Not blocked: BlockSuspicious is off.";
            }

            if (incomplete)
            {
                return "Not blocked: BlockIncompleteScans is off.";
            }

            return "Not blocked.";
        }

        /// <summary>Returns the outcome title with family, confidence, or advisory context.</summary>
        public static string GetOutcomeHeadline(ScannedPluginResult result)
        {
            var label = ThreatVerdictTextFormatter.GetOutcomeLabel(result);
            if (string.IsNullOrWhiteSpace(label))
            {
                label = "Requires attention";
            }

            var verdict = result?.ThreatVerdict;
            if (IsKnownThreat(verdict))
            {
                var details = new List<string>();
                var family = ThreatVerdictTextFormatter.GetPrimaryFamilyLabel(verdict);
                if (!string.IsNullOrWhiteSpace(family)) details.Add(family);
                var confidence = ThreatVerdictTextFormatter.GetConfidenceLabel(verdict);
                if (!string.IsNullOrWhiteSpace(confidence)) details.Add($"{confidence} confidence");
                return details.Count > 0 ? $"{label} ({string.Join(", ", details)})" : label;
            }

            if (verdict?.Kind == ThreatVerdictKind.Suspicious)
            {
                var qualifier = verdict.BlockingRecommended ? "blocking recommended" : "blocking not recommended";
                var incomplete = ScanResultFacts.RequiresManualReview(result) ? ", scan incomplete" : string.Empty;
                return $"{label} ({qualifier}{incomplete})";
            }

            return label;
        }

        private enum EntryKind
        {
            Blocked,
            NotBlocked,
            Flagged,
            Review
        }

        /// <summary>
        /// Mirrors the verdict and scan-status rules in <see cref="PluginDisablerBase"/> so the
        /// console can explain a decision. It never makes one.
        /// </summary>
        private static bool PolicyBlocks(ScannedPluginResult result, MLVScanConfig config)
        {
            config = config ?? new MLVScanConfig();
            var verdict = result?.ThreatVerdict ?? new ThreatVerdictInfo();
            var incompleteBlocks = ScanResultFacts.RequiresManualReview(result) && config.BlockIncompleteScans;
            if (IsKnownThreat(verdict))
            {
                return config.BlockKnownThreats;
            }

            if (verdict.Kind == ThreatVerdictKind.Suspicious)
            {
                return (config.BlockSuspicious && verdict.BlockingRecommended) || incompleteBlocks;
            }

            return incompleteBlocks;
        }

        private static EntryKind GetEntryKind(ScanConsoleEntry entry, MLVScanConfig config)
        {
            if (entry.WasBlocked) return EntryKind.Blocked;
            var verdict = entry.Result?.ThreatVerdict;
            if (IsKnownThreat(verdict) || PolicyBlocks(entry.Result, config)) return EntryKind.NotBlocked;
            if (verdict?.Kind == ThreatVerdictKind.Suspicious) return EntryKind.Flagged;
            return EntryKind.Review;
        }

        private static string GetEntryLabel(ScanConsoleEntry entry, MLVScanConfig config)
        {
            switch (GetEntryKind(entry, config))
            {
                case EntryKind.Blocked: return "BLOCKED";
                case EntryKind.NotBlocked: return "NOT BLOCKED";
                case EntryKind.Flagged: return "FLAGGED";
                default: return "REVIEW";
            }
        }

        private static bool AnyTopSignalTruncated(List<ScanFinding> findings)
        {
            return findings
                .GroupBy(f => f.Description)
                .Select(g => new { Description = g.Key, Severity = g.Max(f => f.Severity), Count = g.Count() })
                .OrderByDescending(item => (int)item.Severity)
                .ThenByDescending(item => item.Count)
                .ThenBy(item => item.Description, StringComparer.Ordinal)
                .Take(MaxTopSignals)
                .Any(item => ThreatVerdictTextFormatter.IsTruncatedForConsole(item.Description));
        }

        private static string FormatSeverityCounts(List<ScanFinding> findings)
        {
            return string.Join(", ", findings
                .GroupBy(f => f.Severity)
                .OrderByDescending(g => (int)g.Key)
                .Select(g => $"{g.Key} {g.Count()}"));
        }

        private static string FormatNames(List<ScanConsoleEntry> entries)
        {
            var names = entries.Select(e => e.FileName).Take(MaxNamesListed).ToList();
            var more = entries.Count - names.Count;
            return more > 0 ? $"{string.Join(", ", names)} and {more} more" : string.Join(", ", names);
        }

        private static bool IsIncompleteReasonFinding(ScanFinding finding)
        {
            return finding != null &&
                   (AnalysisCompletenessEvaluator.IsIncompleteFinding(finding) ||
                    string.Equals(finding.RuleId, PluginScannerBase.OversizedAssemblyRuleId, StringComparison.Ordinal));
        }

        private static bool IsKnownThreat(ThreatVerdictInfo verdict)
        {
            return verdict?.Kind == ThreatVerdictKind.KnownMaliciousSample ||
                   verdict?.Kind == ThreatVerdictKind.KnownMalwareFamily;
        }

        private static string Plural(int count) => count == 1 ? string.Empty : "s";

        private static ScanConsoleLine Info(string text) => new ScanConsoleLine(ScanConsoleLineLevel.Info, text);

        private static ScanConsoleLine Warn(string text) => new ScanConsoleLine(ScanConsoleLineLevel.Warning, text);
    }
}
