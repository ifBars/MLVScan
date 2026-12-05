using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using MLVScan.Models;

namespace MLVScan.Services
{
    /// <summary>
    /// Shared formatting helpers for scan outcome console output and report sections.
    /// </summary>
    public static class ThreatVerdictTextFormatter
    {
        public static string GetVerdictLabel(ThreatVerdictInfo threatVerdict)
        {
            return (threatVerdict?.Title ?? string.Empty).Trim();
        }

        public static string GetScanStatusLabel(ScanStatusInfo scanStatus)
        {
            return (scanStatus?.Title ?? string.Empty).Trim();
        }

        public static string GetOutcomeLabel(ScannedPluginResult scanResult)
        {
            if (ScanResultFacts.HasThreatVerdict(scanResult))
            {
                return GetVerdictLabel(scanResult.ThreatVerdict);
            }

            if (ScanResultFacts.RequiresManualReview(scanResult))
            {
                return GetScanStatusLabel(scanResult.ScanStatus);
            }

            return string.Empty;
        }

        public static string GetOutcomeSummary(ScannedPluginResult scanResult)
        {
            if (ScanResultFacts.HasThreatVerdict(scanResult))
            {
                return scanResult?.ThreatVerdict?.Summary ?? string.Empty;
            }

            if (ScanResultFacts.RequiresManualReview(scanResult))
            {
                return scanResult?.ScanStatus?.Summary ?? string.Empty;
            }

            return string.Empty;
        }

        public static string GetPrimaryFamilyLabel(ThreatVerdictInfo threatVerdict)
        {
            return threatVerdict?.PrimaryFamily?.DisplayName ?? string.Empty;
        }

        public static string GetConfidenceLabel(ThreatVerdictInfo threatVerdict)
        {
            if (threatVerdict == null || threatVerdict.Confidence <= 0d)
            {
                return string.Empty;
            }

            return $"{threatVerdict.Confidence * 100:F0}%";
        }

        /// <summary>Default cap for a single finding description shown in the console.</summary>
        public const int ConsoleDescriptionMaxLength = 160;

        private const string TruncationMarker = "...";

        public static List<string> GetTopFindingSummaries(List<ScanFinding> findings, int maxItems = 3)
        {
            return GetTopFindingSummaries(findings, maxItems, 0);
        }

        /// <summary>
        /// Returns the highest-severity distinct finding descriptions. When
        /// <paramref name="maxDescriptionLength"/> is positive, each description is collapsed to one
        /// line and shortened to that length for console display.
        /// </summary>
        public static List<string> GetTopFindingSummaries(List<ScanFinding> findings, int maxItems, int maxDescriptionLength)
        {
            if (findings == null || findings.Count == 0)
            {
                return new List<string>();
            }

            return findings
                .GroupBy(f => f.Description)
                .Select(group => new
                {
                    Description = group.Key,
                    Severity = group.Max(f => f.Severity),
                    Count = group.Count()
                })
                .OrderByDescending(item => (int)item.Severity)
                .ThenByDescending(item => item.Count)
                .ThenBy(item => item.Description, StringComparer.Ordinal)
                .Take(maxItems)
                .Select(item =>
                {
                    var description = maxDescriptionLength > 0
                        ? TruncateForConsole(item.Description, maxDescriptionLength)
                        : item.Description;
                    return $"[{item.Severity}] {description} ({item.Count} instance{(item.Count == 1 ? string.Empty : "s")})";
                })
                .ToList();
        }

        /// <summary>
        /// Collapses whitespace to single spaces and shortens text to at most
        /// <paramref name="maxLength"/> characters, ending with "..." when shortened.
        /// </summary>
        public static string TruncateForConsole(string text, int maxLength = ConsoleDescriptionMaxLength)
        {
            if (string.IsNullOrEmpty(text))
            {
                return string.Empty;
            }

            var collapsed = string.Join(" ", text.Split((char[])null, StringSplitOptions.RemoveEmptyEntries));
            if (maxLength <= 0 || collapsed.Length <= maxLength)
            {
                return collapsed;
            }

            if (maxLength <= TruncationMarker.Length)
            {
                return collapsed.Substring(0, maxLength);
            }

            return collapsed.Substring(0, maxLength - TruncationMarker.Length).TrimEnd() + TruncationMarker;
        }

        /// <summary>True when <see cref="TruncateForConsole"/> would shorten the text.</summary>
        public static bool IsTruncatedForConsole(string text, int maxLength = ConsoleDescriptionMaxLength)
        {
            return maxLength > 0 &&
                   !string.IsNullOrEmpty(text) &&
                   string.Join(" ", text.Split((char[])null, StringSplitOptions.RemoveEmptyEntries)).Length > maxLength;
        }

        public static void WriteThreatVerdictSection(TextWriter writer, ThreatVerdictInfo threatVerdict)
        {
            if (writer == null || threatVerdict == null || threatVerdict.Kind == ThreatVerdictKind.None)
            {
                return;
            }

            writer.WriteLine("Threat Verdict:");
            writer.WriteLine($"- Verdict: {threatVerdict.Title}");
            writer.WriteLine($"- Summary: {threatVerdict.Summary}");
            if (threatVerdict.Kind == ThreatVerdictKind.Suspicious)
            {
                writer.WriteLine($"- Blocking Recommended: {(threatVerdict.BlockingRecommended ? "Yes" : "No")}");
            }

            var familyName = GetPrimaryFamilyLabel(threatVerdict);
            if (!string.IsNullOrWhiteSpace(familyName))
            {
                writer.WriteLine($"- Family: {familyName}");
            }

            var confidenceLabel = GetConfidenceLabel(threatVerdict);
            if (!string.IsNullOrWhiteSpace(confidenceLabel))
            {
                writer.WriteLine($"- Confidence: {confidenceLabel}");
            }

            if (threatVerdict.PrimaryFamily != null)
            {
                if (!string.IsNullOrWhiteSpace(threatVerdict.PrimaryFamily.MatchKind))
                {
                    writer.WriteLine($"- Match Type: {threatVerdict.PrimaryFamily.MatchKind}");
                }

                if (!string.IsNullOrWhiteSpace(threatVerdict.PrimaryFamily.TechnicalName))
                {
                    writer.WriteLine($"- Technical Match: {threatVerdict.PrimaryFamily.TechnicalName}");
                }

                if (!string.IsNullOrWhiteSpace(threatVerdict.PrimaryFamily.ReferenceUrl))
                {
                    writer.WriteLine($"- Family Reference: {threatVerdict.PrimaryFamily.ReferenceUrl}");
                }

                if (threatVerdict.PrimaryFamily.MatchedRules.Count > 0)
                {
                    writer.WriteLine($"- Matched Rules: {string.Join(", ", threatVerdict.PrimaryFamily.MatchedRules)}");
                }

                if (threatVerdict.PrimaryFamily.Evidence.Count > 0)
                {
                    writer.WriteLine("- Evidence:");
                    foreach (var evidence in threatVerdict.PrimaryFamily.Evidence)
                    {
                        writer.WriteLine($"  - {evidence}");
                    }
                }
            }

            writer.WriteLine();
        }

        public static void WriteScanStatusSection(TextWriter writer, ScanStatusInfo scanStatus)
        {
            WriteScanStatusSection(writer, scanStatus, null);
        }

        /// <summary>
        /// Writes the scan status section. For incomplete scans with findings available, also lists
        /// each reason the scan could not finish.
        /// </summary>
        public static void WriteScanStatusSection(TextWriter writer, ScanStatusInfo scanStatus, IEnumerable<ScanFinding> findings)
        {
            if (writer == null || scanStatus == null || scanStatus.Kind == ScanStatusKind.Complete)
            {
                return;
            }

            writer.WriteLine("Scan Status:");
            writer.WriteLine($"- Status: {scanStatus.Title}");
            writer.WriteLine($"- Summary: {scanStatus.Summary}");
            if (scanStatus.Kind == ScanStatusKind.RequiresReview && findings != null)
            {
                var reasons = IncompleteScanReasonFormatter.DescribeReasons(new ScannedPluginResult
                {
                    ScanStatus = scanStatus,
                    Findings = findings.ToList()
                });
                writer.WriteLine("- Why the scan is incomplete:");
                foreach (var reason in reasons)
                {
                    writer.WriteLine($"  - {reason}");
                }
            }

            writer.WriteLine();
        }
    }
}
