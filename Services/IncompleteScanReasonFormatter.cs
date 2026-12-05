using System;
using System.Collections.Generic;
using System.Linq;
using MLVScan.Models;

namespace MLVScan.Services
{
    /// <summary>
    /// Explains why a scan could not finish, using the same fixed reason categories that
    /// diagnostics telemetry reports as <c>incomplete_reason_*</c>.
    /// </summary>
    /// <remarks>
    /// Categories come from Core's <see cref="AnalysisCompletenessEvaluator.GetDiagnosticReasonCategory"/>,
    /// applied to the retained findings that made the scan incomplete. Presentation only: this never
    /// changes the scan status, verdict, or blocking decision.
    /// </remarks>
    public static class IncompleteScanReasonFormatter
    {
        /// <summary>Category for the legacy oversized-assembly finding found in older cached results.</summary>
        public const string OversizedAssemblyCategory = "oversized_assembly";

        /// <summary>Fallback text when no specific reason is known.</summary>
        public const string GenericReason = "MLVScan could not finish analyzing part of this file.";

        // Whole-file failures first, then partial-analysis limits, so the most important reason leads.
        private static readonly string[] CategoryPriority =
        {
            OversizedAssemblyCategory,
            "non_pe",
            "malformed_pe",
            "invalid_cli_metadata",
            "native_pe",
            "invalid_format",
            "invalid_metadata",
            "access_denied",
            "io_error",
            "invalid_operation",
            "other_error",
            "assembly_scan_unspecified",
            "type_analysis",
            "method_analysis",
            "exception_handler_analysis",
            "static_data_analysis",
            "method_work_limit",
            "cross_method_work_limit",
            "data_flow_unspecified",
            "other_incomplete"
        };

        private static readonly Dictionary<string, string> Descriptions = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [OversizedAssemblyCategory] = "The file exceeded the loader's in-memory scan size limit, so its code was not analyzed.",
            ["non_pe"] = "The file is not a Windows executable or .NET assembly (it lacks a PE image signature), so its code could not be analyzed.",
            ["malformed_pe"] = "The file's PE headers are incomplete or inconsistent, so it could not be read as a .NET assembly. It may be truncated or corrupted.",
            ["invalid_cli_metadata"] = "The file declares .NET metadata that could not be read, so its code could not be analyzed. It may be corrupted or deliberately malformed.",
            ["native_pe"] = "The file is a native (non-.NET) binary, so MLVScan's managed code analysis could not inspect it.",
            ["invalid_format"] = "The assembly's file format could not be read, so its code could not be analyzed.",
            ["invalid_metadata"] = "The assembly contains metadata MLVScan could not read, so its code could not be fully analyzed.",
            ["access_denied"] = "MLVScan was denied access while reading the file, so its code could not be analyzed.",
            ["io_error"] = "A file read error stopped the scan before it finished.",
            ["invalid_operation"] = "The assembly scan stopped early because of an unexpected error.",
            ["other_error"] = "The assembly scan stopped early because of an unexpected error.",
            ["assembly_scan_unspecified"] = "The assembly scan stopped before it finished.",
            ["type_analysis"] = "Some types in the file could not be fully analyzed.",
            ["method_analysis"] = "Some methods in the file could not be fully analyzed.",
            ["exception_handler_analysis"] = "Some exception handlers in the file could not be fully analyzed.",
            ["static_data_analysis"] = "Some embedded static data in the file could not be fully analyzed.",
            ["method_work_limit"] = "Data-flow analysis hit its per-method work limit, so some code paths were not fully traced.",
            ["cross_method_work_limit"] = "Cross-method data-flow analysis hit its work limit, so some calls between methods were not fully traced.",
            ["data_flow_unspecified"] = "Data-flow analysis did not finish for part of the file."
        };

        /// <summary>
        /// Returns the distinct reason categories behind an incomplete scan, most significant first.
        /// Returns an empty list when the scan did not require review.
        /// </summary>
        public static IReadOnlyList<string> GetReasonCategories(ScannedPluginResult result)
        {
            if ((result?.ScanStatus?.Kind ?? ScanStatusKind.Complete) != ScanStatusKind.RequiresReview)
            {
                return Array.Empty<string>();
            }

            return GetReasonCategories(result.Findings);
        }

        /// <summary>
        /// Returns the distinct reason categories for the findings that limited analysis,
        /// most significant first.
        /// </summary>
        public static IReadOnlyList<string> GetReasonCategories(IEnumerable<ScanFinding> findings)
        {
            if (findings == null)
            {
                return Array.Empty<string>();
            }

            return findings
                .Where(IsIncompleteReasonFinding)
                .Select(GetReasonCategory)
                .Distinct(StringComparer.Ordinal)
                .OrderBy(GetPriority)
                .ToList();
        }

        /// <summary>Maps one finding that limited analysis to its fixed reason category.</summary>
        public static string GetReasonCategory(ScanFinding finding)
        {
            if (finding == null)
            {
                return "other_incomplete";
            }

            if (string.Equals(finding.RuleId, PluginScannerBase.OversizedAssemblyRuleId, StringComparison.Ordinal))
            {
                return OversizedAssemblyCategory;
            }

            return AnalysisCompletenessEvaluator.GetDiagnosticReasonCategory(finding.RuleId, finding.Description);
        }

        /// <summary>
        /// Returns a plain-language sentence for a reason category, or <see cref="GenericReason"/>
        /// for unknown categories.
        /// </summary>
        public static string Describe(string category)
        {
            return category != null && Descriptions.TryGetValue(category, out var description)
                ? description
                : GenericReason;
        }

        /// <summary>
        /// Returns one sentence per distinct reason, most significant first. Falls back to
        /// <see cref="GenericReason"/> when the result requires review but carries no recognized reason.
        /// Returns an empty list when the scan did not require review.
        /// </summary>
        public static IReadOnlyList<string> DescribeReasons(ScannedPluginResult result)
        {
            if ((result?.ScanStatus?.Kind ?? ScanStatusKind.Complete) != ScanStatusKind.RequiresReview)
            {
                return Array.Empty<string>();
            }

            var descriptions = GetReasonCategories(result.Findings)
                .Select(Describe)
                .Distinct(StringComparer.Ordinal)
                .ToList();

            return descriptions.Count > 0 ? descriptions : new List<string> { GenericReason };
        }

        private static bool IsIncompleteReasonFinding(ScanFinding finding)
        {
            return finding != null &&
                   (AnalysisCompletenessEvaluator.IsIncompleteFinding(finding) ||
                    string.Equals(finding.RuleId, PluginScannerBase.OversizedAssemblyRuleId, StringComparison.Ordinal));
        }

        private static int GetPriority(string category)
        {
            var index = Array.IndexOf(CategoryPriority, category);
            return index >= 0 ? index : CategoryPriority.Length;
        }
    }
}
