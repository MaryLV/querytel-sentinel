import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  HelpCircle,
  Info,
  RefreshCw,
  Scale,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { OriginLabel, SeverityIndicator } from '../ui/StatusIndicators';
import {
  SANDBOX_INVESTIGATION_VERDICT_LABELS,
  SANDBOX_INVESTIGATION_VERDICT_TEXT_CLASSES,
  SANDBOX_RISK_CLASS_TEXT_CLASSES,
} from '../../config/theme';
import type {
  SandboxAiAnalysis,
  SandboxRiskAssessment,
  SandboxRiskClassification,
} from '../../shared/types/security';

interface SandboxRiskAssessmentSectionProps {
  riskAssessment: SandboxRiskAssessment | null;
}

const RISK_STROKE_HEX: Record<SandboxRiskClassification, string> = {
  Critical: '#EF4444',
  High: '#F97316',
  Medium: '#EAB308',
  Low: '#3B82F6',
  Informational: '#06B6D4',
};

export function SandboxRiskAssessmentSection({
  riskAssessment,
}: SandboxRiskAssessmentSectionProps) {
  if (!riskAssessment) {
    return (
      <div className="p-5 rounded-md bg-[#0B1220] border border-[#263449] text-xs text-[#94A3B8]">
        Risk assessment has not been calculated yet. Run analysis to generate a deterministic, evidence-backed risk score.
      </div>
    );
  }

  const clampedScore = Math.max(0, Math.min(100, Math.round(riskAssessment.score)));
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (clampedScore / 100) * circumference;
  const strokeHex = RISK_STROKE_HEX[riskAssessment.classification] ?? '#38BDF8';

  return (
    <div className="space-y-4">
      {/* Top Visual Score Gauge + Verdict Summary */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-4 p-4 rounded-md bg-[#0B1220] border border-[#263449]">
        {/* Circular Score Gauge (pure SVG attributes, zero inline styles) */}
        <div className="md:col-span-4 flex flex-col items-center justify-center py-2">
          <div className="relative w-32 h-32 flex items-center justify-center">
            <svg
              viewBox="0 0 128 128"
              className="w-32 h-32 -rotate-90"
              role="img"
              aria-label={`Risk score ${clampedScore} out of 100`}
            >
              <circle
                cx="64"
                cy="64"
                r={radius}
                fill="none"
                stroke="#1E2B40"
                strokeWidth="10"
              />
              <circle
                cx="64"
                cy="64"
                r={radius}
                fill="none"
                stroke={strokeHex}
                strokeWidth="10"
                strokeLinecap="butt"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
              <span
                className={`text-3xl font-bold font-mono tabular-nums leading-none ${
                  SANDBOX_RISK_CLASS_TEXT_CLASSES[riskAssessment.classification]
                }`}
              >
                {clampedScore}
              </span>
              <span className="text-[10px] font-mono uppercase text-[#94A3B8] mt-1">
                of 100
              </span>
            </div>
          </div>
          <div className="mt-2 text-center">
            <span
              className={`text-xs font-mono font-semibold uppercase tracking-wider ${
                SANDBOX_RISK_CLASS_TEXT_CLASSES[riskAssessment.classification]
              }`}
            >
              {riskAssessment.classification} Risk
            </span>
          </div>
        </div>

        {/* Verdict, Confidence & Methodology */}
        <div className="md:col-span-8 flex flex-col justify-between space-y-3 text-xs">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[#263449]">
              <div className="flex items-center gap-2">
                <Scale className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
                <span className="text-[#94A3B8] uppercase font-mono text-[11px] tracking-wider">
                  Deterministic Verdict
                </span>
              </div>
              <span
                className={`font-mono font-bold uppercase text-sm ${
                  SANDBOX_INVESTIGATION_VERDICT_TEXT_CLASSES[riskAssessment.verdict]
                }`}
              >
                {SANDBOX_INVESTIGATION_VERDICT_LABELS[riskAssessment.verdict]}
              </span>
            </div>

            <p className="text-[#E6EDF7] leading-relaxed">
              {riskAssessment.verdictRationale}
            </p>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-2 border-t border-[#263449]">
            <div>
              <span className="block text-[10px] font-mono uppercase text-[#94A3B8]">
                Evidence Confidence
              </span>
              <span className="font-mono text-sm font-semibold tabular-nums text-[#E6EDF7]">
                {riskAssessment.confidence}%
              </span>
            </div>
            <div>
              <span className="block text-[10px] font-mono uppercase text-[#94A3B8]">
                Corroborating Sources
              </span>
              <span className="font-mono text-sm font-semibold tabular-nums text-[#38BDF8]">
                {riskAssessment.corroboratingSourcesCount}
              </span>
            </div>
            <div>
              <span className="block text-[10px] font-mono uppercase text-[#94A3B8]">
                Contributing Findings
              </span>
              <span className="font-mono text-sm font-semibold tabular-nums text-[#E6EDF7]">
                {riskAssessment.contributingFindings.length}
              </span>
            </div>
          </div>

          <div className="flex items-start gap-2 p-2.5 rounded bg-[#111C2E] border border-[#263449] text-[11px] text-[#94A3B8]">
            <Info className="w-3.5 h-3.5 text-[#06B6D4] shrink-0 mt-0.5" aria-hidden="true" />
            <span>
              <strong className="text-[#E6EDF7]">Scoring Integrity:</strong>{' '}
              Missing evidence never equates to safety (Benign requires full corroborating evidence). AI-generated narratives never increase or override the deterministic numeric risk score.
            </span>
          </div>
        </div>
      </div>

      {/* Contributing Findings Breakdown */}
      <div className="space-y-2">
        <h4 className="text-xs font-semibold text-[#E6EDF7] uppercase tracking-wider font-mono">
          Contributing Risk Factors ({riskAssessment.contributingFindings.length})
        </h4>
        {riskAssessment.contributingFindings.length === 0 ? (
          <div className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449] text-xs text-[#94A3B8]">
            No positive risk-contributing findings were recorded by the deterministic modules.
          </div>
        ) : (
          <div className="overflow-x-auto rounded-md border border-[#263449] bg-[#0B1220]">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#263449] bg-[#111C2E] text-[11px] font-mono uppercase tracking-wider text-[#94A3B8]">
                  <th className="py-2 px-3">Finding</th>
                  <th className="py-2 px-3">Severity</th>
                  <th className="py-2 px-3">Provenance</th>
                  <th className="py-2 px-3 text-right">Conf.</th>
                  <th className="py-2 px-3 text-right">Weight</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#263449]">
                {riskAssessment.contributingFindings.map((cf) => (
                  <tr key={cf.findingId} className="hover:bg-[#19263D]/35 align-top">
                    <td className="py-2.5 px-3">
                      <div className="font-medium text-[#E6EDF7]">{cf.title}</div>
                      <div className="text-[11px] text-[#94A3B8] mt-0.5">
                        {cf.rationale}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <SeverityIndicator severity={cf.severity} />
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <OriginLabel origin={cf.provenance} />
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#E6EDF7]">
                      {cf.confidence}%
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono font-semibold tabular-nums text-[#F97316]">
                      +{cf.weightApplied}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Conflicting Evidence & Missing Information Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
        <div className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449] space-y-2">
          <div className="flex items-center gap-2 font-semibold text-[#F97316]">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>
              Conflicting Evidence ({riskAssessment.conflictingEvidenceNotes.length})
            </span>
          </div>
          {riskAssessment.conflictingEvidenceNotes.length === 0 ? (
            <p className="text-[#94A3B8]">
              No contradictory signals observed across completed evidence sources.
            </p>
          ) : (
            <ul className="space-y-1.5 text-[#E6EDF7] list-disc pl-4">
              {riskAssessment.conflictingEvidenceNotes.map((note, idx) => (
                <li key={idx}>{note}</li>
              ))}
            </ul>
          )}
        </div>

        <div className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449] space-y-2">
          <div className="flex items-center gap-2 font-semibold text-[#EAB308]">
            <HelpCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>
              Missing Information &amp; Coverage Gaps ({riskAssessment.missingEvidence.length})
            </span>
          </div>
          {riskAssessment.missingEvidence.length === 0 ? (
            <p className="text-[#22C55E] flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>All inspection modules produced usable evidence.</span>
            </p>
          ) : (
            <ul className="space-y-1.5 text-[#94A3B8] list-disc pl-4">
              {riskAssessment.missingEvidence.map((gap, idx) => (
                <li key={idx}>{gap}</li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Methodology Note */}
      <p className="text-[11px] text-[#94A3B8] font-mono">
        Methodology: {riskAssessment.methodologyNote}
      </p>
    </div>
  );
}

interface SandboxAiAnalystPanelProps {
  aiAnalysis: SandboxAiAnalysis | null;
  aiConfigured: boolean;
  reanalyzing: boolean;
  onRequestAiReanalysis: () => Promise<void>;
}

export function SandboxAiAnalystPanel({
  aiAnalysis,
  aiConfigured,
  reanalyzing,
  onRequestAiReanalysis,
}: SandboxAiAnalystPanelProps) {
  return (
    <div className="space-y-4">
      {/* Header Banner clearly labeling AI_GENERATED provenance */}
      <div className="p-4 rounded-md bg-[#0B1220] border border-[#A78BFA]/40 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <Sparkles className="w-4 h-4 text-[#A78BFA]" aria-hidden="true" />
            <h4 className="text-sm font-semibold text-[#E6EDF7]">
              Gemini SOC Analyst Explanation
            </h4>
            <OriginLabel origin="AI_GENERATED" />
          </div>
          <p className="text-xs text-[#94A3B8]">
            Advisory narrative synthesized exclusively from verified sandbox findings. Never alters the deterministic risk score or verdict.
          </p>
        </div>

        <button
          type="button"
          onClick={onRequestAiReanalysis}
          disabled={reanalyzing}
          className="inline-flex items-center gap-2 px-3 py-1.5 bg-[#A78BFA]/15 hover:bg-[#A78BFA]/25 disabled:opacity-50 border border-[#A78BFA]/45 rounded-md text-xs font-medium text-[#E6EDF7] cursor-pointer whitespace-nowrap"
        >
          <RefreshCw
            className={`w-3.5 h-3.5 text-[#A78BFA] ${reanalyzing ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>{reanalyzing ? 'Analyzing...' : 'Re-run AI Analysis'}</span>
        </button>
      </div>

      {/* Not Configured / Unavailable State */}
      {!aiAnalysis || aiAnalysis.status === 'not_configured' ? (
        <div className="p-5 rounded-md bg-[#0B1220] border border-[#263449] space-y-2 text-xs">
          <div className="flex items-center gap-2 font-semibold text-[#A78BFA]">
            <Cpu className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>AI Analyst Not Configured</span>
          </div>
          <p className="text-[#94A3B8] leading-relaxed">
            {aiAnalysis?.summary ??
              (aiConfigured
                ? 'AI analysis has not been requested for this investigation yet. Use "Re-run AI Analysis" to generate an evidence-grounded briefing.'
                : 'Server-side Gemini AI synthesis is not configured in this environment. Deterministic risk scoring and all six analysis modules operate independently without fabricating AI commentary.')}
          </p>
        </div>
      ) : aiAnalysis.status === 'error' ? (
        <div className="p-5 rounded-md bg-[#0B1220] border border-[#EF4444]/40 space-y-2 text-xs">
          <div className="flex items-center gap-2 font-semibold text-[#EF4444]">
            <AlertOctagon className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>AI Analysis Request Failed</span>
          </div>
          <p className="text-[#E6EDF7]">{aiAnalysis.summary}</p>
          {aiAnalysis.errorMessage && (
            <p className="font-mono text-[11px] text-[#94A3B8]">
              Detail: {aiAnalysis.errorMessage}
            </p>
          )}
        </div>
      ) : (
        <div className="space-y-4 text-xs">
          {/* Executive Assessment */}
          <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-[#94A3B8]">
              <span className="uppercase tracking-wider text-[#A78BFA] font-semibold">
                Executive Assessment
              </span>
              <span className="tabular-nums">
                Model: {aiAnalysis.model ?? 'Gemini'} ·{' '}
                {aiAnalysis.generatedAt
                  ? new Date(aiAnalysis.generatedAt).toLocaleString()
                  : 'N/A'}
              </span>
            </div>
            <p className="text-[#E6EDF7] leading-relaxed">{aiAnalysis.summary}</p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {/* Correlated Patterns / Suspicious Indicators */}
            <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-2">
              <div className="flex items-center gap-2 font-semibold text-[#F97316]">
                <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>
                  Suspicious Indicators &amp; Correlations (
                  {aiAnalysis.correlatedPatterns.length})
                </span>
              </div>
              {aiAnalysis.correlatedPatterns.length === 0 ? (
                <p className="text-[#94A3B8]">No correlated patterns highlighted.</p>
              ) : (
                <ul className="space-y-1.5 text-[#E6EDF7] list-disc pl-4">
                  {aiAnalysis.correlatedPatterns.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              )}
            </div>

            {/* Recommended Next Steps */}
            <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-2">
              <div className="flex items-center gap-2 font-semibold text-[#22C55E]">
                <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>
                  Recommended Analyst Steps ({aiAnalysis.recommendedSteps.length})
                </span>
              </div>
              {aiAnalysis.recommendedSteps.length === 0 ? (
                <p className="text-[#94A3B8]">No next steps generated.</p>
              ) : (
                <ol className="space-y-1.5 text-[#E6EDF7] list-decimal pl-4">
                  {aiAnalysis.recommendedSteps.map((step, idx) => (
                    <li key={idx}>{step}</li>
                  ))}
                </ol>
              )}
            </div>

            {/* Hypotheses */}
            <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-2">
              <div className="flex items-center gap-2 font-semibold text-[#A78BFA]">
                <Sparkles className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Working Hypotheses ({aiAnalysis.hypotheses.length})</span>
              </div>
              {aiAnalysis.hypotheses.length === 0 ? (
                <p className="text-[#94A3B8]">No additional hypotheses noted.</p>
              ) : (
                <ul className="space-y-1.5 text-[#94A3B8] list-disc pl-4">
                  {aiAnalysis.hypotheses.map((h, idx) => (
                    <li key={idx}>{h}</li>
                  ))}
                </ul>
              )}
            </div>

            {/* Uncertainty Notes */}
            <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-2">
              <div className="flex items-center gap-2 font-semibold text-[#EAB308]">
                <HelpCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>
                  Uncertainty &amp; Limitations ({aiAnalysis.uncertaintyNotes.length})
                </span>
              </div>
              {aiAnalysis.uncertaintyNotes.length === 0 ? (
                <p className="text-[#94A3B8]">No extra uncertainty notes reported.</p>
              ) : (
                <ul className="space-y-1.5 text-[#94A3B8] list-disc pl-4">
                  {aiAnalysis.uncertaintyNotes.map((u, idx) => (
                    <li key={idx}>{u}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {aiAnalysis.verifiedEvidenceRefs.length > 0 && (
            <div className="p-3 rounded-md bg-[#0B1220] border border-[#263449] text-[11px] font-mono text-[#94A3B8]">
              <span className="text-[#E6EDF7] font-semibold">
                Verified Evidence Referenced:{' '}
              </span>
              {aiAnalysis.verifiedEvidenceRefs.join(', ')}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
