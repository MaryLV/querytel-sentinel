import type {
  SandboxAnalysisModule,
  SandboxFinding,
  SandboxModuleId,
  SandboxProvenance,
  SandboxProviderResult,
  SandboxRiskAssessment,
  SandboxRiskClassification,
  SandboxRiskContribution,
  SandboxVerdict,
  SeverityLevel,
} from '../../src/shared/types/security.ts';

const SEVERITY_BASE_WEIGHT: Record<SeverityLevel, number> = {
  critical: 38,
  high: 25,
  medium: 14,
  low: 6,
  info: 0,
};

const PROVENANCE_MULTIPLIER: Record<SandboxProvenance, number> = {
  EXTERNAL_THREAT_INTEL: 1.0,
  LOCAL_TELEMETRY: 0.9,
  SIMULATED: 0.65,
  PUBLIC_DATASET: 0.0, // Historical public datasets never alter or inflate live Sandbox risk scores.
  AI_GENERATED: 0.0, // AI synthesis explains evidence; it never inflates numeric risk score.
};

const RELIABILITY_MULTIPLIER: Record<'high' | 'medium' | 'low', number> = {
  high: 1.0,
  medium: 0.85,
  low: 0.65,
};

export function classifyRiskScore(score: number): SandboxRiskClassification {
  if (score >= 80) return 'Critical';
  if (score >= 60) return 'High';
  if (score >= 35) return 'Medium';
  if (score >= 15) return 'Low';
  return 'Informational';
}

export function deriveSandboxVerdict(params: {
  classification: SandboxRiskClassification;
  confidence: number;
  contributingFindings: SandboxRiskContribution[];
  conflictingEvidenceNotes: string[];
  missingEvidence: string[];
}): { verdict: SandboxVerdict; rationale: string } {
  const {
    classification,
    confidence,
    contributingFindings,
    conflictingEvidenceNotes,
    missingEvidence,
  } = params;

  const hasHighOrCriticalEvidence = contributingFindings.some(
    (f) => f.severity === 'critical' || f.severity === 'high',
  );
  const hasConflicts = conflictingEvidenceNotes.length > 0;
  const hasMissingEvidence = missingEvidence.length > 0;

  if (classification === 'Critical' || classification === 'High') {
    if (hasHighOrCriticalEvidence && confidence >= 60 && !hasConflicts) {
      return {
        verdict: 'malicious',
        rationale: `${classification} risk supported by high-severity evidence (${confidence}% confidence) without conflicting external verdicts.`,
      };
    }
    if (hasConflicts) {
      return {
        verdict: 'inconclusive',
        rationale: `${classification} risk indicators conflict with clean verdicts from other sources; marked Inconclusive pending analyst triage.`,
      };
    }
    return {
      verdict: 'suspicious',
      rationale: `${classification} risk score observed, but overall evidence confidence (${confidence}%) is below the threshold required for a definitive Malicious verdict.`,
    };
  }

  if (classification === 'Medium') {
    if (hasConflicts && confidence < 50) {
      return {
        verdict: 'inconclusive',
        rationale:
          'Moderate risk indicators conflict with other evidence under low confidence; marked Inconclusive.',
      };
    }
    return {
      verdict: 'suspicious',
      rationale: `Medium risk indicators detected (${contributingFindings.length} contributing finding(s)); classified as Suspicious for analyst verification.`,
    };
  }

  // Low or Informational: NEVER falsely declare Benign when evidence is missing, unavailable, or conflicting.
  if (hasConflicts) {
    return {
      verdict: 'inconclusive',
      rationale:
        'Conflicting evidence prevents classifying this target as Benign; marked Inconclusive.',
    };
  }
  if (hasMissingEvidence) {
    return {
      verdict: 'inconclusive',
      rationale: `${classification} score observed, but ${missingEvidence.length} inspection module(s) were unavailable, blocked, or unconfigured. Missing evidence is never treated as proof of a Benign target.`,
    };
  }
  if (hasHighOrCriticalEvidence) {
    return {
      verdict: 'suspicious',
      rationale:
        'Low aggregate score still includes a high-severity signal; classified as Suspicious rather than Benign.',
    };
  }
  if (confidence >= 65) {
    return {
      verdict: 'benign',
      rationale: `Full inspection coverage completed with no high-risk indicators and ${confidence}% confidence.`,
    };
  }

  return {
    verdict: 'inconclusive',
    rationale: `Evidence confidence (${confidence}%) is insufficient to verify the target as Benign.`,
  };
}

export interface RiskEngineInput {
  modules: SandboxAnalysisModule[];
  findings: SandboxFinding[];
  providerResults: SandboxProviderResult[];
}

function resolveInternalIocDedupeKey(finding: SandboxFinding): string | null {
  if (finding.correlationKey && finding.correlationKey.trim().length > 0) {
    return finding.correlationKey.trim().toLowerCase();
  }
  // Fallback for legacy/caller-constructed findings referencing the same Sentinel IOC ID
  const hasInternalEvidence = finding.evidence.some(
    (ev) => ev.type === 'threat_intel_match' || ev.type === 'ip_correlation',
  );
  if (!hasInternalEvidence) return null;

  for (const ev of finding.evidence) {
    const candidate = `${ev.label} ${ev.value}`;
    const match = candidate.match(/\b((?:SIM-)?IOC-[A-Z0-9-]+)\b/i);
    if (match) {
      return `internal_ioc:${match[1].toLowerCase()}`;
    }
  }
  const titleMatch = finding.title.match(/\b((?:SIM-)?IOC-[A-Z0-9-]+)\b/i);
  if (titleMatch) {
    return `internal_ioc:${titleMatch[1].toLowerCase()}`;
  }
  return null;
}

export function calculateSandboxRiskAssessment(
  input: RiskEngineInput,
): SandboxRiskAssessment {
  const { modules, findings, providerResults } = input;
  const contributingFindings: SandboxRiskContribution[] = [];
  const conflictingEvidenceNotes: string[] = [];
  const limitations: string[] = [];
  const missingEvidence: string[] = [];

  const nonInfoSources = new Set<string>();
  let rawScore = 0;
  let weightedConfidenceSum = 0;
  let weightedConfidenceDenom = 0;

  interface ScoredCandidate {
    finding: SandboxFinding;
    reliabilityMult: number;
    weightApplied: number;
    dedupeKey: string | null;
  }

  const scoredCandidates: ScoredCandidate[] = [];
  for (const finding of findings) {
    const base = SEVERITY_BASE_WEIGHT[finding.severity];
    const provMult = PROVENANCE_MULTIPLIER[finding.provenance];

    // Average evidence reliability for this finding
    let reliabilityMult = 0.8;
    if (finding.evidence.length > 0) {
      const sum = finding.evidence.reduce(
        (acc, ev) => acc + RELIABILITY_MULTIPLIER[ev.reliability],
        0,
      );
      reliabilityMult = sum / finding.evidence.length;
    }

    const confFactor = Math.max(0.25, Math.min(1, finding.confidence / 100));
    const weightApplied = Number((base * provMult * reliabilityMult * confFactor).toFixed(2));
    if (weightApplied > 0) {
      scoredCandidates.push({
        finding,
        reliabilityMult,
        weightApplied,
        dedupeKey: resolveInternalIocDedupeKey(finding),
      });
    }
  }

  // Deduplicate findings referencing the same underlying IOC so one IOC can never
  // be scored twice or counted as multiple independent corroborating sources.
  const deduplicated: Array<{ candidate: ScoredCandidate; duplicateModules: string[] }> = [];
  const byDedupeKey = new Map<string, number>();

  for (const candidate of scoredCandidates) {
    if (!candidate.dedupeKey) {
      deduplicated.push({ candidate, duplicateModules: [] });
      continue;
    }
    const existingIdx = byDedupeKey.get(candidate.dedupeKey);
    if (existingIdx === undefined) {
      byDedupeKey.set(candidate.dedupeKey, deduplicated.length);
      deduplicated.push({ candidate, duplicateModules: [] });
    } else {
      const slot = deduplicated[existingIdx];
      const replaceExisting =
        candidate.weightApplied > slot.candidate.weightApplied ||
        (candidate.weightApplied === slot.candidate.weightApplied &&
          candidate.finding.moduleId === 'threat_intel_correlation' &&
          slot.candidate.finding.moduleId !== 'threat_intel_correlation');

      if (replaceExisting) {
        if (!slot.duplicateModules.includes(slot.candidate.finding.moduleId)) {
          slot.duplicateModules.push(slot.candidate.finding.moduleId);
        }
        slot.candidate = candidate;
      } else if (
        candidate.finding.moduleId !== slot.candidate.finding.moduleId &&
        !slot.duplicateModules.includes(candidate.finding.moduleId)
      ) {
        slot.duplicateModules.push(candidate.finding.moduleId);
      }
    }
  }

  for (const { candidate, duplicateModules } of deduplicated) {
    const { finding, reliabilityMult, weightApplied, dedupeKey } = candidate;
    rawScore += weightApplied;

    // For internal IOCs, attribute corroboration to the underlying feed/IOC store rather
    // than per-module ID so cross-module sightings of the same IOC never earn a false bonus.
    const corroborationSourceKey =
      dedupeKey && dedupeKey.startsWith('internal_ioc:')
        ? `internal_ioc_feed:${finding.source.toLowerCase()}`
        : `${finding.moduleId}:${finding.source}`;
    nonInfoSources.add(corroborationSourceKey);

    weightedConfidenceSum += finding.confidence * weightApplied;
    weightedConfidenceDenom += weightApplied;

    const baseRationale =
      finding.provenance === 'SIMULATED'
        ? `Simulated corpus signal (${finding.severity}, ${finding.confidence}% confidence) weighted at 0.65x so simulated data is never treated as verified external intelligence.`
        : `${finding.provenance} signal (${finding.severity}, ${finding.confidence}% confidence, reliability ${reliabilityMult.toFixed(2)}x).`;

    const dedupeNote =
      duplicateModules.length > 0
        ? ` Deduplicated shared IOC reference also observed in ${duplicateModules.join(', ')} (counted once).`
        : '';

    contributingFindings.push({
      findingId: finding.id,
      moduleId: finding.moduleId,
      title: finding.title,
      severity: finding.severity,
      provenance: finding.provenance,
      confidence: finding.confidence,
      weightApplied,
      rationale: `${baseRationale}${dedupeNote}`,
    });
  }

  // Independent corroboration bonus for multiple distinct sources reporting risk
  const corroboratingSourcesCount = nonInfoSources.size;
  if (corroboratingSourcesCount >= 2) {
    const bonus = Math.min(18, (corroboratingSourcesCount - 1) * 6);
    rawScore += bonus;
  }

  // Detect conflicting evidence (e.g., clean external verdicts alongside malicious/high findings)
  const cleanExternal = providerResults.filter(
    (p) =>
      p.provenance === 'EXTERNAL_THREAT_INTEL' &&
      p.status === 'available' &&
      p.reputation === 'clean',
  );
  const maliciousOrHighFindings = findings.filter(
    (f) => f.severity === 'critical' || f.severity === 'high',
  );
  if (cleanExternal.length > 0 && maliciousOrHighFindings.length > 0) {
    conflictingEvidenceNotes.push(
      `${cleanExternal.length} external provider(s) reported 'clean' reputation while ${maliciousOrHighFindings.length} high/critical finding(s) were observed from other modules. Manual analyst triage is recommended.`,
    );
    rawScore = Math.max(0, rawScore - 8);
  }

  const maliciousExternal = providerResults.filter(
    (p) =>
      p.provenance === 'EXTERNAL_THREAT_INTEL' &&
      p.status === 'available' &&
      p.reputation === 'malicious',
  );
  if (cleanExternal.length > 0 && maliciousExternal.length > 0) {
    conflictingEvidenceNotes.push(
      `External threat intelligence providers disagree: ${maliciousExternal.length} reported malicious while ${cleanExternal.length} reported clean.`,
    );
  }

  // Inspect module completeness and record missing evidence honestly
  const coreModuleIds = new Set<SandboxModuleId>([
    'url_scanner',
    'domain_intelligence',
    'ssl_tls_analysis',
    'ip_reputation',
    'website_inspection',
    'threat_intel_correlation',
  ]);
  const coreModules = modules.filter((m) => coreModuleIds.has(m.moduleId));
  const presentCoreIds = new Set(coreModules.map((m) => m.moduleId));
  let completedOrSimulatedModules = 0;

  for (const mod of coreModules) {
    if (mod.status === 'completed' || mod.status === 'simulated') {
      completedOrSimulatedModules += 1;
      if (
        mod.moduleId === 'domain_intelligence' &&
        mod.metadata?.registrationIntelStatus === 'unavailable_not_implemented'
      ) {
        limitations.push(
          'Optional domain-registration intelligence (WHOIS/RDAP) is unavailable; live DNS inspection completed without fabricating registration dates.',
        );
      }
    } else if (mod.status === 'partial') {
      completedOrSimulatedModules += 0.5;
      missingEvidence.push(`${mod.name}: partial telemetry only (${mod.summary})`);
    } else {
      missingEvidence.push(
        `${mod.name} (${mod.status}): ${mod.limitations[0] ?? mod.summary}`,
      );
    }
  }

  for (const requiredId of coreModuleIds) {
    if (!presentCoreIds.has(requiredId)) {
      missingEvidence.push(
        `${requiredId} (missing): Required core inspection module was not executed.`,
      );
    }
  }

  const hasSimulatedOnly =
    contributingFindings.length > 0 &&
    contributingFindings.every((c) => c.provenance === 'SIMULATED');
  if (hasSimulatedOnly) {
    limitations.push(
      'All positive risk signals originate from the internal SIMULATED corpus; independently verified external intelligence is not present.',
    );
  }

  if (missingEvidence.length > 0) {
    limitations.push(
      'Missing, blocked, or unconfigured inspection modules are NEVER treated as proof that the target is safe.',
    );
  }

  const clampedScore = Math.max(0, Math.min(100, Math.round(rawScore)));
  const classification = classifyRiskScore(clampedScore);

  const coverageRatio = coreModules.length > 0 ? completedOrSimulatedModules / coreModules.length : 0;
  let overallConfidence: number;
  if (weightedConfidenceDenom > 0) {
    const baseConf = weightedConfidenceSum / weightedConfidenceDenom;
    const conflictPenalty = conflictingEvidenceNotes.length * 10;
    const coverageScale = 0.55 + 0.45 * coverageRatio;
    overallConfidence = Math.round(
      Math.max(15, Math.min(98, baseConf * coverageScale - conflictPenalty)),
    );
  } else {
    // No positive risk findings: confidence reflects actual inspection coverage only
    overallConfidence = Math.round(Math.max(15, Math.min(75, 20 + coverageRatio * 55)));
  }

  const verdictResult = deriveSandboxVerdict({
    classification,
    confidence: overallConfidence,
    contributingFindings,
    conflictingEvidenceNotes,
    missingEvidence,
  });

  return {
    score: clampedScore,
    classification,
    verdict: verdictResult.verdict,
    verdictRationale: verdictResult.rationale,
    confidence: overallConfidence,
    contributingFindings: contributingFindings.sort(
      (a, b) => b.weightApplied - a.weightApplied,
    ),
    corroboratingSourcesCount,
    conflictingEvidenceNotes,
    limitations,
    missingEvidence,
    calculatedAt: new Date().toISOString(),
    methodologyNote:
      'Transparent weighted aggregation of severity, confidence, evidence reliability, provenance tier (EXTERNAL_THREAT_INTEL=1.0x, LOCAL_TELEMETRY=0.9x, SIMULATED=0.65x, AI_GENERATED=0.0x), deduplicated shared IOC correlation, and independent source corroboration. Clamped to 0–100.',
  };
}
