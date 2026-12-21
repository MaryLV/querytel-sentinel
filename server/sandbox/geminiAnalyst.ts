import { GoogleGenAI } from '@google/genai';
import type {
  SandboxAiAnalysis,
  SandboxAnalysisModule,
  SandboxFinding,
  SandboxProviderResult,
  SandboxRiskAssessment,
  SandboxTarget,
} from '../../src/shared/types/security.ts';
import { redactSensitiveQueryParams, redactUrlsInText } from './urlValidator.ts';

const GEMINI_SANDBOX_MODEL = 'gemini-4-hydrogen';
const AI_REQUEST_TIMEOUT_MS = 18_000;

export interface GeminiAnalystInput {
  target: SandboxTarget;
  modules: SandboxAnalysisModule[];
  findings: SandboxFinding[];
  providerResults: SandboxProviderResult[];
  riskAssessment: SandboxRiskAssessment;
}

export interface GeminiAnalystOptions {
  apiKey?: string;
  generateFn?: (promptPayload: {
    systemInstruction: string;
    userInput: string;
  }) => Promise<string>;
}

const AI_RESPONSE_SCHEMA = {
  type: 'object',
  properties: {
    summary: { type: 'string' },
    correlatedPatterns: { type: 'array', items: { type: 'string' } },
    verifiedEvidenceRefs: { type: 'array', items: { type: 'string' } },
    hypotheses: { type: 'array', items: { type: 'string' } },
    uncertaintyNotes: { type: 'array', items: { type: 'string' } },
    recommendedSteps: { type: 'array', items: { type: 'string' } },
  },
  required: [
    'summary',
    'correlatedPatterns',
    'verifiedEvidenceRefs',
    'hypotheses',
    'uncertaintyNotes',
    'recommendedSteps',
  ],
};

const SYSTEM_INSTRUCTION = [
  'You are a senior SOC threat analyst assisting Querytel Sentinel Zero-Day Sandbox.',
  'STRICT EVIDENCE GROUNDING RULES:',
  '1. Rely EXCLUSIVELY on the structured investigation evidence provided in the prompt.',
  '2. NEVER invent, guess, or assume WHOIS registration dates, domain age, registrar details, SSL/TLS certificate dates or issuers, IP reputation, malware detections, external threat intel matches, or unobserved website behavior.',
  '3. Explicitly preserve data provenance distinctions: SIMULATED internal records are NOT independently verified external threat intelligence.',
  '4. Clearly separate verified/observed evidence references from analyst hypotheses.',
  '5. Highlight missing, blocked, or unconfigured modules as uncertainty — never equate missing data with safety.',
  '6. Provide concise, actionable, safe SOC analyst next steps.',
  'Return strictly valid JSON matching the requested schema.',
].join('\n');

function isValidApiKey(rawKey: string | undefined): string | null {
  const key = (rawKey ?? '').trim();
  if (!key || key === 'MY_GEMINI_API_KEY' || key === 'YOUR_API_KEY') {
    return null;
  }
  return key;
}

function sanitizeStringArray(value: unknown, maxItems = 8): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .map((item) => item.trim().slice(0, 400))
    .slice(0, maxItems);
}

export async function runGeminiSandboxAnalysis(
  input: GeminiAnalystInput,
  options?: GeminiAnalystOptions,
): Promise<SandboxAiAnalysis> {
  const apiKey = isValidApiKey(options?.apiKey ?? process.env.GEMINI_API_KEY);

  if (!options?.generateFn && !apiKey) {
    return {
      status: 'not_configured',
      provenance: 'AI_GENERATED',
      model: null,
      generatedAt: null,
      summary:
        'Server-side Gemini AI explanation is unavailable because GEMINI_API_KEY is not configured. Investigation findings and risk scoring remain complete without fabricated AI output.',
      correlatedPatterns: [],
      verifiedEvidenceRefs: [],
      hypotheses: [],
      uncertaintyNotes: [
        'Configure GEMINI_API_KEY in server environment secrets to enable server-side AI-assisted evidence synthesis.',
      ],
      recommendedSteps: [],
    };
  }

  const evidenceDigest = {
    target: {
      normalizedUrl: redactSensitiveQueryParams(input.target.normalizedUrl),
      scheme: input.target.scheme,
      hostname: input.target.hostname,
      port: input.target.port,
      isIpLiteral: input.target.isIpLiteral,
      resolvedIps: input.target.resolvedIps,
    },
    riskAssessment: {
      score: input.riskAssessment.score,
      classification: input.riskAssessment.classification,
      confidence: input.riskAssessment.confidence,
      corroboratingSourcesCount: input.riskAssessment.corroboratingSourcesCount,
      conflictingEvidenceNotes: input.riskAssessment.conflictingEvidenceNotes,
      limitations: input.riskAssessment.limitations,
      missingEvidence: input.riskAssessment.missingEvidence,
    },
    modules: input.modules.map((m) => ({
      moduleId: m.moduleId,
      name: m.name,
      status: m.status,
      provenance: m.provenance,
      summary: redactUrlsInText(m.summary),
      limitations: m.limitations,
    })),
    findings: input.findings.slice(0, 25).map((f) => ({
      id: f.id,
      moduleId: f.moduleId,
      title: f.title,
      severity: f.severity,
      confidence: f.confidence,
      provenance: f.provenance,
      source: f.source,
      analysisStatus: f.analysisStatus,
      description: redactUrlsInText(f.description),
    })),
    providerResults: input.providerResults.slice(0, 15).map((p) => ({
      providerName: p.providerName,
      status: p.status,
      provenance: p.provenance,
      reputation: p.reputation,
      reputationScore: p.reputationScore,
      summary: redactUrlsInText(p.summary),
    })),
  };

  const userInput = `Analyze the following Zero-Day Sandbox evidence payload and return the grounded JSON explanation:\n${JSON.stringify(
    evidenceDigest,
    null,
    2,
  )}`;

  try {
    let rawText: string;

    if (options?.generateFn) {
      rawText = await options.generateFn({
        systemInstruction: SYSTEM_INSTRUCTION,
        userInput,
      });
    } else {
      const ai = new GoogleGenAI({
        apiKey: apiKey!,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });

      const interactionPromise = ai.interactions.create({
        model: GEMINI_SANDBOX_MODEL,
        input: userInput,
        system_instruction: SYSTEM_INSTRUCTION,
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: AI_RESPONSE_SCHEMA,
        },
      });

      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        setTimeout(
          () => reject(new Error(`Gemini AI request timed out after ${AI_REQUEST_TIMEOUT_MS} ms.`)),
          AI_REQUEST_TIMEOUT_MS,
        );
      });

      const interaction = await Promise.race([interactionPromise, timeoutPromise]);
      rawText = (interaction.output_text ?? '').trim();
    }

    if (!rawText) {
      throw new Error('Gemini returned an empty response payload.');
    }

    const parsed = JSON.parse(rawText) as Record<string, unknown>;
    const summary =
      typeof parsed.summary === 'string' && parsed.summary.trim().length > 0
        ? parsed.summary.trim().slice(0, 1200)
        : 'AI synthesis completed with no summary narrative.';

    return {
      status: 'completed',
      provenance: 'AI_GENERATED',
      model: GEMINI_SANDBOX_MODEL,
      generatedAt: new Date().toISOString(),
      summary,
      correlatedPatterns: sanitizeStringArray(parsed.correlatedPatterns),
      verifiedEvidenceRefs: sanitizeStringArray(parsed.verifiedEvidenceRefs),
      hypotheses: sanitizeStringArray(parsed.hypotheses),
      uncertaintyNotes: sanitizeStringArray(parsed.uncertaintyNotes),
      recommendedSteps: sanitizeStringArray(parsed.recommendedSteps),
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unexpected Gemini API error';
    return {
      status: 'error',
      provenance: 'AI_GENERATED',
      model: GEMINI_SANDBOX_MODEL,
      generatedAt: new Date().toISOString(),
      summary:
        'AI-assisted explanation could not be generated due to an upstream error. Underlying investigation findings and risk score remain intact.',
      correlatedPatterns: [],
      verifiedEvidenceRefs: [],
      hypotheses: [],
      uncertaintyNotes: [
        'AI synthesis failed cleanly without fabricating conclusions. Review module findings directly.',
      ],
      recommendedSteps: [],
      errorMessage: message.slice(0, 300),
    };
  }
}
