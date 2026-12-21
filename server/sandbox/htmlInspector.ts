/**
 * Pure static HTML inspection utility.
 * NEVER executes JavaScript, evaluates DOM scripts, loads external resources,
 * submits forms, or downloads binaries. Tolerates truncated or malformed HTML safely.
 */

export interface StaticFormArtifact {
  action: string | null;
  method: string;
  hasPasswordInput: boolean;
  hasCredentialKeywords: boolean;
  isCrossOriginAction: boolean;
}

export interface StaticHtmlInspectionReport {
  title: string | null;
  metaDescription: string | null;
  metaRefreshTarget: string | null;
  canonicalUrl: string | null;
  forms: StaticFormArtifact[];
  externalScriptDomains: string[];
  inlineObfuscationHits: string[];
  hiddenIframeCount: number;
  suspiciousDownloadLinks: string[];
  credentialHarvestingIndicators: string[];
  malformedHtmlNotes: string[];
}

const SUSPICIOUS_DOWNLOAD_EXTENSIONS = [
  '.exe',
  '.msi',
  '.scr',
  '.ps1',
  '.bat',
  '.cmd',
  '.vbs',
  '.js',
  '.hta',
  '.iso',
  '.img',
  '.lnk',
  '.apk',
  '.dmg',
];

const INLINE_OBFUSCATION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'eval()', regex: /\beval\s*\(/i },
  { label: 'atob() base64 decode', regex: /\batob\s*\(/i },
  { label: 'String.fromCharCode()', regex: /String\.fromCharCode\s*\(/i },
  { label: 'document.write()', regex: /document\.write\s*\(/i },
  { label: 'unescape()', regex: /\bunescape\s*\(/i },
  { label: 'Dynamic Function() constructor', regex: /\bnew\s+Function\s*\(/i },
];

const CREDENTIAL_FIELD_KEYWORDS = [
  'password',
  'passwd',
  'passcode',
  'otp',
  'mfa',
  'totp',
  'seed phrase',
  'recovery phrase',
  'verify your account',
  'sign in to continue',
  'session expired',
  'confirm your identity',
];

function decodeBasicEntities(input: string): string {
  return input
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function extractAttr(tag: string, attrName: string): string | null {
  const regex = new RegExp(
    `\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + '`' + `]+))`,
    'i',
  );
  const match = tag.match(regex);
  if (!match) return null;
  return decodeBasicEntities(match[1] ?? match[2] ?? match[3] ?? '');
}

function safeParseOrigin(urlStr: string, baseUrl: string): string | null {
  try {
    return new URL(urlStr, baseUrl).origin.toLowerCase();
  } catch {
    return null;
  }
}

export function inspectStaticHtml(
  rawHtml: string,
  pageUrl: string,
): StaticHtmlInspectionReport {
  const safeHtml = typeof rawHtml === 'string' ? rawHtml.slice(0, 512 * 1024) : '';
  const malformedHtmlNotes: string[] = [];

  let pageOrigin: string | null = null;
  let pageHost: string | null = null;
  try {
    const parsedPage = new URL(pageUrl);
    pageOrigin = parsedPage.origin.toLowerCase();
    pageHost = parsedPage.hostname.toLowerCase();
  } catch {
    malformedHtmlNotes.push('Page URL could not be parsed for relative link origin comparison.');
  }

  // Detect obvious malformed structure without failing
  const openTagCount = (safeHtml.match(/<[a-zA-Z][^>]*>/g) ?? []).length;
  const unclosedAngle = /<[a-zA-Z][^>]*$/.test(safeHtml.trim());
  if (unclosedAngle) {
    malformedHtmlNotes.push('HTML document appears truncated or contains an unclosed tag at EOF.');
  }
  if (safeHtml.includes('\u0000')) {
    malformedHtmlNotes.push('Null bytes detected in HTML payload.');
  }

  // Title
  const titleMatch = safeHtml.match(/<title\b[^>]*>([\s\S]{0,500}?)<\/title>/i);
  const title = titleMatch ? decodeBasicEntities(titleMatch[1]) || null : null;

  // Meta tags
  let metaDescription: string | null = null;
  let metaRefreshTarget: string | null = null;
  const metaTags = safeHtml.match(/<meta\b[^>]*>/gi) ?? [];
  for (const tag of metaTags.slice(0, 100)) {
    const name = (extractAttr(tag, 'name') ?? '').toLowerCase();
    const httpEquiv = (extractAttr(tag, 'http-equiv') ?? '').toLowerCase();
    const content = extractAttr(tag, 'content');
    if (name === 'description' && content && !metaDescription) {
      metaDescription = content.slice(0, 300);
    }
    if (httpEquiv === 'refresh' && content) {
      const urlPart = content.match(/url\s*=\s*['"]?([^'";\s]+)/i);
      metaRefreshTarget = urlPart ? urlPart[1] : content;
    }
  }

  // Canonical link
  let canonicalUrl: string | null = null;
  const linkTags = safeHtml.match(/<link\b[^>]*>/gi) ?? [];
  for (const tag of linkTags.slice(0, 100)) {
    const rel = (extractAttr(tag, 'rel') ?? '').toLowerCase();
    if (rel === 'canonical') {
      canonicalUrl = extractAttr(tag, 'href');
      break;
    }
  }

  // Forms (handle both closed and unclosed <form> fragments)
  const forms: StaticFormArtifact[] = [];
  const formRegex = /<form\b([^>]*)>([\s\S]*?)(?:<\/form>|$)/gi;
  let formMatch: RegExpExecArray | null;
  let formSafetyCap = 0;
  while ((formMatch = formRegex.exec(safeHtml)) !== null && formSafetyCap < 25) {
    formSafetyCap += 1;
    const attrs = formMatch[1] ?? '';
    const body = formMatch[2] ?? '';
    const action = extractAttr(`<form ${attrs}>`, 'action');
    const method = (extractAttr(`<form ${attrs}>`, 'method') ?? 'GET').toUpperCase();
    const hasPasswordInput = /<input\b[^>]*\btype\s*=\s*["']?password["']?/i.test(body);
    const bodyLower = body.toLowerCase();
    const hasCredentialKeywords =
      hasPasswordInput ||
      CREDENTIAL_FIELD_KEYWORDS.some((kw) => bodyLower.includes(kw));

    let isCrossOriginAction = false;
    if (action && pageOrigin) {
      const actionOrigin = safeParseOrigin(action, pageUrl);
      if (actionOrigin && actionOrigin !== pageOrigin) {
        isCrossOriginAction = true;
      }
    }

    forms.push({
      action,
      method,
      hasPasswordInput,
      hasCredentialKeywords,
      isCrossOriginAction,
    });
  }

  // Scripts (external src + inline obfuscation patterns)
  const externalScriptDomains = new Set<string>();
  const inlineObfuscationHits = new Set<string>();
  const scriptRegex = /<script\b([^>]*)>([\s\S]*?)(?:<\/script>|$)/gi;
  let scriptMatch: RegExpExecArray | null;
  let scriptSafetyCap = 0;
  while ((scriptMatch = scriptRegex.exec(safeHtml)) !== null && scriptSafetyCap < 100) {
    scriptSafetyCap += 1;
    const attrs = scriptMatch[1] ?? '';
    const inlineBody = scriptMatch[2] ?? '';
    const src = extractAttr(`<script ${attrs}>`, 'src');
    if (src) {
      try {
        const srcUrl = new URL(src, pageUrl);
        const srcHost = srcUrl.hostname.toLowerCase();
        if (srcHost && srcHost !== pageHost) {
          externalScriptDomains.add(srcHost);
        }
      } catch {
        // Ignore unparseable script src
      }
    }
    if (inlineBody.trim().length > 0) {
      for (const pattern of INLINE_OBFUSCATION_PATTERNS) {
        if (pattern.regex.test(inlineBody)) {
          inlineObfuscationHits.add(pattern.label);
        }
      }
    }
  }

  // Hidden iframes
  let hiddenIframeCount = 0;
  const iframeTags = safeHtml.match(/<iframe\b[^>]*>/gi) ?? [];
  for (const tag of iframeTags.slice(0, 50)) {
    const style = (extractAttr(tag, 'style') ?? '').toLowerCase();
    const width = (extractAttr(tag, 'width') ?? '').trim();
    const height = (extractAttr(tag, 'height') ?? '').trim();
    const hiddenAttr = /\bhidden\b/i.test(tag);
    if (
      hiddenAttr ||
      style.includes('display:none') ||
      style.includes('display: none') ||
      style.includes('visibility:hidden') ||
      style.includes('opacity:0') ||
      width === '0' ||
      height === '0'
    ) {
      hiddenIframeCount += 1;
    }
  }

  // Suspicious binary/script download links
  const suspiciousDownloadLinks = new Set<string>();
  const anchorTags = safeHtml.match(/<a\b[^>]*>/gi) ?? [];
  for (const tag of anchorTags.slice(0, 200)) {
    const href = extractAttr(tag, 'href');
    if (!href) continue;
    const hrefLower = href.split(/[?#]/)[0].toLowerCase();
    if (SUSPICIOUS_DOWNLOAD_EXTENSIONS.some((ext) => hrefLower.endsWith(ext))) {
      suspiciousDownloadLinks.add(href.slice(0, 200));
    }
  }

  // Credential harvesting indicators across visible text
  const credentialHarvestingIndicators: string[] = [];
  if (forms.some((f) => f.hasPasswordInput)) {
    credentialHarvestingIndicators.push('HTML form contains a password input field.');
  }
  if (forms.some((f) => f.hasPasswordInput && f.isCrossOriginAction)) {
    credentialHarvestingIndicators.push(
      'Password form submits credentials to a different origin than the hosting URL.',
    );
  }
  const strippedLower = safeHtml
    .replace(/<script\b[\s\S]*?(?:<\/script>|$)/gi, ' ')
    .replace(/<style\b[\s\S]*?(?:<\/style>|$)/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .toLowerCase();
  const matchedPhrases = CREDENTIAL_FIELD_KEYWORDS.filter((kw) =>
    strippedLower.includes(kw),
  );
  if (matchedPhrases.length > 0 && forms.length > 0) {
    credentialHarvestingIndicators.push(
      `Form page contains credential/verification phrases: ${matchedPhrases.slice(0, 4).join(', ')}.`,
    );
  }
  if (openTagCount === 0 && safeHtml.trim().length > 0) {
    malformedHtmlNotes.push('Response body contained plain text or non-HTML markup without valid HTML tags.');
  }

  return {
    title,
    metaDescription,
    metaRefreshTarget,
    canonicalUrl,
    forms,
    externalScriptDomains: [...externalScriptDomains],
    inlineObfuscationHits: [...inlineObfuscationHits],
    hiddenIframeCount,
    suspiciousDownloadLinks: [...suspiciousDownloadLinks],
    credentialHarvestingIndicators,
    malformedHtmlNotes,
  };
}
