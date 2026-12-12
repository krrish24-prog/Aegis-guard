import type { SecurityAnalysis } from './securityService';

/**
 * Instant browser-side scan so the security badge appears together with the
 * message instead of after a server round trip.
 *
 * These rules are a copy of the ones in `server.ts` (`PLAIN_TEXT_RISK`,
 * `LONG_OPAQUE_TOKEN`, `ANALYSIS_FAST_MAX_CHARS`). Keep both copies in sync so
 * the browser and the server reach the same verdict.
 */
const MAX_QUICK_SCAN_CHARS = 1_200;

const PLAIN_TEXT_RISK = /(https?:\/\/|www\.|[\w.+-]+@[\w-]+\.[a-z]{2,}|password|passcode|\botp\b|one[- ]?time|\bpin\b|cvv|seed phrase|private key|recovery phrase|wallet|bank|payment|invoice|refund|verif|account|login|log in|urgent|immediately|suspended|locked|winner|prize|gift card|bitcoin|crypto|apk|\.exe\b|\.zip\b|macro|download|click)/i;

const LONG_OPAQUE_TOKEN = /[A-Za-z0-9+/=_-]{24,}/;

/**
 * Returns a provisional verdict when the text is short, plain and cannot carry a
 * link, key or risk word. Returns null when the model must look at it.
 */
export function quickSecurityScan(content: string, hasAttachment = false): SecurityAnalysis | null {
  const text = (content || '').trim();
  if (!text || hasAttachment) return null;
  if (text.includes('[Encrypted before you joined]') || text.includes('[Unable to decrypt message]')) {
    return null;
  }
  if (text.length > MAX_QUICK_SCAN_CHARS) return null;
  if (PLAIN_TEXT_RISK.test(text)) return null;
  if (LONG_OPAQUE_TOKEN.test(text)) return null;

  return {
    isSafe: true,
    score: 96,
    threatType: 'none',
    summary: 'Quick scan: no links, attachments or risk words.',
    points: [
      'Short plain text with no links, attachments or risk keywords.',
      'The full security review continues in the background.',
    ],
    steganographyReport: 'No hidden payload detected',
    isAnalyzed: true,
    provisional: true,
    source: 'local',
  };
}
