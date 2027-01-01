import { authenticatedFetch } from "./apiClient";

export interface SecurityAnalysis {
  isSafe: boolean;
  score: number; // 0 (Dangerous) to 100 (Safe)
  threatType: 'none' | 'phishing' | 'vishing' | 'malicious_link' | 'steganography' | 'cryptography';
  summary: string;
  points: string[];
  steganographyReport: string;
  isAnalyzed: boolean;
  /** True when a fast local rule gave this verdict and the model review is still running. */
  provisional?: boolean;
  source?: 'local' | 'server';
}

export interface VideoDeepfakeResult {
  risk: number; // 0 (no sign) to 100 (clear manipulation sign)
  verdict: 'real' | 'uncertain' | 'likely_fake' | 'no_face' | 'unavailable';
  summary: string;
  points: string[];
  isAnalyzed: boolean;
}

export interface GroupVerification {
  isVerified: boolean;
  status: 'verified' | 'suspicious' | 'unverified';
  reason: string;
  threatMarkers: string[];
  timestamp: number;
}

/** Fail-closed result when analysis cannot complete. */
const ANALYSIS_UNAVAILABLE: SecurityAnalysis = {
  isSafe: false,
  score: 0,
  threatType: 'phishing',
  summary: "Security analysis unavailable — message blocked pending review.",
  points: ["Automated scan could not complete", "Treat content as potentially unsafe"],
  steganographyReport: "Scan failed",
  isAnalyzed: false,
};

const GROUP_VERIFICATION_UNAVAILABLE: GroupVerification = {
  isVerified: false,
  status: 'unverified',
  reason: "Verification service unavailable — proceed with caution.",
  threatMarkers: ["Service Error"],
  timestamp: Date.now(),
};

export class SecurityService {
  private static analysisCache = new Map<string, SecurityAnalysis>();

  private static clampScore(score: number): number {
    return Math.max(0, Math.min(100, Math.round(score)));
  }

  private static normalizeScore(result: any, content: string, threatType: SecurityAnalysis['threatType'] = 'none'): number {
    const raw = Number(result.score);
    if (result.isSafe === true || threatType === 'none') return 96;

    const text = `${content} ${result.summary || ''} ${(result.points || []).join(' ')}`.toLowerCase();
    let risk = 0;

    if (/otp|one[- ]?time|password|pin|cvv|seed phrase|private key|bank|wallet|payment|login|account/.test(text)) risk += 35;
    if (/urgent|immediately|verify|blocked|suspended|locked|limited|act now|click here/.test(text)) risk += 20;
    if (/g00gle|paypa1|micros0ft|homograph|spoof|fake|phishing|malicious|deceive|credential/.test(text)) risk += 35;
    if (/dark web|illegal|blackmail|ransom|threat|suspicious/.test(text)) risk += 25;
    if (/(https?:\/\/|www\.|\.com|\.xyz|\.top|\.site|\.icu|\.work|\.ru|\.zip)/.test(text)) risk += 15;
    if (/attachment|download|apk|exe|macro|document|invoice|pdf/.test(text)) risk += 15;

    if (threatType === 'phishing' || threatType === 'malicious_link') risk += 25;
    if (threatType === 'steganography' || threatType === 'cryptography') risk += 15;

    const signalScore = this.clampScore(100 - Math.min(risk, 95));
    if (Number.isFinite(raw) && raw >= 0 && raw <= 100 && result.isSafe !== false) {
      return this.clampScore(raw);
    }
    return signalScore;
  }

  private static async hashContent(content: string, imageUrl?: string): Promise<string> {
    const input = content + (imageUrl ? imageUrl.substring(0, 1000) : '');
    const encoder = new TextEncoder();
    const data = encoder.encode(input);
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  }

  static async analyzeMessage(content: string, fileDataInfo?: { data: string, mimeType: string }): Promise<SecurityAnalysis> {
    if (content.includes('[Encrypted before you joined]') || content.includes('[Unable to decrypt message]')) {
      return {
        isSafe: true,
        score: 100,
        threatType: 'none',
        summary: 'Encrypted content is unavailable for analysis.',
        points: ['No readable content was scanned.'],
        steganographyReport: 'N/A',
        isAnalyzed: false
      };
    }

    const contentHash = await this.hashContent(content, fileDataInfo?.data);

    try {
      const cached = this.analysisCache.get(contentHash);
      if (cached) return cached;

      const phishRegex = /g00gle\.com|bank-login\.xyz|giveaway|bank-login|account-update|payment-failed/i;
      if (phishRegex.test(content) || (content.length > 20 && /[a-z0-9]{10,}\.(xyz|top|site|icu|work)/i.test(content))) {
        const threatType: SecurityAnalysis['threatType'] = 'phishing';
        const ret: SecurityAnalysis = {
          isSafe: false,
          score: this.normalizeScore(
            { isSafe: false, summary: 'Suspicious domain or keywords detected.', points: ['Suspicious domain or keywords detected.'] },
            content,
            threatType
          ),
          threatType,
          summary: "Suspicious pattern detected by static analyzer.",
          points: ["Suspicious domain or keywords detected."],
          steganographyReport: "N/A", isAnalyzed: true
        };
        this.analysisCache.set(contentHash, ret);
        return ret;
      }

      const res = await authenticatedFetch("/api/analyze", {
        method: "POST",
        body: JSON.stringify({ content, contentHash, fileDataInfo })
      });

      if (!res.ok) {
        // The server fails closed and sends the reason. Keep the reason, so the
        // user can see why the scan stopped instead of a generic message.
        let reason = "";
        let serverText = "";
        try {
          const body = await res.json();
          reason = typeof body?.error === "string" ? body.error : "";
          serverText = typeof body?.text === "string" ? body.text : "";
        } catch {
          // Empty or non-JSON body: fall back to the plain unavailable result.
        }

        let verdict: any = null;
        if (serverText) {
          try { verdict = JSON.parse(serverText); } catch { verdict = null; }
        }

        if (verdict && typeof verdict === "object") {
          const summary = String(verdict.summary || ANALYSIS_UNAVAILABLE.summary);
          return {
            isSafe: verdict.isSafe ?? false,
            score: this.clampScore(Number(verdict.score) || 0),
            threatType: verdict.threatType || "phishing",
            summary: reason ? `${summary} (${reason})` : summary,
            points: Array.isArray(verdict.points) ? verdict.points : ANALYSIS_UNAVAILABLE.points,
            steganographyReport: verdict.steganographyReport || "N/A",
            isAnalyzed: false,
          };
        }

        return {
          ...ANALYSIS_UNAVAILABLE,
          summary: reason
            ? `${ANALYSIS_UNAVAILABLE.summary} ${reason}`
            : ANALYSIS_UNAVAILABLE.summary,
          points: reason ? [reason, ...ANALYSIS_UNAVAILABLE.points] : ANALYSIS_UNAVAILABLE.points,
        };
      }

      const responsePayload = await res.json();
      const text = typeof responsePayload.text === 'string'
        ? responsePayload.text
        : JSON.stringify(responsePayload.text ?? responsePayload);

      let result: any = {};
      try {
        result = JSON.parse(text || '{}');
      } catch (parseError) {
        console.warn('Security analyze response parse failed:', parseError, text);
        result = { isSafe: false, score: 0, threatType: 'none', summary: 'Analysis response was not valid JSON.', points: ['Response parse failed.'], steganographyReport: 'N/A' };
      }

      let threatType = result.threatType || 'none';
      if (result.isSafe === true) {
        threatType = 'none';
        result.score = this.normalizeScore(result, content, threatType);
      }

      const finalResult: SecurityAnalysis = {
        isSafe: result.isSafe ?? false,
        score: this.normalizeScore(result, content, threatType),
        threatType: threatType,
        summary: result.summary || "No summary provided.",
        points: result.points || ["No detailed points available."],
        steganographyReport: result.steganographyReport || "No steganography report available.",
        isAnalyzed: true
      };

      this.analysisCache.set(contentHash, finalResult);
      return finalResult;
    } catch (error) {
      console.error("Security analysis failed:", error);
      return ANALYSIS_UNAVAILABLE;
    }
  }

  static async analyzeCall(transcript: string): Promise<SecurityAnalysis> {
    try {
      const res = await authenticatedFetch("/api/analyze-call", {
        method: "POST",
        body: JSON.stringify({ transcript })
      });

      if (!res.ok) {
        return ANALYSIS_UNAVAILABLE;
      }

      const { text } = await res.json();
      const result = JSON.parse(text || '{}');
      return {
        isSafe: result.isSafe ?? false,
        score: result.isSafe ? 100 : 0,
        threatType: result.threatType || 'none',
        summary: result.summary || "No summary provided.",
        points: result.points || ["No detailed analysis available."],
        steganographyReport: "N/A for voice calls.",
        isAnalyzed: true
      };
    } catch (error) {
      console.error("Call analysis failed:", error);
      return ANALYSIS_UNAVAILABLE;
    }
  }

  static async analyzeVideo(frames: string[], local?: { frozen?: boolean; repeatedFrames?: boolean }): Promise<VideoDeepfakeResult> {
    const unavailable: VideoDeepfakeResult = {
      risk: 0,
      verdict: 'unavailable',
      summary: 'AI video check is unavailable. Local video checks still run.',
      points: [],
      isAnalyzed: false,
    };
    try {
      const res = await authenticatedFetch('/api/analyze-video', {
        method: 'POST',
        body: JSON.stringify({ frames, local }),
      });
      if (!res.ok) return unavailable;
      const { text } = await res.json();
      const result = JSON.parse(text || '{}');
      if (result.verdict === 'unavailable') return unavailable;
      return {
        risk: this.clampScore(Number(result.risk) || 0),
        verdict: result.verdict || 'uncertain',
        summary: result.summary || 'Video check finished.',
        points: Array.isArray(result.points) ? result.points : [],
        isAnalyzed: true,
      };
    } catch (error) {
      console.error('Video analysis failed:', error);
      return unavailable;
    }
  }

  static async analyzeGroup(groupName: string, participantCount: number, creatorInfo: string): Promise<GroupVerification> {
    try {
      const res = await authenticatedFetch("/api/analyze-group", {
        method: "POST",
        body: JSON.stringify({ groupName, participantCount, creatorInfo })
      });

      if (!res.ok) {
        return GROUP_VERIFICATION_UNAVAILABLE;
      }

      const { text } = await res.json();
      const result = JSON.parse(text || '{}');
      return {
        isVerified: result.isVerified ?? false,
        status: result.status || 'unverified',
        reason: result.reason || "No reason provided.",
        threatMarkers: result.threatMarkers || [],
        timestamp: Date.now()
      };
    } catch (error) {
      console.error("Group analysis failed:", error);
      return GROUP_VERIFICATION_UNAVAILABLE;
    }
  }
}
