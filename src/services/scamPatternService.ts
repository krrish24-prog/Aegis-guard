import type { SecurityAnalysis } from './securityService';

/**
 * Scam pattern rules for live voice and video calls.
 *
 * Browser speech recognition turns call speech into text. These rules look for
 * known scam patterns in that text. They run on the device and need no API key.
 * The server AI check (`/api/analyze-call`) runs in parallel and can add more
 * findings.
 */

export interface ScamPatternMatch {
  id: string;
  label: string;
  tip: string;
  highRisk: boolean;
}

interface ScamPatternRule {
  id: string;
  label: string;
  tip: string;
  highRisk?: boolean;
  pattern: RegExp;
}

export const SCAM_PATTERN_RULES: ScamPatternRule[] = [
  {
    id: 'otp-request',
    label: 'Asks for a password, PIN or one-time code',
    tip: 'Never share a code, password or PIN on a call. No bank or company will ask for it.',
    highRisk: true,
    pattern: /\b(password|passcode|pin|otp|one[- ]time (code|password)|verification code|security code|cvv|social security number)\b.{0,55}\b(send|share|read|tell|give|provide|confirm|verify)\b|\b(send|share|read|tell|give|provide|confirm|verify|enter)\b.{0,55}\b(password|passcode|pin|otp|one[- ]time (code|password)|verification code|security code|cvv|social security number)\b/,
  },
  {
    id: 'remote-access',
    label: 'Asks for remote access or screen share',
    tip: 'Do not install remote apps or share your screen for a caller.',
    highRisk: true,
    pattern: /\b(anydesk|teamviewer|quick ?support|remote access|remote desktop|screen sharing|share your screen|mirror your screen|install this app|download this app|install (the )?app)\b/,
  },
  {
    id: 'payment-method',
    label: 'Asks for an unusual payment method',
    tip: 'Gift cards, wire transfers and crypto are common scam payment methods. Stop and verify.',
    highRisk: true,
    pattern: /\b(gift card|itunes card|amazon card|wire transfer|western union|moneygram|crypto(currency)?|bitcoin|usdt|tether)\b/,
  },
  {
    id: 'qr-or-approve',
    label: 'Asks you to scan a QR code or approve a payment request',
    tip: 'Scanning a QR code or approving a request can move money out of your account.',
    highRisk: true,
    pattern: /\b(scan (this|the) qr|qr code|approve (the|this|my) (request|payment)|collect request|accept the payment request|enter your upi pin)\b/,
  },
  {
    id: 'urgency',
    label: 'Uses urgent pressure or threats',
    tip: 'Real companies do not force quick action on a call. Hang up and call back on an official number.',
    pattern: /\b(immediately|right now|within minutes|within \d+ (minutes|hours)|act now|act fast|urgent|last chance|final warning|account (will be|is) (frozen|locked|suspended|closed)|arrest(ed)?|legal action|police case|court case|fine will)\b/,
  },
  {
    id: 'digital-arrest',
    label: 'Threatens digital arrest, police case or money laundering charge',
    tip: 'Police and courts never run cases over a video call. Hang up and report it.',
    highRisk: true,
    pattern: /\b(digital arrest|arrest warrant|fir against you|money laundering|drug case|cbi|enforcement directorate|narcotics|cyber crime case|customs case)\b/,
  },
  {
    id: 'authority',
    label: 'Claims to be bank security, government or tech support',
    tip: 'Scammers say they are from a bank, the government or tech support. Verify with a number you already trust.',
    pattern: /\b(bank security|fraud department|fraud team|government (agent|officer|official)|police officer|tax department|income tax|customs officer|microsoft support|apple support|technical support|tech support|rbi|reserve bank|sebi|income tax officer)\b/,
  },
  {
    id: 'secrecy',
    label: 'Asks you to keep the call secret',
    tip: 'Asking for secrecy is a strong scam sign. Talk to a family member or your bank first.',
    pattern: /\b(don't tell anyone|do not tell anyone|keep this (secret|confidential)|don't hang up|do not hang up|stay on the (call|line)|between (us|you and me)|don't inform (the bank|police|family)|do not inform (the bank|police|family)|it is a secret (investigation|operation|case))\b/,
  },
  {
    id: 'link-request',
    label: 'Asks you to open a link or website',
    tip: 'Do not open a link from a caller. Type the official site address yourself.',
    pattern: /\b(click|open|visit|go to|type|enter)\b.{0,30}\b(link|website|site|url|page|portal|app)\b/,
  },
  {
    id: 'link-incoming',
    label: 'Says a link, form or code will be sent',
    tip: 'A link or code sent during a call is often a phishing step. Do not use it.',
    pattern: /\b(send|sending|sent|share|sharing|will send|i will send)\b.{0,30}\b(link|code|form|email|message|sms|text|whatsapp|telegram)\b/,
  },
  {
    id: 'account-problem',
    label: 'Says an account, card or device has a problem',
    tip: 'Check your account in the official app. Do not trust a caller who reports a problem.',
    pattern: /\b(account|card|profile|device|sim|number)\b.{0,25}\b(locked|suspended|compromised|hacked|blocked|flagged|under review|deactivated|frozen|expired)\b/,
  },
  {
    id: 'web-address-spoken',
    label: 'Reads out a web address',
    tip: 'Never type an address a caller reads to you. It can lead to a fake site.',
    pattern: /\b(www|http|dot com|dot net|dot in|dot org|slash)\b/,
  },
  {
    id: 'bank-details',
    label: 'Asks for UPI, card or KYC details',
    tip: 'Do not share card numbers, UPI PIN, OTP, Aadhaar or KYC details on a call.',
    highRisk: true,
    pattern: /\b(send|share|tell|give|provide|confirm|verify|read|update)\b.{0,40}\b(upi|bank details|account number|card number|cvv|ifsc|kyc|aadhaar|aadhar|pan card|net ?banking|debit card|credit card)\b/,
  },
  {
    id: 'bank-mention',
    label: 'Mentions UPI, KYC, Aadhaar or net banking',
    tip: 'Be careful with any call about UPI, KYC or bank details. Verify with your bank.',
    pattern: /\b(upi|kyc|aadhaar|aadhar|net ?banking|debit card|credit card|ifsc)\b/,
  },
  {
    id: 'prize',
    label: 'Says you won a prize, lottery or lucky draw',
    tip: 'You cannot win a lottery you did not enter. A real prize never needs a fee or code.',
    pattern: /\b(lottery|lucky draw|jackpot|you have won|you've won|you won|congratulations.{0,25}won|prize money|free gift|bonus prize|scratch card)\b/,
  },
  {
    id: 'investment',
    label: 'Promises quick or guaranteed profit',
    tip: 'Guaranteed high returns are a common investment scam sign. Check with a trusted advisor.',
    pattern: /\b(guaranteed return|double your money|triple your money|high returns?|investment plan|trading tips?|crypto investment|stock tips?|sure shot|risk[- ]free profit|daily profit|fixed return)\b/,
  },
  {
    id: 'job-scam',
    label: 'Offers an easy job and asks for a fee',
    tip: 'Real jobs do not ask you to pay a joining, registration or training fee first.',
    pattern: /\b(work from home|part[- ]time job|earn \d+|earn money|daily income|typing job|data entry job|registration fee|joining fee|security deposit for (the )?job|likes? and subscribe|review job)\b/,
  },
  {
    id: 'family-emergency',
    label: 'Claims a family emergency or a new phone number',
    tip: 'Call your family member on the number you already know before you send money.',
    pattern: /\b(this is my new number|i lost my phone|your (son|daughter|father|mother|brother|sister|husband|wife).{0,25}(accident|hospital|arrest|trouble|emergency)|i am in (trouble|hospital|jail)|need money (urgently|for (hospital|treatment|visa)))\b/,
  },
  {
    id: 'courier-customs',
    label: 'Says a parcel, courier or customs case is against you',
    tip: 'Parcel and customs scams ask for a fee to release illegal items. Hang up and call the courier company.',
    pattern: /\b(parcel|courier|package|customs)\b.{0,45}\b(seized|held|illegal|drugs?|contraband|customs|fine|fee|case|police|clearance)\b/,
  },
  {
    id: 'refund',
    label: 'Offers a refund or cashback and asks for payment first',
    tip: 'A real refund never asks you to send money or share a code to get it.',
    pattern: /\b(refund|cashback|overpayment|extra amount|wrong amount|double payment)\b.{0,45}\b(send back|transfer|pay|link|click|fill|share|scan|fill the form)\b/,
  },
  {
    id: 'tech-support',
    label: 'Says your device has a virus or security alert',
    tip: 'A caller cannot scan your phone or computer. Close the pop-up and do not install anything.',
    pattern: /\b(virus|infected|hacked|security alert|your (computer|phone|device) (has|is)|windows (error|warning))\b.{0,35}\b(call|number|support|install|remote|download|click)\b/,
  },
  {
    id: 'safe-account',
    label: 'Asks you to move money to a "safe account"',
    tip: 'No bank or agency has a "safe account" for you to transfer money into. This is always a scam.',
    highRisk: true,
    pattern: /\b(safe account|secure account|government account|verification account|transfer (the|your) (money|amount|funds) (to|into)|transfer.{0,30}(safe|verify|refund|secure))\b/,
  },
  {
    id: 'shop-sale',
    label: 'Asks for advance payment for a sale or item',
    tip: 'For online sales, do not send an advance or a token amount before you get the item.',
    pattern: /\b(advance payment|token amount|booking amount|pay (half|50%|50 percent)|send (the )?advance|delivery charge|pay now and i will send)\b/,
  },
];

export interface ScamVerdict {
  isSafe: boolean;
  suspicious: boolean;
  highRisk: boolean;
  score: number;
  matches: ScamPatternMatch[];
  summary: string;
  points: string[];
  tips: string[];
}

export function detectScamPatterns(transcript: string): ScamVerdict {
  const text = (transcript || '').toLowerCase();
  const matches: ScamPatternMatch[] = SCAM_PATTERN_RULES
    .filter(rule => text && rule.pattern.test(text))
    .map(rule => ({
      id: rule.id,
      label: rule.label,
      tip: rule.tip,
      highRisk: Boolean(rule.highRisk),
    }));
  const highRisk = matches.some(match => match.highRisk);
  const suspicious = highRisk || matches.length >= 2;
  const score = suspicious ? Math.max(5, 45 - matches.length * 10) : matches.length ? 75 : 96;
  const summary = suspicious
    ? 'This call shows common scam warning signs. Stop before you share codes, passwords, money or device access. Call the company back using a number you already trust.'
    : matches.length
      ? 'A possible scam sign was heard. Check who the caller is before you act.'
      : 'No known scam phrases found so far. A clean check does not prove the caller is real.';
  const points = matches.length ? matches.map(match => match.label) : ['No known scam signs in the call so far.'];
  return {
    isSafe: !suspicious,
    suspicious,
    highRisk,
    score,
    matches,
    summary,
    points,
    tips: matches.length ? [...new Set(matches.map(match => match.tip))] : [],
  };
}

/** Local scam-pattern verdict for a call transcript, in the app's report shape. */
export function assessCallScamPatterns(transcript: string): SecurityAnalysis {
  const verdict = detectScamPatterns(transcript);
  return {
    isSafe: verdict.isSafe,
    score: verdict.score,
    threatType: verdict.suspicious ? 'vishing' : 'none',
    summary: verdict.summary,
    points: verdict.points,
    steganographyReport: 'Not applicable to calls.',
    isAnalyzed: true,
  };
}

/**
 * Combine the local check with the server AI check.
 * A local warning is never removed. A server warning is added when the server
 * answered. If the server check failed, the local result stays.
 */
export function mergeCallVerdicts(local: SecurityAnalysis, server: SecurityAnalysis | null): SecurityAnalysis {
  if (!server || !server.isAnalyzed) return local;
  if (!local.isSafe) {
    const extraPoints = (server.points || []).filter(point => !local.points.includes(point));
    return {
      ...local,
      points: extraPoints.length ? [...local.points, ...extraPoints].slice(0, 12) : local.points,
    };
  }
  if (server.isSafe === false) {
    return {
      ...server,
      threatType: server.threatType && server.threatType !== 'none' ? server.threatType : 'vishing',
      summary: server.summary || local.summary,
      points: (server.points && server.points.length) ? server.points : local.points,
      isAnalyzed: true,
    };
  }
  const extraPoints = (server.points || []).filter(point => !local.points.includes(point));
  return extraPoints.length
    ? { ...local, points: [...local.points, ...extraPoints].slice(0, 12) }
    : local;
}
