import dotenv from "dotenv";
import * as crypto from "crypto";
import fs from "fs";
import express from "express";
import path from "path";
import helmet from "helmet";
import cors from "cors";
import rateLimit from "express-rate-limit";
import { requireFirebaseAuth, type AuthenticatedRequest } from "./server/authMiddleware";
import { getPushDatabase, getPushFirestore, sendPushToUsers } from "./server/pushNotifications";
import {
  AccountDeletionInvalidToken,
  AccountDeletionNotConfigured,
  confirmAccountDeletion,
  requestAccountDeletion,
} from "./server/accountDeletion";
import {
  createDeviceLinkCode,
  DeviceNotAllowed,
  getDeviceLinkStatus,
  getRequestIp,
  DeviceSignedOut,
  LinkInvalidCode,
  LinkNotConfigured,
  listUserDevices,
  redeemDeviceLinkCode,
  revokeUserDevice,
  saveDeviceForUser,
  verifyUserDevice,
} from "./server/linkDevice";
import {
  b2ObjectUrl,
  buildB2ObjectKey,
  createPresignedGetUrl,
  deleteB2Object,
  getB2Config,
  getB2Object,
  probeB2,
  putB2Object,
} from "./server/b2Storage";

const envBasePath = path.resolve(process.cwd(), ".env");
const envLocalPath = path.resolve(process.cwd(), ".env.local");
dotenv.config({ path: envBasePath });
if (fs.existsSync(envLocalPath)) {
  dotenv.config({ path: envLocalPath, override: true });
}

const DEFAULT_NVIDIA_URL = process.env.NVIDIA_API_URL || "https://integrate.api.nvidia.com/v1/chat/completions";
const ACTIVE_NVIDIA_MODEL = "nvidia/nemotron-3.5-super-vl-120b-a12b";
const SAFETY_NVIDIA_MODEL = "nvidia/nemotron-3.5-lightning-30b-a3b";
const FALLBACK_NVIDIA_MODEL = ACTIVE_NVIDIA_MODEL;
const RETIRED_NVIDIA_MODELS = new Map([
  ["meta/llama-3.1-8b-instruct", FALLBACK_NVIDIA_MODEL],
  ["moonshotai/kimi-k3", FALLBACK_NVIDIA_MODEL],
  ["google/diffusiongemma-26b-a4b-it", FALLBACK_NVIDIA_MODEL],
  ["nvidia/llama-3.1-nemotron-ultra-253b-v1", FALLBACK_NVIDIA_MODEL],
  ["nvidia/nemotron-3-super-120b-a12b", FALLBACK_NVIDIA_MODEL],
  ["mistralai/mistral-large-2-instruct", FALLBACK_NVIDIA_MODEL],
]);

const resolveNvidiaModel = (model = process.env.NVIDIA_MODEL || FALLBACK_NVIDIA_MODEL) => {
  const normalized = model.trim();
  return RETIRED_NVIDIA_MODELS.get(normalized) || normalized || FALLBACK_NVIDIA_MODEL;
};

const DEFAULT_NVIDIA_MODEL = resolveNvidiaModel();
const FALLBACK_NVIDIA_VISION_MODEL = ACTIVE_NVIDIA_MODEL;

const resolveNvidiaVisionModel = (
  model = process.env.NVIDIA_VISION_MODEL || FALLBACK_NVIDIA_VISION_MODEL
) => {
  const normalized = model.trim();
  return RETIRED_NVIDIA_MODELS.get(normalized) || normalized || FALLBACK_NVIDIA_VISION_MODEL;
};

// A photo needs a model that can read images. If the first one is not served for
// this account, the next one is tried, so a photo scan does not fail closed.
const VISION_MODEL_CANDIDATES = [
  "nvidia/nemotron-3.5-super-vl-120b-a12b",
  "moonshotai/kimi-k3.1-pro",
  "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
];

const visionModelCandidates = (): string[] => {
  const preferred = resolveNvidiaVisionModel();
  const list = [preferred, ...VISION_MODEL_CANDIDATES.map((id) => resolveNvidiaVisionModel(id))];
  return [...new Set(list.filter(Boolean))];
};

// Text/document analysis uses the same model family as vision, because the larger
// 550B model is not served for every account (NVIDIA returns 404 for it).
const ANALYSIS_NVIDIA_MODEL = resolveNvidiaModel(
  process.env.NVIDIA_ANALYSIS_MODEL || FALLBACK_NVIDIA_MODEL
);

// Current NVIDIA models reason before answering, so a small output budget produces
// an empty/truncated answer. Analysis calls need room for reasoning plus the JSON.
const ANALYSIS_MAX_TOKENS = Math.max(Number(process.env.AI_ANALYSIS_MAX_TOKENS) || 1600, 900);

// Speed path. Three changes, none of which skips a scan:
// 1. Short plain text with no link, attachment or risk word gets a deterministic
//    verdict, so the usual chat message answers in milliseconds.
// 2. Short text that does need the model goes to the small safety model instead of
//    the 550B analysis model. Images and long or attached content keep the full model.
// 3. A short cache reuses the verdict for every recipient of the same message.
const ANALYSIS_FAST_MAX_TOKENS = Math.max(Number(process.env.AI_ANALYSIS_FAST_MAX_TOKENS) || 900, 600);
const ANALYSIS_FAST_MAX_CHARS = 1_200;

const PLAIN_TEXT_RISK = /(https?:\/\/|www\.|[\w.+-]+@[\w-]+\.[a-z]{2,}|password|passcode|\botp\b|one[- ]?time|\bpin\b|cvv|seed phrase|private key|recovery phrase|wallet|bank|payment|invoice|refund|verif|account|login|log in|urgent|immediately|suspended|locked|winner|prize|gift card|bitcoin|crypto|apk|\.exe\b|\.zip\b|macro|download|click)/i;
const LONG_OPAQUE_TOKEN = /[A-Za-z0-9+/=_-]{24,}/;

function isPlainSafeMessage(content: unknown, fileDataInfo: unknown): boolean {
  if (fileDataInfo) return false;
  if (typeof content !== "string") return false;
  const text = content.trim();
  if (!text || text.length > ANALYSIS_FAST_MAX_CHARS) return false;
  if (PLAIN_TEXT_RISK.test(text)) return false;
  // A long unbroken token can be base64/hex payload, an embedded key, or an ID.
  if (LONG_OPAQUE_TOKEN.test(text)) return false;
  return true;
}

const FAST_SAFE_ANALYSIS = JSON.stringify({
  isSafe: true,
  score: 96,
  threatType: "none",
  summary: "Local pre-screen: no links, attachments or risk keywords found.",
  points: [
    "Short plain text with no links, attachments or risk keywords.",
    "No model review is needed for this message.",
  ],
  steganographyReport: "No hidden payload detected",
});

const ANALYSIS_CACHE_TTL_MS = 10 * 60 * 1000;
const ANALYSIS_CACHE_LIMIT = 300;
const analysisResultCache = new Map<string, { at: number; payload: string }>();

function readCachedAnalysis(key: string): string | null {
  if (!key) return null;
  const hit = analysisResultCache.get(key);
  if (!hit) return null;
  if (Date.now() - hit.at > ANALYSIS_CACHE_TTL_MS) {
    analysisResultCache.delete(key);
    return null;
  }
  return hit.payload;
}

function writeCachedAnalysis(key: string, payload: string) {
  if (!key) return;
  if (analysisResultCache.size >= ANALYSIS_CACHE_LIMIT) {
    const oldest = analysisResultCache.keys().next().value;
    if (oldest) analysisResultCache.delete(oldest);
  }
  analysisResultCache.set(key, { at: Date.now(), payload });
}

const APPWRITE_ENDPOINT = (process.env.APPWRITE_ENDPOINT || "https://cloud.appwrite.io/v1").replace(/\/$/, "");
const APPWRITE_PROJECT_ID = process.env.APPWRITE_PROJECT_ID || "";
const APPWRITE_API_KEY = process.env.APPWRITE_API_KEY || "";
const APPWRITE_BUCKET_ID = process.env.APPWRITE_BUCKET_ID || "aegis-media";

const appwriteEndpointCandidates = () => {
  const endpoints = new Set<string>();
  const region = APPWRITE_PROJECT_ID.split("-")[0];
  if (region && /^[a-z]{2,5}$/.test(region)) {
    endpoints.add(`https://${region}.cloud.appwrite.io/v1`);
  }
  endpoints.add(APPWRITE_ENDPOINT);
  endpoints.add("https://cloud.appwrite.io/v1");
  return [...endpoints].map((endpoint) => endpoint.replace(/\/$/, ""));
};

type AiClient =
  | { type: "nvidia"; apiKey: string; url: string; model: string };

// Render env values are easy to break with quotes, spaces, a newline or a "Bearer " prefix.
const sanitizeApiKey = (value?: string) =>
  (value || "")
    .trim()
    .replace(/^["']+|["']+$/g, "")
    .replace(/^Bearer\s+/i, "")
    .trim();

// Shows which key reached the server without printing the secret.
const keyFingerprint = (key: string) =>
  key.length <= 12 ? `length ${key.length}` : `${key.slice(0, 9)}...${key.slice(-4)} (length ${key.length})`;

const getAIClient = (): AiClient | null => {
  const apiKey = sanitizeApiKey(process.env.NVIDIA_API_KEY);
  if (apiKey) {
    if (!apiKey.startsWith("nvapi-")) {
      console.warn("NVIDIA_API_KEY does not start with nvapi-. Check the Render value.");
    }
    const model = resolveNvidiaModel();
    if (process.env.NVIDIA_MODEL && process.env.NVIDIA_MODEL !== model) {
      console.warn(`NVIDIA_MODEL ${process.env.NVIDIA_MODEL} is retired; using ${model} instead.`);
    }
    console.log(`NVIDIA API key loaded (${keyFingerprint(apiKey)}); using model ${model}`);
    return {
      type: "nvidia",
      apiKey,
      url: process.env.NVIDIA_API_URL || DEFAULT_NVIDIA_URL,
      model,
    };
  }

  console.log("Warning: No AI API key configured. Set NVIDIA_API_KEY.");
  return null;
};

const FAIL_CLOSED_ANALYSIS = JSON.stringify({
  isSafe: false,
  score: 0,
  threatType: "phishing",
  summary: "Security analysis unavailable — content treated as unsafe.",
  points: ["Automated scan could not complete"],
  steganographyReport: "N/A",
});

const FAIL_CLOSED_CALL = JSON.stringify({
  isSafe: false,
  threatType: "phishing",
  summary: "Call analysis unavailable — treat as potentially unsafe.",
  points: ["Automated scan could not complete"],
});

const FAIL_CLOSED_GROUP = JSON.stringify({
  isVerified: false,
  status: "unverified",
  reason: "Verification unavailable — proceed with caution.",
  threatMarkers: ["Service Error"],
});

// A video check that cannot run does not raise a false alarm. Local video checks stay active.
const FAIL_CLOSED_VIDEO = JSON.stringify({
  risk: 0,
  verdict: "unavailable",
  summary: "AI video check is unavailable. Local video checks still run.",
  points: ["AI video check could not complete"],
});

const userFacingAiError = (error: any) => {
  if (error?.status === 410) {
    return "The previous AI model expired. Aegis Guard now uses the current model; please try again in a moment.";
  }
  if (error?.status === 429) {
    return "AI service quota is temporarily exhausted. Please wait a moment and try again.";
  }
  if (error?.status === 401 || error?.status === 403) {
    return "The AI key was rejected. Please check the Render NVIDIA_API_KEY setting and use a fresh, valid key from build.nvidia.com.";
  }
  if (error?.status === 404) {
    return "The configured AI model is not available. Please check the Render NVIDIA_MODEL setting.";
  }
  if (error?.status === 503) {
    return "AI service is temporarily unavailable. Please try again shortly.";
  }
  return "AI service temporarily unavailable. Please try again.";
};

async function startServer() {
  const app = express();
  app.set("trust proxy", 1);
  const PORT = Number(process.env.PORT) || 3000;
  const HOST = process.env.HOST || "0.0.0.0";

  app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false,
    crossOriginOpenerPolicy: false,
    originAgentCluster: false,
  }));
  app.use(cors({
    origin: process.env.CORS_ORIGIN || true,
    methods: ["GET", "POST", "PUT", "DELETE", "PATCH"],
    allowedHeaders: ["Content-Type", "Authorization"],
  }));

  // General API rate limit: 100 requests per minute per IP
  const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 100,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: "Too many requests, please try again later." },
  });

  // Stricter limit for AI-heavy endpoints: 20 requests per minute per IP
  const aiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: "Too many AI requests, please slow down." },
  });

  app.use("/api/storage/status", apiLimiter);
  app.use("/api/storage/upload", apiLimiter);
  app.use("/api/storage/write-test", apiLimiter);
  app.use("/api/storage/b2", apiLimiter);
  app.use("/api/storage/files/:fileId/download", apiLimiter);
  app.use("/api/meet/create", apiLimiter);

  // Account deletion is public on purpose: a user who cannot sign in must still
  // be able to remove the account. The limit keeps it from being abused.
  const accountDeletionLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: "Too many deletion requests. Wait 15 minutes and try again." },
  });
  app.use("/api/account-deletion", accountDeletionLimiter);
  app.use("/api/link", apiLimiter);
  app.use("/api/push/send", apiLimiter);
  app.use("/api/security-assistant", aiLimiter);
  app.use("/api/malware-score", aiLimiter);
  app.use("/api/chat", aiLimiter);
  app.use("/api/analyze", aiLimiter);
  app.use("/api/analyze-call", aiLimiter);
  app.use("/api/analyze-group", aiLimiter);
  app.use("/api/analyze-video", aiLimiter);
  app.use("/api/threat-explain", aiLimiter);

  app.use(express.json({ limit: "70mb" }));
  app.use("/api", (req, res, next) => {
    // The health check is public, including when opened with a trailing slash.
    const apiPath = req.path.replace(/\/+$/, "") || "/";
    if (apiPath === "/storage/status") return next();
    if (apiPath === "/account-deletion") return next();
    if (apiPath === "/account-deletion/confirm") return next();
    // The phone is not signed in yet when it redeems a QR link code.
    if (apiPath === "/link/redeem") return next();
    // A device asks for its own IP address before it signs in.
    if (apiPath === "/link/ip") return next();
    return requireFirebaseAuth(req as AuthenticatedRequest, res, next);
  });

  const DEFAULT_MAX_TOKENS = Number(process.env.AI_MAX_TOKENS) || 650;
  const MAX_CHAT_HISTORY = 10;
  const MAX_TEXT_LENGTH = 12_000;
  const cleanText = (value: unknown, maxLength = MAX_TEXT_LENGTH) =>
    typeof value === "string" ? value.trim().slice(0, maxLength) : "";

  type MessageContent =
    | string
    | Array<
        | { type: "text"; text: string }
        | { type: "image_url"; image_url: { url: string } }
      >;

  type AiMessage = { role: "system" | "user" | "assistant"; content: MessageContent };

  const aiUnavailableResponse = (res: express.Response, fallbackText: string) => {
    return res.status(503).json({ text: fallbackText, error: "AI service unavailable because no AI API key is configured." });
  };

  const appwriteHeaders = () => ({
    "X-Appwrite-Project": APPWRITE_PROJECT_ID,
    "X-Appwrite-Key": APPWRITE_API_KEY,
  });

  const isAppwriteConfigured = () => Boolean(APPWRITE_PROJECT_ID && APPWRITE_API_KEY && APPWRITE_BUCKET_ID);

  const cleanFileName = (name: unknown) => {
    const safe = typeof name === "string" ? name : "encrypted-file.bin";
    return safe.replace(/[\\/:*?"<>|]+/g, "_").slice(0, 120) || "encrypted-file.bin";
  };

  const fetchAppwrite = async (pathName: string, init: RequestInit = {}) => {
    const errors: string[] = [];
    for (const endpoint of appwriteEndpointCandidates()) {
      try {
        const response = await fetch(`${endpoint}${pathName}`, {
          ...init,
          headers: {
            ...appwriteHeaders(),
            ...(init.headers || {}),
          },
        });
        if (response.ok || response.status !== 404) {
          return { response, endpoint };
        }
        errors.push(`${endpoint}: ${response.status} ${await response.text()}`);
      } catch (error: any) {
        errors.push(`${endpoint}: ${error.message || String(error)}`);
      }
    }
    throw new Error(`Appwrite request failed on all endpoints. ${errors.join(" | ")}`);
  };

  const createJitsiMeeting = () => {
    const roomName = `aegis-${crypto.randomUUID().replace(/-/g, "")}`;
    return {
      meetingId: roomName,
      meetingLink: `https://meet.jit.si/${roomName}`,
    };
  };

  app.get("/api/storage/status", async (_req: AuthenticatedRequest, res) => {
    const b2Config = getB2Config();
    const b2Status = b2Config
      ? await probeB2(b2Config)
          .then((result) => ({ configured: true, ...result }))
          .catch((error: any) => ({
            configured: true,
            ok: false,
            bucket: b2Config.bucketName,
            region: b2Config.region,
            endpoint: b2Config.endpoint,
            error: error.message || "B2 status check failed",
          }))
      : {
          configured: false,
          ok: false,
          missing: {
            B2_KEY_ID: !process.env.B2_KEY_ID,
            B2_APPLICATION_KEY: !process.env.B2_APPLICATION_KEY,
            B2_BUCKET_NAME: !process.env.B2_BUCKET_NAME,
            B2_REGION: !process.env.B2_REGION,
          },
        };

    let appwriteOk = false;
    let appwriteStatus: Record<string, unknown> = {
      configured: false,
      ok: false,
      missing: {
        APPWRITE_PROJECT_ID: !APPWRITE_PROJECT_ID,
        APPWRITE_API_KEY: !APPWRITE_API_KEY,
        APPWRITE_BUCKET_ID: !APPWRITE_BUCKET_ID,
      },
    };
    if (isAppwriteConfigured()) {
      try {
        const { response, endpoint } = await fetchAppwrite(`/storage/buckets/${APPWRITE_BUCKET_ID}`);
        const text = await response.text();
        let details: unknown = text;
        try {
          details = text ? JSON.parse(text) : null;
        } catch {
          details = text || null;
        }
        appwriteOk = response.ok;
        appwriteStatus = {
          configured: true,
          ok: response.ok,
          endpoint,
          bucketId: APPWRITE_BUCKET_ID,
          details,
        };
      } catch (error: any) {
        appwriteStatus = {
          configured: true,
          ok: false,
          error: error.message || "Appwrite status failed",
        };
      }
    }

    const ok = Boolean(b2Status.ok || appwriteOk);
    res.status(ok ? 200 : 503).json({
      ok,
      preferred: b2Status.ok ? "b2" : appwriteOk ? "appwrite" : null,
      b2: b2Status,
      appwrite: appwriteStatus,
    });
  });

  app.post("/api/storage/upload", async (req: AuthenticatedRequest, res) => {
    try {
      const b2Config = getB2Config();
      if (!b2Config && !isAppwriteConfigured()) {
        return res.status(503).json({
          error: "Media storage is not configured on the server. Set the B2_* environment variables.",
        });
      }

      const encryptedBase64 = typeof req.body?.encryptedBase64 === "string" ? req.body.encryptedBase64 : "";
      if (!encryptedBase64) {
        return res.status(400).json({ error: "Missing encrypted file data." });
      }

      const encryptedBytes = Buffer.from(encryptedBase64, "base64");
      if (encryptedBytes.byteLength === 0) {
        return res.status(400).json({ error: "Encrypted file data is empty." });
      }
      if (encryptedBytes.byteLength > 50 * 1024 * 1024) {
        return res.status(413).json({ error: "Encrypted file is larger than the 50 MB upload limit." });
      }

      const fileName = cleanFileName(req.body?.fileName);
      const purpose = req.body?.purpose === "status" ? "status" : "media";
      const requestedContentType = typeof req.body?.contentType === "string" ? req.body.contentType : "";
      // Status media is displayed directly, so keep its real image/video type.
      // Chat media is encrypted and intentionally stays application/octet-stream.
      const contentType = purpose === "status" && /^(image|video)\/[A-Za-z0-9.+-]+$/.test(requestedContentType)
        ? requestedContentType
        : "application/octet-stream";

      if (b2Config) {
        const key = buildB2ObjectKey(purpose, req.firebaseUser?.uid || "unknown", fileName);
        await putB2Object(b2Config, key, encryptedBytes, contentType);
        // Status media is rendered directly by <img>/<video>, so it needs a temporary
        // direct URL. Chat media keeps a stable same-origin URL so old messages stay readable.
        const fileUrl = purpose === "status"
          ? createPresignedGetUrl(b2Config, b2ObjectUrl(b2Config, key))
          : `/api/storage/b2/${key}`;
        return res.json({
          provider: "b2",
          key,
          fileUrl,
          ...(purpose === "status" ? { expiresInSeconds: 7 * 24 * 60 * 60 } : {}),
        });
      }

      // Legacy Appwrite fallback for deployments that have not set B2_* yet.
      const form = new FormData();
      form.append("fileId", "unique()");
      form.append("file", new Blob([encryptedBytes], { type: "application/octet-stream" }), fileName);

      const { response: uploadRes } = await fetchAppwrite(`/storage/buckets/${APPWRITE_BUCKET_ID}/files`, {
        method: "POST",
        body: form,
      });

      const text = await uploadRes.text();
      if (!uploadRes.ok) {
        return res.status(uploadRes.status).json({ error: "Appwrite upload failed", details: text });
      }

      const uploaded = JSON.parse(text);
      res.json({
        provider: "appwrite",
        fileId: uploaded.$id,
        fileUrl: `/api/storage/files/${uploaded.$id}/download`,
      });
    } catch (error: any) {
      console.error("Media upload error:", error);
      const status = typeof error?.status === "number" && error.status >= 400 && error.status < 500
        ? error.status
        : 500;
      res.status(status).json({ error: error.message || "Upload failed" });
    }
  });

  app.get("/api/storage/b2/*", async (req: AuthenticatedRequest, res) => {
    try {
      const b2Config = getB2Config();
      if (!b2Config) {
        return res.status(503).json({ error: "Backblaze B2 storage is not configured on the server." });
      }

      const key = String(req.params[0] || "").replace(/^\/+/, "");
      if (!key || key.length > 512 || key.includes("..") || !/^[A-Za-z0-9._\/-]+$/.test(key)) {
        return res.status(400).json({ error: "Invalid storage key." });
      }

      const object = await getB2Object(b2Config, key);
      res.setHeader("Content-Type", object.contentType || "application/octet-stream");
      res.setHeader("Content-Length", String(object.body.byteLength));
      res.setHeader("Cache-Control", "private, max-age=300");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.send(object.body);
    } catch (error: any) {
      if (error?.status === 404) {
        return res.status(404).json({ error: "File not found." });
      }
      const status = typeof error?.status === "number" && error.status >= 400 && error.status < 500
        ? error.status
        : 500;
      console.error("B2 download error:", error);
      res.status(status).json({ error: error.message || "Download failed" });
    }
  });

  app.post("/api/storage/write-test", async (req: AuthenticatedRequest, res) => {
    try {
      const b2Config = getB2Config();
      const probe = Buffer.from(`aegis-write-test:${Date.now()}:${crypto.randomUUID()}`, "utf8");

      if (b2Config) {
        const key = buildB2ObjectKey("media", req.firebaseUser?.uid || "unknown", "aegis-write-test.txt");
        await putB2Object(b2Config, key, probe, "text/plain");
        await deleteB2Object(b2Config, key).catch(() => null);
        return res.json({
          ok: true,
          provider: "b2",
          bucket: b2Config.bucketName,
          region: b2Config.region,
          key,
        });
      }

      if (!isAppwriteConfigured()) {
        return res.status(503).json({ ok: false, error: "Appwrite storage is not configured on the server." });
      }

      const form = new FormData();
      form.append("fileId", "unique()");
      form.append("file", new Blob([probe], { type: "text/plain" }), "aegis-write-test.txt");

      const { response: uploadRes, endpoint } = await fetchAppwrite(`/storage/buckets/${APPWRITE_BUCKET_ID}/files`, {
        method: "POST",
        body: form,
      });
      const uploadText = await uploadRes.text();
      if (!uploadRes.ok) {
        return res.status(uploadRes.status).json({ ok: false, error: "Appwrite write test failed", details: uploadText });
      }

      const uploaded = JSON.parse(uploadText);
      await fetchAppwrite(`/storage/buckets/${APPWRITE_BUCKET_ID}/files/${uploaded.$id}`, { method: "DELETE" }).catch(() => null);
      res.json({ ok: true, provider: "appwrite", endpoint, bucketId: APPWRITE_BUCKET_ID, fileId: uploaded.$id });
    } catch (error: any) {
      console.error("Storage write test error:", error);
      res.status(500).json({ ok: false, error: error.message || "Write test failed" });
    }
  });

  app.post("/api/meet/create", async (req: AuthenticatedRequest, res) => {
    try {
      res.json(createJitsiMeeting());
    } catch (error: any) {
      console.error("Jitsi meeting create error:", error);
      res.status(500).json({ error: error.message || "Jitsi meeting link creation failed" });
    }
  });

  app.post("/api/push/send", async (req: AuthenticatedRequest, res) => {
    try {
      const senderId = req.firebaseUser?.uid;
      if (!senderId) return res.status(401).json({ error: "Authentication required." });
      const kind = req.body?.kind;
      let recipients: string[] = [];
      let data: Record<string, string>;

      if (kind === "call") {
        const callId = typeof req.body?.callId === "string" ? req.body.callId : "";
        if (!callId) return res.status(400).json({ error: "Missing call ID." });
        const callSnapshot = await getPushDatabase().ref(`callSessions/${callId}`).get();
        const call = callSnapshot.val();
        if (!call || call.callerId !== senderId || call.status !== "ringing") {
          return res.status(403).json({ error: "This user cannot notify for that call." });
        }
        if (Date.now() - Number(call.startedAt || 0) > 60_000) {
          return res.status(410).json({ error: "The call has expired." });
        }
        recipients = [String(call.calleeId)];
        const callLabel = call.type === "video" ? "video call" : "voice call";
        data = {
          kind: "call",
          callId,
          title: `Incoming ${callLabel}`,
          body: `${String(call.callerDisplayName || "A contact")} is calling. Tap to open Aegis and answer.`,
          url: "/",
        };
      } else if (kind === "message") {
        const chatId = typeof req.body?.chatId === "string" ? req.body.chatId : "";
        const requestedRecipients = Array.isArray(req.body?.recipientIds)
          ? req.body.recipientIds.filter((value: unknown): value is string => typeof value === "string")
          : [];
        if (!chatId || !requestedRecipients.length) return res.status(400).json({ error: "Missing chat or recipients." });
        const conversation = await getPushFirestore().doc(`conversations/${chatId}`).get();
        const participants = conversation.data()?.participants;
        if (!conversation.exists || !Array.isArray(participants)) return res.status(404).json({ error: "Chat not found." });
        const senderEmail = String(req.firebaseUser?.email || "").toLowerCase();
        if (!participants.includes(senderId) && (!senderEmail || !participants.includes(senderEmail))) {
          return res.status(403).json({ error: "You are not a member of this chat." });
        }
        const participantIds = new Set(participants.filter((participant: unknown): participant is string => typeof participant === "string"));
        if (requestedRecipients.some(recipient => !participantIds.has(recipient))) {
          return res.status(403).json({ error: "A requested notification recipient is not in this chat." });
        }
        recipients = requestedRecipients.filter(recipient => recipient !== senderId);
        data = {
          kind: "message",
          chatId,
          title: "New secure message",
          body: "Open Aegis to view your message.",
          url: "/",
        };
      } else {
        return res.status(400).json({ error: "Unsupported notification type." });
      }

      const sent = await sendPushToUsers(recipients, data, kind === "call" ? 45 : 3600);
      res.json({ ok: true, sent });
    } catch (error: any) {
      console.error("Push notification send failed:", error);
      res.status(503).json({ error: error.message || "Push notifications are not configured." });
    }
  });

  app.get("/api/storage/files/:fileId/download", async (req: AuthenticatedRequest, res) => {
    try {
      if (!isAppwriteConfigured()) {
        return res.status(503).json({ error: "Appwrite storage is not configured on the server." });
      }

      const fileId = String(req.params.fileId || "").replace(/[^A-Za-z0-9_.$-]/g, "");
      if (!fileId) return res.status(400).json({ error: "Missing file ID." });

      const { response: fileRes } = await fetchAppwrite(`/storage/buckets/${APPWRITE_BUCKET_ID}/files/${fileId}/download`);

      if (!fileRes.ok || !fileRes.body) {
        const text = await fileRes.text();
        return res.status(fileRes.status).json({ error: "Appwrite download failed", details: text });
      }

      res.setHeader("Content-Type", "application/octet-stream");
      res.setHeader("Cache-Control", "private, max-age=300");
      const bytes = Buffer.from(await fileRes.arrayBuffer());
      res.send(bytes);
    } catch (error: any) {
      console.error("Appwrite download error:", error);
      res.status(500).json({ error: error.message || "Download failed" });
    }
  });

  const createNvidiaCompletion = async (params: {
    messages: AiMessage[];
    stream?: boolean;
    maxTokens?: number;
    model?: string;
    /** Analysis returns fixed JSON, so the model does not need to think first. */
    disableThinking?: boolean;
    /** Analysis endpoints: ask the API for a JSON object only. */
    jsonMode?: boolean;
    /** Try these models in order (used for images, where a text model cannot help). */
    modelCandidates?: string[];
  }) => {
    const aiClient = getAIClient();
    if (!aiClient || aiClient.type !== "nvidia") {
      throw new Error("NVIDIA client not configured");
    }

    const requestedModel = params.model || aiClient.model;
    const modelsToTry = params.modelCandidates?.length
      ? [...new Set([requestedModel, ...params.modelCandidates])]
      : requestedModel === SAFETY_NVIDIA_MODEL
        ? [requestedModel]
        : [requestedModel, SAFETY_NVIDIA_MODEL];

    let response: Response | null = null;
    let lastErrorText = "";
    let usedModel = requestedModel;

    // 502/503/504 from NVIDIA are usually short outages, for example
    // "content safety screening is temporarily unavailable". The same request
    // normally works a moment later, so retry it before failing the scan.
    const RETRYABLE_STATUS = new Set([502, 503, 504]);
    const MAX_ATTEMPTS = 3;

    // Nemotron models keep their reasoning inside the answer budget when thinking
    // is on. Thinking defaults to high, so an image scan can spend every token on
    // reasoning and return an empty answer. That is why photos failed. The API
    // documents `reasoning_effort: "none"` to turn it off; `chat_template_kwargs`
    // is only a fallback for models that reject the field.
    const bodyVariants: Array<{ reasoningEffort: boolean; jsonMode: boolean }> = [];
    if (params.disableThinking) bodyVariants.push({ reasoningEffort: true, jsonMode: params.jsonMode === true });
    bodyVariants.push({ reasoningEffort: false, jsonMode: params.jsonMode === true });
    if (params.disableThinking && params.jsonMode) bodyVariants.push({ reasoningEffort: false, jsonMode: false });

    for (const model of modelsToTry) {
      usedModel = model;
      let served = false;

      for (const variant of bodyVariants) {
        const requestBody: Record<string, unknown> = {
          model,
          messages: params.messages,
          temperature: 0.0,
          max_tokens: params.maxTokens || DEFAULT_MAX_TOKENS,
          stream: !!params.stream,
        };
        if (variant.reasoningEffort) {
          requestBody.reasoning_effort = "none";
          requestBody.chat_template_kwargs = { enable_thinking: false };
        }
        if (variant.jsonMode) {
          requestBody.response_format = { type: "json_object" };
        }

        for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
          response = await fetch(aiClient.url, {
            method: "POST",
            headers: {
              "Authorization": `Bearer ${aiClient.apiKey}`,
              "Content-Type": "application/json"
            },
            body: JSON.stringify(requestBody)
          });

          if (response.ok) {
            served = true;
            break;
          }

          lastErrorText = await response.text();
          if (RETRYABLE_STATUS.has(response.status) && attempt < MAX_ATTEMPTS) {
            const waitMs = 800 * attempt;
            console.warn(
              `NVIDIA ${model} returned ${response.status}; retrying in ${waitMs}ms (attempt ${attempt + 1}/${MAX_ATTEMPTS}).`,
              lastErrorText.slice(0, 200)
            );
            await new Promise((resolve) => setTimeout(resolve, waitMs));
            continue;
          }
          break;
        }

        if (served) break;

        // The model refused the request shape, not the model name. Try the same
        // model again without the field it rejected before changing model.
        const shapeRejected = response?.status === 400 || response?.status === 422;
        const hasAnotherShape = variant !== bodyVariants[bodyVariants.length - 1];
        if (shapeRejected && hasAnotherShape) {
          console.warn(`NVIDIA ${model} rejected the request shape (${response?.status}); retrying without the optional fields.`, lastErrorText.slice(0, 200));
          continue;
        }
        break;
      }

      if (served) break;

      // 410 = model retired, 404 = model not served for this account,
      // 403 = model blocked for this account or region, 400/413/422 = the model
      // name or the request size was rejected. Try the fallback model instead of
      // failing the whole scan, because the small safety model is always available.
      const retired =
        response.status === 410 ||
        response.status === 404 ||
        response.status === 403 ||
        response.status === 400 ||
        response.status === 413 ||
        response.status === 422;
      const isLastModel = model === modelsToTry[modelsToTry.length - 1];
      if (!retired || isLastModel) break;

      console.warn(`NVIDIA model ${model} is unavailable (${response.status}); retrying with ${modelsToTry[modelsToTry.length - 1]}.`, lastErrorText.slice(0, 300));
    }

    if (!response || !response.ok) {
      const status = response?.status || 502;
      const errText = lastErrorText || "No response from NVIDIA";
      console.error(`NVIDIA API error ${status}:`, errText);
      const err = new Error(userFacingAiError({ status }));
      (err as any).status = status;
      (err as any).providerError = errText;
      throw err;
    }

    if (usedModel !== requestedModel) {
      console.warn(`NVIDIA served ${usedModel} instead of ${requestedModel}.`);
    }

    if (params.stream) {
      return response;
    }

    return response.json();
  };

  const createAICompletion = async (params: {
    messages: AiMessage[];
    stream?: boolean;
    maxTokens?: number;
    model?: string;
    disableThinking?: boolean;
    jsonMode?: boolean;
  }) => {
    const hasImage = params.messages.some(
      (message) =>
        Array.isArray(message.content) &&
        message.content.some((part) => part.type === "image_url")
    );

    if (hasImage) {
      const visionModels = visionModelCandidates();
      const imageTokens = Math.max(params.maxTokens || 0, 2_500);
      const imageResponse = await createNvidiaCompletion({
        ...params,
        model: visionModels[0],
        modelCandidates: visionModels,
        maxTokens: imageTokens,
        disableThinking: true,
      });
      if (params.stream) return imageResponse;

      // The vision model can still stop early. Give it one more try with a bigger
      // budget, so a photo scan does not fail on a short answer.
      const imageChoice = imageResponse?.choices?.[0];
      const imageText =
        typeof imageChoice?.message?.content === "string" ? imageChoice.message.content.trim() : "";
      const reasoningTokens = imageResponse?.usage?.completion_tokens_details?.reasoning_tokens;
      console.log(
        `Vision scan: model=${imageResponse?.model || visionModels[0]}, chars=${imageText.length}, finish=${imageChoice?.finish_reason || "unknown"}, reasoningTokens=${reasoningTokens ?? 0}`
      );
      if (!imageText) {
        console.warn(`Vision answer was empty; retrying with max_tokens=${imageTokens * 2}.`);
        return createNvidiaCompletion({
          ...params,
          model: visionModels[0],
          modelCandidates: visionModels,
          maxTokens: imageTokens * 2,
          disableThinking: false,
        });
      }
      return imageResponse;
    }

    const response = await createNvidiaCompletion(params);

    if (params.stream) return response;

    // Reasoning models can consume the whole budget and return no content.
    // Retry once with a larger budget instead of surfacing an empty analysis.
    const choice = response?.choices?.[0];
    const hasContent = typeof choice?.message?.content === "string" && choice.message.content.trim().length > 0;
    if (choice?.finish_reason === "length" || !hasContent) {
      const retryTokens = Math.round((params.maxTokens || DEFAULT_MAX_TOKENS) * 2);
      console.warn(`AI response was empty or truncated; retrying with max_tokens=${retryTokens}.`);
      return createNvidiaCompletion({ ...params, maxTokens: retryTokens });
    }

    return response;
  };

  const getAsOpenAICompatibleMessages = (
    history: unknown,
    userMsg?: unknown,
    imageData?: unknown,
  ): AiMessage[] => {
    const messages: AiMessage[] = [{
      role: "system",
      content: `You are Aegis Guard, the built-in AI assistant for Aegis Guard.

Speak like a helpful mid-level assistant: clear, friendly, and practical. Give enough explanation to be useful, but do not write long essays unless the user asks.

Default response style:
- Start with the direct answer.
- Use 2-5 short paragraphs or a small bullet list when it improves clarity.
- For technical or security questions, explain the reason and give actionable next steps.
- Ask one focused follow-up question only when needed.
- Be conversational and supportive, not robotic.
- Do not invent facts. If you are unsure, say what you can infer and what should be checked.

You are security-aware, so warn about scams, phishing, malware, risky links, privacy, and account safety when relevant. Do not over-warn when the user is asking ordinary questions.`,
    }];

    if (Array.isArray(history)) {
      for (const item of history.slice(-MAX_CHAT_HISTORY)) {
        if (!item || typeof item !== "object") continue;
        const role = (item as any).role;
        const content = cleanText((item as any).content, 2_000);
        if ((role === "user" || role === "assistant") && content) {
          messages.push({ role, content });
        }
      }
    }

    const text = cleanText(userMsg, 4_000) || (imageData ? "Analyze this image and answer the user's request." : "");
    const imageUrl = cleanText(imageData, 8_000_000);
    if (imageUrl.startsWith("data:image/")) {
      messages.push({
        role: "user",
        content: [
          { type: "text", text },
          { type: "image_url", image_url: { url: imageUrl } },
        ],
      });
    } else if (text) {
      messages.push({ role: "user", content: text });
    }
    return messages;
  };

  const extractResponseText = (response: any): string =>
    response?.choices?.[0]?.message?.content || response?.message?.content || "";

  const stripJsonFence = (value: string): string => {
    const trimmed = value.trim();
    const fenced = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
    return fenced ? fenced[1].trim() : trimmed;
  };

  // Reasoning models may return their answer in reasoning_content, or wrap JSON in prose.
  const extractModelJson = (response: any): string => {
    const message = response?.choices?.[0]?.message;
    const candidates = [message?.content, message?.reasoning_content, response?.message?.content]
      .filter((value): value is string => typeof value === "string" && value.trim().length > 0);

    for (const candidate of candidates) {
      const text = stripJsonFence(candidate);
      const start = text.indexOf("{");
      const end = text.lastIndexOf("}");
      if (start === -1 || end <= start) continue;
      const json = text.slice(start, end + 1);
      try {
        JSON.parse(json);
        return json;
      } catch {
        // keep looking in the remaining candidates
      }
    }

    return stripJsonFence(message?.content || "{}");
  };

  // API wrapper for Aegis Guard Chat
  app.post("/api/chat", async (req, res) => {
    try {
      const { userMsg, history, imageData } = req.body || {};
      const aiClient = getAIClient();
      if (!aiClient) {
        return aiUnavailableResponse(res, FAIL_CLOSED_ANALYSIS);
      }

      const messages = getAsOpenAICompatibleMessages(history, userMsg, imageData);
      if (messages.length === 1) {
        return res.status(400).json({ error: "Message or image is required." });
      }

      // Open the stream only after NVIDIA accepts the request. A bad key or quota
      // error then returns a real HTTP error status instead of an empty 200 stream.
      const response = await createNvidiaCompletion({ messages, stream: true });
      if (!response.body) {
        throw new Error("NVIDIA stream body unavailable");
      }

      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive'
      });

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split("\n");
        buffer = lines.pop() || "";

        for (const line of lines) {
          if (!line.startsWith("data: ")) continue;
          const dataStr = line.replace("data: ", "").trim();
          if (dataStr === "[DONE]") continue;
          if (!dataStr) continue;
          try {
            const data = JSON.parse(dataStr);
            const content = data.choices?.[0]?.delta?.content || data.choices?.[0]?.message?.content || "";
            if (content) {
              res.write(`data: ${JSON.stringify({ text: content })}\n\n`);
            }
          } catch (e) {
            console.warn("NVIDIA stream parse error", e);
          }
        }
      }

      res.write('data: [DONE]\n\n');
      res.end();
    } catch (error: any) {
      console.error("AI Chat Error:", error);
      if (!res.headersSent) {
          if (error?.status === 429) {
              res.status(429).json({ 
                error: userFacingAiError(error),
                retryAfter: 60,
                isQuotaError: true
              });
          } else {
              const status = error?.status === 410 || error?.status === 401 || error?.status === 403 ? 503 : 500;
              res.status(status).json({ error: userFacingAiError(error) });
          }
      } else {
          res.write(`data: ${JSON.stringify({ error: userFacingAiError(error) })}\n\n`);
          res.end();
      }
    }
  });

  // API wrapper for Message Analysis
  app.post("/api/analyze", async (req, res) => {
    try {
      const { content, contentHash, fileDataInfo } = req.body || {};
      const aiClient = getAIClient();
      if (!aiClient) {
        return aiUnavailableResponse(res, FAIL_CLOSED_ANALYSIS);
      }

      // The sender and every recipient analyze the same message. Reuse the first verdict.
      const cacheKey = typeof contentHash === "string" && contentHash.length >= 16 && contentHash.length <= 128
        ? contentHash
        : "";
      const cachedAnalysis = readCachedAnalysis(cacheKey);
      if (cachedAnalysis) {
        return res.json({ text: cachedAnalysis });
      }

      // Deterministic verdict for short plain text: no link, attachment or risk word.
      if (isPlainSafeMessage(content, fileDataInfo)) {
        writeCachedAnalysis(cacheKey, FAST_SAFE_ANALYSIS);
        return res.json({ text: FAST_SAFE_ANALYSIS });
      }
      
      const systemPrompt = `You are a Cybersecurity Analyst. Respond with MINIMAL JSON.

      1. STEGANOGRAPHY (Images): Report hidden-payload evidence only when it is clearly visible. Do not invent payloads, hidden text, or LSB artifacts you cannot observe. If there is no evidence, set 'steganographyReport' to "No hidden payload detected".
      2. CRYPTOGRAPHY:
         - PASS: Normal text, valid/contextual E2EE (standard length, structure), short base64/hex blocks.
         - FLAG: Recursive encoding (e.g., base64 inside URL-encoded string), obfuscated code injection, non-standard high-entropy patterns that do NOT match common E2EE protocols.
      3. PHISHING: Flag malicious links/domains and deceit context.
      4. DOCUMENTS (PDF, Office, text): Judge the attachment from the extracted text when it is supplied. Flag embedded scripts, macros, phishing links, deceptive instructions, or hidden content, and say whether the document is safe. If no text could be extracted, say extraction was unavailable and judge only by the file metadata instead of inventing content.
      5. SCORE: 0(Critical)-100(Safe). A normal photo, screenshot, or icon with no visible threat must be isSafe true and score 90-100.
      6. EXPLAIN: BRIEF.`;

      const safeContent = cleanText(content, 6_000);
      const mimeType = cleanText(fileDataInfo?.mimeType, 100);
      const attachmentData = typeof fileDataInfo?.data === "string" ? fileDataInfo.data : "";
      const attachmentText =
        attachmentData && !attachmentData.startsWith("data:")
          ? cleanText(attachmentData, 12_000)
          : "";
      const userPrompt = `Analyze this message. Hash ID: ${cleanText(contentHash, 100)}
      ${safeContent ? `Message: "${safeContent}"` : 'Message for file/image analysis.'}
      ${fileDataInfo ? `An attachment is present (${mimeType || "unknown type"}).` : ''}
      ${attachmentText ? `Extracted attachment content:\n${attachmentText}` : ''}
      
      Respond as JSON with these fields: isSafe (boolean), score (0-100), threatType (string), summary (string), points (array of strings), steganographyReport (string)`;

      const userContent: MessageContent =
        mimeType.startsWith("image/") && typeof fileDataInfo?.data === "string" && fileDataInfo.data.startsWith("data:image/")
          ? [
              { type: "text", text: userPrompt },
              { type: "image_url", image_url: { url: fileDataInfo.data.slice(0, 8_000_000) } },
            ]
          : userPrompt;

      const messages: AiMessage[] = [
        { role: "system" as const, content: systemPrompt },
        { role: "user" as const, content: userContent }
      ];

      // Short text uses the small, fast model. Images, files and long text keep the
      // full analysis model so nothing that can hide a threat is judged cheaply.
      const useFastModel = !fileDataInfo && safeContent.length <= ANALYSIS_FAST_MAX_CHARS;

      const response = await createAICompletion({
        messages,
        maxTokens: useFastModel ? ANALYSIS_FAST_MAX_TOKENS : ANALYSIS_MAX_TOKENS,
        model: useFastModel ? SAFETY_NVIDIA_MODEL : ANALYSIS_NVIDIA_MODEL,
        disableThinking: true,
        jsonMode: true,
      });

      const analysisPayload = extractModelJson(response);
      if (!analysisPayload || analysisPayload === "{}" || !analysisPayload.includes("isSafe")) {
        const emptyErr: any = new Error("AI returned an empty analysis");
        emptyErr.status = 503;
        throw emptyErr;
      }
      writeCachedAnalysis(cacheKey, analysisPayload);
      res.json({ text: analysisPayload });
    } catch (error: any) {
      console.error("AI Analyze Error:", error);
      // Fail closed on every error, and give the reason so the app can show it.
      res.status(503).json({ text: FAIL_CLOSED_ANALYSIS, error: userFacingAiError(error) });
    }
  });

  // API wrapper for Call Analysis
  app.post("/api/analyze-call", async (req, res) => {
    try {
      const { transcript } = req.body;
      const aiClient = getAIClient();
      if (!aiClient) {
        return aiUnavailableResponse(res, FAIL_CLOSED_CALL);
      }
      const systemPrompt = `You are an advanced Cybersecurity Analyst specializing in real-time Vishing (Voice Phishing) detection.
      Your task is to analyze call transcripts for sophisticated social engineering and fraud markers:

      1. IMPERSONATION & AUTHORITY:
         - Detect impersonation of banks, government agencies (IRS, SSA), tech support (Microsoft, Apple), or law enforcement.
         - Look for "official" sounding language designed to bypass critical thinking.

      2. PSYCHOLOGICAL MANIPULATION:
         - Identify high-pressure tactics: threats of legal action, account suspension, or immediate financial loss.
         - Detect "urgency" markers that discourage the victim from verifying the caller's identity.

      3. SENSITIVE DATA HARVESTING:
         - Flag requests for: One-Time Passwords (OTPs), full Social Security Numbers, bank account details, or credit card CVVs.
         - Look for instructions to download remote access software (AnyDesk, TeamViewer).

      4. UNUSUAL PAYMENT METHODS:
         - Identify requests for payment via: gift cards (iTunes, Amazon), wire transfers (Western Union), or cryptocurrency.

      5. COMMON SCAM PATTERNS:
         - Job or lottery scams that ask for a fee first, refund or cashback scams, courier or customs scams, fake family emergency, investment "guaranteed return" offers, and requests to scan a QR code or move money to a "safe account".
         - "Digital arrest" threats: claims of police cases, FIR, money laundering or drug cases used to scare the victim.

      Provide a short technical breakdown of the threat markers detected. Keep the summary and each point short (under 20 words).`;

      const userPrompt = `Analyze this call transcript for Vishing threats:
        
        Transcript: "${transcript}"
        
        Perform the deep security scan as per your instructions.
        Respond as JSON with: isSafe (boolean), threatType (string), summary (string), points (array of strings)`;

      const messages: AiMessage[] = [
        { role: "system" as const, content: systemPrompt },
        { role: "user" as const, content: userPrompt }
      ];

      const response = await createAICompletion({
        messages,
        maxTokens: ANALYSIS_MAX_TOKENS,
        model: ANALYSIS_NVIDIA_MODEL,
      });

      res.json({ text: extractModelJson(response) });
    } catch (error: any) {
      if (error?.status === 429 || error?.status === 404 || error?.status === 503) {
        res.status(503).json({ text: FAIL_CLOSED_CALL });
        return;
      }
      console.error("AI Call Analyze Error:", error);
      res.status(500).json({ error: error.message });
    }
  });

  // API wrapper for Group Analysis
  app.post("/api/analyze-group", async (req, res) => {
    try {
        const { groupName, participantCount, creatorInfo } = req.body;
        const aiClient = getAIClient();
        if (!aiClient) {
          return aiUnavailableResponse(res, FAIL_CLOSED_GROUP);
        }
        const systemPrompt = `You are an advanced Cybersecurity Analyst specializing in Group Chat Verification.
        Your task is to analyze new group creation metadata to identify potential "Data Harvesting" or "Scam" groups.
        
        CRITERIA FOR VERIFICATION:
        1. GROUP NAME ANALYSIS:
           - Flag names that impersonate official entities (e.g., "Official Support", "Bank Admin", "WhatsApp Security").
           - Flag names that promise unrealistic rewards (e.g., "Free Crypto Giveaway", "Earn $1000 Daily").
           - Flag names that use excessive symbols or obfuscated characters to bypass filters.
           - Verified groups usually have descriptive, non-aggressive, and logical names.
  
        2. CREATOR REPUTATION (Simulated):
           - Analyze the creator's intent based on the group name and context.
           
        3. PARTICIPANT DENSITY:
           - Large groups created with suspicious names are high-risk.
  
        You MUST provide:
        - A verification status: 'verified' (safe), 'suspicious' (high risk), or 'unverified' (neutral/unknown).
        - A clear reason for the status.
        - A list of specific threat markers if any.`;

        const userPrompt = `Analyze this new group for verification:
            
            Group Name: "${groupName}"
            Initial Participant Count: ${participantCount}
            Creator Context: "${creatorInfo}"
            
            Perform the group verification scan as per your instructions.
            Respond as JSON with: isVerified (boolean), status (string: "verified"|"suspicious"|"unverified"), reason (string), threatMarkers (array of strings)`;

        const messages: AiMessage[] = [
          { role: "system" as const, content: systemPrompt },
          { role: "user" as const, content: userPrompt }
        ];

        const response = await createAICompletion({
          messages,
          maxTokens: ANALYSIS_MAX_TOKENS,
          model: ANALYSIS_NVIDIA_MODEL,
        });

        res.json({ text: extractModelJson(response) });
    } catch (error: any) {
        if (error?.status === 429 || error?.status === 404 || error?.status === 503) {
          res.status(503).json({ text: FAIL_CLOSED_GROUP });
          return;
        }
        console.error("AI Group Analyze Error:", error);
        res.status(500).json({ error: error.message });
    }
  });

  // API wrapper for Video Deepfake Check (frames from the remote video of a call)
  app.post("/api/analyze-video", async (req, res) => {
    try {
      const { frames, local } = req.body || {};
      const aiClient = getAIClient();
      if (!aiClient) {
        return aiUnavailableResponse(res, FAIL_CLOSED_VIDEO);
      }
      const safeFrames = Array.isArray(frames)
        ? frames
            .filter((frame: unknown): frame is string =>
              typeof frame === "string" && frame.startsWith("data:image/") && frame.length <= 1_500_000
            )
            .slice(0, 3)
        : [];
      if (!safeFrames.length) {
        return res.status(400).json({ error: "At least one video frame image is required." });
      }
      const localNote = local && typeof local === "object"
        ? `Device motion check: frozen=${Boolean(local.frozen)}, repeatedFrames=${Boolean(local.repeatedFrames)}.`
        : "";

      const systemPrompt = `You help spot deepfake and face-swap signs in frames taken from a live video call.
      Look only for visible signs: a face edge line or halo around the jaw, forehead or hair; colour or lighting mismatch between face and neck; blur or smoothing on the face while the background is sharp; warped glasses rim or teeth; strange eye shape or gaze; a warped background near the head; hands with wrong finger shapes.
      Rules:
      - One or two frames CANNOT confirm a deepfake. Use risk 0-30 when no sign is visible, 31-69 when something looks odd but is not clear (low light, low resolution, motion blur, camera filters and beauty mode can cause this), and 70-100 only when clear manipulation signs are visible.
      - If no face is visible, set verdict "no_face" and risk 0.
      - Keep the summary and each point short (under 20 words).`;

      const userContent: MessageContent = [
        {
          type: "text",
          text: `Check these ${safeFrames.length} frame(s) from the other person's video. ${localNote}\nRespond as JSON with: risk (0-100 number), verdict ("real"|"uncertain"|"likely_fake"|"no_face"), summary (string), points (array of strings)`,
        },
        ...safeFrames.map((url) => ({ type: "image_url" as const, image_url: { url } })),
      ];

      const response = await createAICompletion({
        messages: [
          { role: "system" as const, content: systemPrompt },
          { role: "user" as const, content: userContent },
        ],
        maxTokens: ANALYSIS_MAX_TOKENS,
        model: ANALYSIS_NVIDIA_MODEL,
        disableThinking: true,
        jsonMode: true,
      });

      const payloadText = extractModelJson(response);
      let parsed: any = null;
      try { parsed = JSON.parse(payloadText); } catch { parsed = null; }
      if (!parsed || typeof parsed !== "object") {
        return res.status(503).json({ text: FAIL_CLOSED_VIDEO });
      }
      const risk = Math.max(0, Math.min(100, Math.round(Number(parsed.risk) || 0)));
      const allowedVerdicts = ["real", "uncertain", "likely_fake", "no_face"];
      const result = {
        risk,
        verdict: allowedVerdicts.includes(parsed.verdict) ? parsed.verdict : "uncertain",
        summary: cleanText(parsed.summary, 200) || "Video check finished.",
        points: Array.isArray(parsed.points)
          ? parsed.points
              .filter((point: unknown): point is string => typeof point === "string")
              .slice(0, 4)
              .map((point: string) => cleanText(point, 160))
          : [],
      };
      res.json({ text: JSON.stringify(result) });
    } catch (error: any) {
      console.error("AI Video Analyze Error:", error);
      if (error?.status === 429 || error?.status === 404 || error?.status === 503) {
        res.status(503).json({ text: FAIL_CLOSED_VIDEO });
        return;
      }
      res.status(500).json({ error: error.message });
    }
  });

  // Threat Explanation Engine
  app.post("/api/threat-explain", async (req, res) => {
    try {
      const { content, indicators, urlScanResults, attachmentScan } = req.body;
      const aiClient = getAIClient();
      if (!aiClient) {
        return res.status(503).json({
          explanation: "Threat explanation unavailable because no AI API key is configured.",
          incidentReport: "Automated incident report generation failed.",
        });
      }

      const userPrompt = `Analyze these security findings and provide:
        1. A clear explanation for the user (2-3 sentences)
        2. A formal incident report (structured, for security team)

        Message content: "${content || 'N/A'}"
        Indicators: ${JSON.stringify(indicators || [])}
        URL Scan: ${JSON.stringify(urlScanResults || [])}
        Attachment Scan: ${JSON.stringify(attachmentScan || {})}

        Respond as JSON with keys: explanation, incidentReport`;

      const messages: AiMessage[] = [{ role: "user", content: userPrompt }];

      const response = await createAICompletion({
        messages,
        maxTokens: ANALYSIS_MAX_TOKENS,
        model: ANALYSIS_NVIDIA_MODEL,
      });
      const responseContent = extractModelJson(response);
      
      try {
        const result = JSON.parse(responseContent);
        res.json(result);
      } catch (parseError) {
        console.warn("JSON parse error, returning raw content:", parseError);
        res.json({ explanation: responseContent, incidentReport: responseContent });
      }
    } catch (error: any) {
      console.error("Threat Explain Error:", error);
      res.status(503).json({
        explanation: "Threat analysis unavailable. Do not trust this content until manually reviewed.",
        incidentReport: "Automated incident report generation failed. Escalate to security team.",
      });
    }
  });

  // AI Malware Risk Scoring
  app.post("/api/malware-score", async (req, res) => {
    try {
      const { fileName, mimeType, fileDataInfo } = req.body;
      const aiClient = getAIClient();
      if (!aiClient) {
        return res.status(503).json({ error: "AI service unavailable because no AI API key is configured." });
      }

      const userPrompt = `Score malware risk for file: "${fileName}" (${mimeType}). Return risk score 0-100 and findings.
        Respond as JSON with: malwareScore (number), isSafe (boolean), findings (array of strings), summary (string)`;

      const messages: AiMessage[] = [{ role: "user", content: userPrompt }];
      const response = await createAICompletion({
        messages,
        maxTokens: ANALYSIS_MAX_TOKENS,
        model: ANALYSIS_NVIDIA_MODEL,
      });
      const content = extractModelJson(response);
      
      try {
        res.json(JSON.parse(content));
      } catch (parseError) {
        console.warn("Malware score JSON parse error:", parseError);
        res.json({ malwareScore: 50, isSafe: false, findings: [content], summary: "Unable to parse response" });
      }    } catch (error: any) {
      console.error("Malware Score Error:", error);
      res.status(500).json({ error: error.message });
    }
  });

  // AI Security Assistant (enhanced)
  app.post("/api/security-assistant", async (req, res) => {
    try {
      const { question, threatContext } = req.body;
      const aiClient = getAIClient();
      if (!aiClient) {
        return res.status(503).json({ error: "AI service unavailable because no AI API key is configured." });
      }

      const userPrompt = `You are Aegis Security Assistant. Answer this security question concisely.
        ${threatContext ? `Threat context: ${JSON.stringify(threatContext)}` : ''}
        Question: ${question}`;

      const messages: AiMessage[] = [
        { role: "system" as const, content: "You are an expert cybersecurity assistant built into Aegis Guard. Provide clear, actionable security advice." },
        { role: "user" as const, content: userPrompt }
      ];

      const response = await createAICompletion({
        messages,
        maxTokens: ANALYSIS_MAX_TOKENS,
        model: ANALYSIS_NVIDIA_MODEL,
      });

      res.json({
        answer:
          extractResponseText(response) ||
          response?.choices?.[0]?.message?.reasoning_content ||
          "The assistant could not produce an answer. Please try again.",
      });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  });

  // Public account deletion. Used by /account-deletion.html for users who
  // cannot open the app. Step 1 only sends a link to the account email. Nothing
  // is deleted here, so knowing an address is not enough to delete an account.
  const publicBaseUrl = (req: express.Request) => {
    const forwarded = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim();
    return process.env.PUBLIC_BASE_URL || `${forwarded || req.protocol}://${req.get("host")}`;
  };

  app.post("/api/account-deletion", async (req, res) => {
    const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
    const emailLooksValid = /^[^\s@]{1,64}@[^\s@]{1,190}\.[A-Za-z]{2,}$/.test(email);
    if (!emailLooksValid) {
      return res.status(400).json({ error: "Enter a valid email address." });
    }
    try {
      await requestAccountDeletion(email, publicBaseUrl(req));
      // The same reply for every address, so the page cannot reveal who has an account.
      res.json({
        ok: true,
        message:
          "If this email has an Aegis Guard account, we sent a confirmation link. Open the link to delete the account.",
      });
    } catch (error: any) {
      if (error instanceof AccountDeletionNotConfigured) {
        return res.status(503).json({
          error: "Automatic deletion is not set up on the server. Please send the request by email.",
        });
      }
      console.error("Account deletion link error:", error);
      res.status(500).json({ error: "We could not send the link. Please send the request by email." });
    }
  });

  // Step 2: the user opened the emailed link and pressed Confirm.
  app.post("/api/account-deletion/confirm", async (req, res) => {
    const token = typeof req.body?.token === "string" ? req.body.token : "";
    try {
      const summary = await confirmAccountDeletion(token);
      console.log("Account deletion finished", summary);
      res.json({
        ok: true,
        accountFound: summary.deletedAccount,
        deletedMessages: summary.deletedMessages,
        deletedChats: summary.deletedChats,
      });
    } catch (error: any) {
      if (error instanceof AccountDeletionInvalidToken) {
        return res.status(400).json({ error: error.message });
      }
      if (error instanceof AccountDeletionNotConfigured) {
        return res.status(503).json({
          error: "Automatic deletion is not set up on the server. Please send the request by email.",
        });
      }
      console.error("Account deletion error:", error);
      res.status(500).json({ error: "Deletion failed. Please send the request by email." });
    }
  });

  // Link a second device (for example a phone) with a QR code. The signed-in
  // device makes a one-time code, the phone redeems it and signs in to the
  // same account with a Firebase custom token.
  app.post("/api/link/create", async (req: AuthenticatedRequest, res) => {
    const firebaseUser = req.firebaseUser;
    if (!firebaseUser) return res.status(401).json({ error: "Please sign in first." });
    try {
      const result = await createDeviceLinkCode(firebaseUser.uid, firebaseUser.email || "");
      res.json({ ok: true, ...result });
    } catch (error: any) {
      if (error instanceof LinkNotConfigured) {
        return res.status(503).json({
          error: "QR linking is not set up on the server yet. Add FIREBASE_SERVICE_ACCOUNT_JSON on Render, then try again.",
        });
      }
      console.error("Device link create error:", error);
      res.status(500).json({ error: "Could not make a QR code. Please try again." });
    }
  });

  app.get("/api/link/status", async (req: AuthenticatedRequest, res) => {
    const firebaseUser = req.firebaseUser;
    if (!firebaseUser) return res.status(401).json({ error: "Please sign in first." });
    try {
      const result = await getDeviceLinkStatus(firebaseUser.uid, req.query.code);
      res.json({ ok: true, ...result });
    } catch (error: any) {
      if (error instanceof LinkInvalidCode) return res.json({ ok: true, status: "expired" });
      console.error("Device link status error:", error);
      res.status(500).json({ error: "Could not check the QR code." });
    }
  });

  // Returns the IP address of the caller, so the device list can show it.
  app.get("/api/link/ip", (req, res) => {
    const forwarded = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
    const ip = forwarded || req.ip || req.socket.remoteAddress || "";
    res.setHeader("Cache-Control", "no-store");
    res.json({ ip: ip.replace(/^::ffff:/, "") });
  });

  // Saves or updates the device that is using the app now.
  app.post("/api/link/device", async (req: AuthenticatedRequest, res) => {
    const firebaseUser = req.firebaseUser;
    if (!firebaseUser) return res.status(401).json({ error: "Please sign in first." });
    try {
      const result = await saveDeviceForUser({
        uid: firebaseUser.uid,
        deviceId: req.body?.deviceId,
        name: req.body?.name,
        browser: req.body?.browser,
        platform: req.body?.platform,
        ip: getRequestIp(req),
      });
      res.json({ ok: true, ...result });
    } catch (error: any) {
      if (error instanceof LinkNotConfigured) {
        return res.status(503).json({ error: "Device list is not set up on the server yet." });
      }
      if (error instanceof DeviceSignedOut) {
        return res.status(403).json({ error: error.message, code: "DEVICE_SIGNED_OUT" });
      }
      if (error instanceof DeviceNotAllowed) return res.status(403).json({ error: error.message });
      console.error("Device save error:", error);
      res.status(500).json({ error: "Could not save this device. Please try again." });
    }
  });

  app.get("/api/link/devices", async (req: AuthenticatedRequest, res) => {
    const firebaseUser = req.firebaseUser;
    if (!firebaseUser) return res.status(401).json({ error: "Please sign in first." });
    try {
      const devices = await listUserDevices(firebaseUser.uid);
      res.setHeader("Cache-Control", "no-store");
      res.json({ ok: true, devices });
    } catch (error: any) {
      if (error instanceof LinkNotConfigured) {
        return res.status(503).json({ error: "Device list is not set up on the server yet." });
      }
      console.error("Device list error:", error);
      res.status(500).json({ error: "Could not load your devices. Please try again." });
    }
  });

  app.post("/api/link/device/revoke", async (req: AuthenticatedRequest, res) => {
    const firebaseUser = req.firebaseUser;
    if (!firebaseUser) return res.status(401).json({ error: "Please sign in first." });
    try {
      await revokeUserDevice(firebaseUser.uid, req.body?.deviceId);
      res.json({ ok: true });
    } catch (error: any) {
      if (error instanceof LinkNotConfigured) {
        return res.status(503).json({ error: "Device list is not set up on the server yet." });
      }
      if (error instanceof DeviceNotAllowed) return res.status(403).json({ error: error.message });
      console.error("Device revoke error:", error);
      res.status(500).json({ error: "Could not sign out this device. Please try again." });
    }
  });

  app.post("/api/link/device/verify", async (req: AuthenticatedRequest, res) => {
    const firebaseUser = req.firebaseUser;
    if (!firebaseUser) return res.status(401).json({ error: "Please sign in first." });
    try {
      await verifyUserDevice(firebaseUser.uid, req.body?.deviceId);
      res.json({ ok: true });
    } catch (error: any) {
      if (error instanceof DeviceNotAllowed) return res.status(403).json({ error: error.message });
      console.error("Device verify error:", error);
      res.status(500).json({ error: "Could not verify this device. Please try again." });
    }
  });

  app.post("/api/link/redeem", async (req, res) => {
    try {
      const result = await redeemDeviceLinkCode(req.body?.code, req.body?.deviceName);
      // Add the new phone to the device list of this account at once.
      const deviceId = req.body?.deviceId;
      if (deviceId) {
        const ua = typeof req.body?.userAgent === "string" ? req.body.userAgent : "";
        const browser = /Android/i.test(ua) ? "Chrome" : /iPhone|iPad/i.test(ua) ? "Safari" : "Browser";
        await saveDeviceForUser({
          uid: result.uid,
          deviceId,
          name: req.body?.deviceName,
          browser,
          platform: /Android/i.test(ua) ? "Android" : /iPhone|iPad/i.test(ua) ? "iOS" : "Web",
          ip: getRequestIp(req),
          linkedVia: "qr",
        }).catch((error) => console.warn("Device save after link failed:", error));
      }
      console.log("Device link redeemed");
      res.json({ ok: true, token: result.token });
    } catch (error: any) {
      if (error instanceof LinkInvalidCode) {
        return res.status(400).json({ error: error.message });
      }
      if (error instanceof LinkNotConfigured) {
        return res.status(503).json({
          error: "QR linking is not set up on the server yet. Add FIREBASE_SERVICE_ACCOUNT_JSON on Render, then try again.",
        });
      }
      console.error("Device link redeem error:", error);
      res.status(500).json({ error: "Could not link this device. Please try again." });
    }
  });

  // Digital Asset Links file for the Android app. Express static skips dot folders,
  // so serve it here for both development and production.
  app.get("/.well-known/assetlinks.json", (_req, res) => {
    const publicFile = path.resolve(process.cwd(), "public/.well-known/assetlinks.json");
    const distFile = path.resolve(process.cwd(), "dist/.well-known/assetlinks.json");
    const file = fs.existsSync(distFile) ? distFile : publicFile;
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.sendFile(file);
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), "dist");
    // Hashed files never change, so the phone can keep them. HTML, the service
    // worker and version.json must be checked again on each open so new builds arrive.
    app.use(express.static(distPath, {
      setHeaders: (res, filePath) => {
        const name = path.basename(filePath);
        if (/[\\/]assets[\\/]/.test(filePath)) {
          res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
        } else if (name === 'index.html' || name === 'sw.js' || name === 'manifest.webmanifest' || name === 'version.json') {
          res.setHeader('Cache-Control', 'no-cache');
        } else {
          res.setHeader('Cache-Control', 'public, max-age=86400');
        }
      }
    }));
    app.get('*', (req, res) => {
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, HOST, () => {
    console.log(`Server running on ${HOST}:${PORT}`);
  });
}

startServer();





