import { doc, updateDoc } from 'firebase/firestore';
import { db, OperationType, handleFirestoreError } from '../firebase';
import { SecurityService, SecurityAnalysis } from './securityService';
import { ThreatIntelligenceService } from './threatIntelligenceService';
import { buildFileDataInfo } from './messageMediaService';

const pending = new Set<string>();
const completed = new Set<string>();

// A freshly opened chat can hold many unanalyzed messages. Running them all at once
// hits the server rate limit and every scan then waits, so only a few run together.
const MAX_CONCURRENT_ANALYSES = 3;
let activeAnalyses = 0;
const analysisWaiters: Array<() => void> = [];

async function withAnalysisSlot<T>(task: () => Promise<T>): Promise<T> {
  if (activeAnalyses >= MAX_CONCURRENT_ANALYSES) {
    await new Promise<void>((resolve) => analysisWaiters.push(resolve));
  }
  activeAnalyses += 1;
  try {
    return await task();
  } finally {
    activeAnalyses -= 1;
    const next = analysisWaiters.shift();
    if (next) next();
  }
}

export function isMessageReadyForAnalysis(msg: {
  status?: string;
  fileUrl?: string;
  imageUrl?: string;
}): boolean {
  if (msg.status === 'uploading' || msg.status === 'sending') return false;
  if (msg.fileUrl === 'uploading...' || msg.imageUrl === 'uploading...') return false;
  return true;
}

export function resetAnalysisCache(messageId?: string) {
  if (messageId) {
    pending.delete(messageId);
    completed.delete(messageId);
  }
}

export async function analyzeDecryptedMessage(
  msg: {
    id: string;
    content: string;
    status?: string;
    fileUrl?: string;
    imageUrl?: string;
    encryptedSessionKeys?: Record<string, string>;
    decryptedContent?: string;
    decryptedImageUrl?: string;
    decryptedFileData?: string;
    decryptedFileName?: string;
    securityStatus?: SecurityAnalysis;
  },
  ctx: {
    chatId: string;
    userId: string;
    skipThreatIntel?: boolean;
    /** 'messages' for the shared log, 'private_messages' for selective sends. */
    collectionName?: 'messages' | 'private_messages';
  },
): Promise<SecurityAnalysis | null> {
  // A provisional verdict comes from the instant local scan; the model still runs on it.
  if (msg.securityStatus?.isAnalyzed && !msg.securityStatus.provisional) return msg.securityStatus;
  if (!isMessageReadyForAnalysis(msg)) return null;
  if (pending.has(msg.id) || completed.has(msg.id)) return null;

  const content = msg.decryptedContent ?? '';
  if (content.includes('[Encrypted before you joined]') || content.includes('[Unable to decrypt message]')) {
    return null;
  }
  const stillEncrypted = msg.encryptedSessionKeys && content === msg.content;
  if (stillEncrypted && !msg.decryptedImageUrl && !msg.decryptedFileData) return null;

  pending.add(msg.id);

  try {
    const fileDataInfo = await buildFileDataInfo(
      msg.decryptedImageUrl,
      msg.decryptedFileData,
      msg.decryptedFileName,
    );

    if (!content && !fileDataInfo) return null;

    const analysis = await withAnalysisSlot(() => SecurityService.analyzeMessage(content, fileDataInfo));

    if (!ctx.skipThreatIntel) {
      ThreatIntelligenceService.fullScan(ctx.userId, content, {
        messageId: msg.id,
        chatId: ctx.chatId,
        fileDataInfo,
        fileName: msg.decryptedFileName,
      }).catch(console.error);
    }

    const resolved: SecurityAnalysis = { ...analysis, provisional: false, source: 'server' };

    await updateDoc(doc(db, 'conversations', ctx.chatId, ctx.collectionName || 'messages', msg.id), {
      securityStatus: resolved,
    });

    completed.add(msg.id);
    return resolved;
  } catch (e: any) {
    const fallback: SecurityAnalysis = {
      isAnalyzed: true,
      isSafe: false,
      score: 0,
      threatType: 'phishing',
      summary: `Security scan failed: ${e.message || 'Unknown error'}`,
      points: ['Automated analysis could not complete — treat as unsafe'],
      steganographyReport: 'N/A',
    };
    try {
      await updateDoc(doc(db, 'conversations', ctx.chatId, ctx.collectionName || 'messages', msg.id), {
        securityStatus: fallback,
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.UPDATE, `conversations/${ctx.chatId}/${ctx.collectionName || 'messages'}/${msg.id}`);
    }
    completed.add(msg.id);
    return fallback;
  } finally {
    pending.delete(msg.id);
  }
}
