/**
 * Share a decrypted attachment through the phone share sheet.
 *
 * Android, iOS and most desktop browsers open the system share sheet with
 * Telegram, WhatsApp, Gmail and the other installed apps. When the browser
 * cannot share files, the file is saved to the device instead, so the user can
 * attach it in any app by hand.
 */
import { base64ToBlob, dataUrlToBlob, saveBlob } from './fileDownloadService';

export type FileShareOutcome = 'shared' | 'cancelled' | 'saved';

function safeName(fileName: string): string {
  return (fileName || 'aegis-file').replace(/[\\/:*?"<>|]+/g, '_').slice(0, 120) || 'aegis-file';
}

function mimeFor(name: string): string {
  const ext = (name.split('.').pop() || '').toLowerCase();
  const known: Record<string, string> = {
    pdf: 'application/pdf',
    png: 'image/png',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    gif: 'image/gif',
    webp: 'image/webp',
    txt: 'text/plain',
    csv: 'text/csv',
    json: 'application/json',
    mp3: 'audio/mpeg',
    mp4: 'video/mp4',
    doc: 'application/msword',
    docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    xls: 'application/vnd.ms-excel',
    xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    zip: 'application/zip',
  };
  return known[ext] || 'application/octet-stream';
}

/** Turn a `data:` URL, a `blob:` URL or raw base64 into a Blob. */
export async function payloadToBlob(payload: string, fileName: string): Promise<Blob> {
  const name = safeName(fileName);
  if (!payload) throw new Error('This file has no content to share.');
  if (payload.startsWith('blob:')) {
    const response = await fetch(payload);
    if (!response.ok) throw new Error('The local copy of this file is no longer available.');
    return response.blob();
  }
  if (payload.startsWith('data:')) {
    const blob = dataUrlToBlob(payload);
    return blob.type ? blob : new Blob([blob], { type: mimeFor(name) });
  }
  if (!/^[A-Za-z0-9+/=\s]+$/.test(payload) || payload.replace(/[^A-Za-z0-9+/=]/g, '').length < 8) {
    throw new Error('This attachment is not ready yet. Wait for the secure upload to finish.');
  }
  return base64ToBlob(payload, mimeFor(name));
}

/**
 * Open the share sheet with the file. Falls back to saving the file.
 * Returns what happened, so the caller can tell the user.
 */
export async function shareDecryptedFile(payload: string, fileName: string): Promise<FileShareOutcome> {
  const name = safeName(fileName);
  const blob = await payloadToBlob(payload, name);
  const file = new File([blob], name, { type: blob.type || mimeFor(name) });

  const nav = navigator as Navigator & {
    canShare?: (data?: ShareData) => boolean;
    share?: (data: ShareData) => Promise<void>;
  };

  if (typeof nav.share === 'function' && nav.canShare?.({ files: [file] })) {
    try {
      await nav.share({ files: [file], title: name, text: name });
      return 'shared';
    } catch (error: any) {
      // The user closed the share sheet. Do not save a second copy.
      if (error && (error.name === 'AbortError' || error.name === 'NotAllowedError')) return 'cancelled';
      console.warn('File share failed, saving instead:', error);
    }
  }

  saveBlob(blob, name);
  return 'saved';
}
