/**
 * Optional PIN lock for the device's RSA private key.
 *
 * When the user turns the lock on, the private key is removed from plain
 * localStorage and saved as AES-GCM ciphertext. The AES key comes from the
 * user's PIN with PBKDF2-SHA-256. While the app is open, the unlocked key is
 * kept in memory only.
 *
 * The lock is off by default, so a device without a PIN keeps the old
 * behaviour exactly.
 */

export interface KeyPairText {
  publicKey: string;
  privateKey: string;
}

type PromptHandler = (userId: string) => Promise<KeyPairText | null>;

const ITERATIONS = 210_000;
const LOCK_PREFIX = 'aegis_key_lock_';
const PRIV_PREFIX = 'aegis_rsa_private_key_';
const PUB_PREFIX = 'aegis_rsa_public_key_';

interface LockEnvelope {
  v: 1;
  salt: string;
  iv: string;
  ct: string;
}

const unlocked = new Map<string, KeyPairText>();
let promptHandler: PromptHandler | null = null;

function readLocal(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeLocal(key: string, value: string): void {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Storage blocked: the in-memory copy still works for this session.
  }
}

function removeLocal(key: string): void {
  try {
    localStorage.removeItem(key);
  } catch {
    // ignore
  }
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function fromBase64(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function derivePinKey(pin: string, salt: Uint8Array): Promise<CryptoKey> {
  const material = await window.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(pin),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return window.crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export class PinLockService {
  static setPromptHandler(handler: PromptHandler | null): void {
    promptHandler = handler;
  }

  /** True when this device has a PIN-locked private key. */
  static hasPin(userId: string): boolean {
    return Boolean(readLocal(`${LOCK_PREFIX}${userId}`));
  }

  static getUnlockedKeys(userId: string): KeyPairText | null {
    return unlocked.get(userId) || null;
  }

  /** Encrypt the current private key with the PIN and remove the plain copy. */
  static async setPin(userId: string, pin: string): Promise<void> {
    const pair = unlocked.get(userId) || this.readPlainKeys(userId);
    if (!pair) throw new Error('No encryption key was found on this device.');
    if (!window.crypto?.subtle) throw new Error('Web Crypto is not available in this browser.');

    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const key = await derivePinKey(pin, salt);
    const plain = new TextEncoder().encode(JSON.stringify(pair));
    const cipher = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain);

    const envelope: LockEnvelope = {
      v: 1,
      salt: toBase64(salt),
      iv: toBase64(iv),
      ct: toBase64(new Uint8Array(cipher)),
    };
    writeLocal(`${LOCK_PREFIX}${userId}`, JSON.stringify(envelope));
    removeLocal(`${PRIV_PREFIX}${userId}`);
    removeLocal(`${PUB_PREFIX}${userId}`);
    unlocked.set(userId, pair);
  }

  /** Try a PIN. Returns the keys on success and null on a wrong PIN. */
  static async unlock(userId: string, pin: string): Promise<KeyPairText | null> {
    const raw = readLocal(`${LOCK_PREFIX}${userId}`);
    if (!raw) return null;
    let envelope: LockEnvelope;
    try {
      envelope = JSON.parse(raw) as LockEnvelope;
    } catch {
      return null;
    }
    try {
      const key = await derivePinKey(pin, fromBase64(envelope.salt));
      const opened = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: fromBase64(envelope.iv) },
        key,
        fromBase64(envelope.ct)
      );
      const pair = JSON.parse(new TextDecoder().decode(opened)) as KeyPairText;
      if (!pair?.privateKey || !pair?.publicKey) return null;
      unlocked.set(userId, pair);
      return pair;
    } catch {
      return null;
    }
  }

  /** Turn the lock off and put the plain key back for this device. */
  static async disablePin(userId: string, pin: string): Promise<boolean> {
    // The PIN must be correct. Never fall back to keys already in memory.
    const pair = await this.unlock(userId, pin);
    if (!pair) return false;
    writeLocal(`${PRIV_PREFIX}${userId}`, pair.privateKey);
    writeLocal(`${PUB_PREFIX}${userId}`, pair.publicKey);
    removeLocal(`${LOCK_PREFIX}${userId}`);
    unlocked.set(userId, pair);
    return true;
  }

  /** Drop the lock and the stored key. The next visit makes a new key pair. */
  static clearPin(userId: string): void {
    removeLocal(`${LOCK_PREFIX}${userId}`);
    removeLocal(`${PRIV_PREFIX}${userId}`);
    removeLocal(`${PUB_PREFIX}${userId}`);
    unlocked.delete(userId);
  }

  /** Forget the unlocked key in memory and keep the encrypted copy. */
  static lockNow(userId: string): void {
    unlocked.delete(userId);
  }

  /**
   * Ask the app to show the unlock screen. Waits a short time for the
   * screen handler to be ready so an early call does not fail.
   */
  static async promptForUnlock(userId: string): Promise<KeyPairText | null> {
    for (let attempt = 0; attempt < 200; attempt += 1) {
      if (promptHandler) return promptHandler(userId);
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    return null;
  }

  private static readPlainKeys(userId: string): KeyPairText | null {
    const privateKey = readLocal(`${PRIV_PREFIX}${userId}`);
    const publicKey = readLocal(`${PUB_PREFIX}${userId}`);
    if (!privateKey || !publicKey) return null;
    return { privateKey, publicKey };
  }
}
